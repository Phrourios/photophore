"""Bounded header readers for GGUF and safetensors model files.

Only header metadata is read. Tensor data is never loaded into memory. A
malformed file returns a result with a clear `error` value; it does not raise.

Caps (all lengths, counts and allocations are bounded):

- GGUF: header bytes <= MAX_GGUF_HEADER_BYTES (32 MiB), metadata keys <=
  MAX_METADATA_KEYS (4096), key or tensor name bytes <= MAX_KEY_BYTES (1024),
  string bytes <= MAX_STRING_BYTES (4 MiB), array items <= MAX_ARRAY_ITEMS
  (1,000,000), array depth <= MAX_DEPTH (4), tensor count <=
  MAX_TENSOR_COUNT (100,000), tensor rank <= MAX_DIMS (8).
- Safetensors: header length <= MAX_SAFETENSORS_HEADER_BYTES (16 MiB),
  tensor count <= MAX_SAFETENSORS_TENSORS (200,000), metadata keys <=
  MAX_METADATA_KEYS, tensor rank <= MAX_DIMS.
- Sidecar JSON (config.json, tokenizer_config.json) <= MAX_JSON_BYTES (4 MiB).

`GGUFHeader` fields: path, error, size, sha256, version, tensor_count,
metadata_key_count, architecture, name, file_type, quant, parameter_count,
license, source, revision, general_type, base_model, merge, lora_rank,
chat_template_sha256, tokenizer_sha256, config_sha256. `error` is empty on
success. `sha256` is the streamed whole-file SHA-256. `chat_template_sha256`
hashes the template bytes and the template text is never stored or returned.
`tokenizer_sha256` hashes the `tokenizer.*` metadata entries except
`tokenizer.chat_template`; `config_sha256` hashes the non-tokenizer entries.
Each group hash feeds entries in file order as: 4-byte little-endian key
length, key bytes, 4-byte little-endian GGUF value type, then the value
(8-byte little-endian length then bytes for a string; raw bytes for a scalar;
4-byte element type, 8-byte count then elements for an array).

`SafetensorsHeader` fields: path, error, size, header_length, tensor_count,
dtypes, total_tensor_bytes, metadata_keys, quant, base_model, merge, lora_rank,
adapter_type, chat_template_sha256, config_sha256. `dtypes` is the sorted unique
set of tensor dtypes.
`metadata_keys` is the sorted list of `__metadata__` keys; values are not
returned, except a short declared quant type. `chat_template_sha256` and
`config_sha256` come from sibling `tokenizer_config.json` and `config.json`
when present. `read_safetensors` reads only the 8-byte length and the header
bytes; tensor bytes are not read.
"""
import hashlib
import json
import os
import re
import stat as statmod
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

MAX_GGUF_HEADER_BYTES = 32 * 1024 * 1024
MAX_STRING_BYTES = 4 * 1024 * 1024
MAX_KEY_BYTES = 1024
MAX_METADATA_KEYS = 4096
MAX_ARRAY_ITEMS = 1_000_000
MAX_DEPTH = 4
MAX_TENSOR_COUNT = 100_000
MAX_DIMS = 8
MAX_SAFETENSORS_HEADER_BYTES = 16 * 1024 * 1024
MAX_SAFETENSORS_TENSORS = 200_000
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_TENSOR_NAME_BYTES = 1024
MAX_TEXT_CHARS = 256
CHUNK_BYTES = 1024 * 1024

# llama.cpp LLAMA_FTYPE values -> quant type name.
GGUF_FILE_TYPES = {
    0: "F32",
    1: "F16",
    2: "Q4_0",
    3: "Q4_1",
    7: "Q8_0",
    8: "Q5_0",
    9: "Q5_1",
    10: "Q2_K",
    11: "Q3_K_S",
    12: "Q3_K_M",
    13: "Q3_K_L",
    14: "Q4_K_S",
    15: "Q4_K_M",
    16: "Q5_K_S",
    17: "Q5_K_M",
    18: "Q6_K",
    19: "IQ2_XXS",
    20: "IQ2_XS",
    21: "Q2_K_S",
    22: "IQ3_XS",
    23: "IQ3_XXS",
    24: "IQ1_S",
    25: "IQ4_NL",
    26: "IQ3_S",
    27: "IQ3_M",
    28: "IQ2_S",
    29: "IQ2_M",
    30: "IQ4_XS",
    31: "IQ1_M",
    32: "BF16",
    33: "Q4_0_4_4",
    34: "Q4_0_4_8",
    35: "Q4_0_8_8",
    36: "TQ1_0",
    37: "TQ2_0",
    38: "MXFP4_MOE",
}

# GGUF metadata value types and fixed scalar sizes.
_GGUF_UINT8, _GGUF_INT8, _GGUF_UINT16, _GGUF_INT16 = 0, 1, 2, 3
_GGUF_UINT32, _GGUF_INT32, _GGUF_FLOAT32, _GGUF_BOOL = 4, 5, 6, 7
_GGUF_STRING, _GGUF_ARRAY, _GGUF_UINT64, _GGUF_INT64, _GGUF_FLOAT64 = 8, 9, 10, 11, 12
_GGUF_TYPES = set(range(13))
_SCALAR_SIZE = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_SCALAR_FORMAT = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 10: "<Q", 11: "<q"}
_DTYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
_QUANT_KEYS = ("quant_type", "quant_method", "quantization")


class _BadHeader(Exception):
    """A malformed, absurd or truncated header. The public readers return it as `error`."""


@dataclass
class GGUFHeader:
    """Bounded GGUF header result. `error` is empty when the header is valid."""
    path: str
    error: str = ""
    size: int = 0
    sha256: str = ""
    version: int = 0
    tensor_count: int = 0
    metadata_key_count: int = 0
    architecture: str = ""
    name: str = ""
    file_type: int | None = None
    quant: str = ""
    parameter_count: int | None = None
    license: str = ""
    source: str = ""
    revision: str = ""
    general_type: str = ""
    base_model: str = ""
    merge: bool = False
    lora_rank: int | None = None
    chat_template_sha256: str = ""
    tokenizer_sha256: str = ""
    config_sha256: str = ""


@dataclass
class SafetensorsHeader:
    """Bounded safetensors header result. `error` is empty when the header is valid."""
    path: str
    error: str = ""
    size: int = 0
    header_length: int = 0
    tensor_count: int = 0
    dtypes: list[str] = field(default_factory=list)
    total_tensor_bytes: int = 0
    metadata_keys: list[str] = field(default_factory=list)
    quant: str = ""
    base_model: str = ""
    merge: bool = False
    lora_rank: int | None = None
    adapter_type: str = ""
    chat_template_sha256: str = ""
    config_sha256: str = ""


def _clean(text: str, limit: int = MAX_TEXT_CHARS) -> str:
    """Printable, bounded metadata text."""
    return "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text[:limit])


def stream_sha256(path: str | Path, chunk_size: int = CHUNK_BYTES) -> tuple[int, str]:
    """Return (size bytes, hex SHA-256) of a file, read in bounded chunks.

    The whole file is never in memory. `chunk_size` is clamped to 1 byte to
    CHUNK_BYTES.
    """
    size = max(1, min(int(chunk_size), CHUNK_BYTES))
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as handle:
        while chunk := handle.read(size):
            total += len(chunk)
            digest.update(chunk)
    return total, digest.hexdigest()


def template_sha256(value) -> str:
    """SHA-256 of a chat template value. Returns "" for an unsupported type.

    A string is hashed as UTF-8 bytes. A list or object is hashed as compact
    sorted JSON, so a named template list has a stable digest. The text is
    never stored or returned.
    """
    if isinstance(value, str):
        raw = value.encode("utf-8", "surrogatepass")
    elif isinstance(value, (list, dict)):
        try:
            raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return ""
    else:
        return ""
    return hashlib.sha256(raw).hexdigest()


class _Reader:
    """Bounded byte reader with a running header byte count."""

    __slots__ = ("handle", "used", "limit")

    def __init__(self, handle, limit: int):
        self.handle = handle
        self.used = 0
        self.limit = limit

    def read(self, count: int, what: str) -> bytes:
        if count < 0 or count > self.limit - self.used:
            raise _BadHeader("GGUF header is too large")
        data = self.handle.read(count)
        if len(data) != count:
            raise _BadHeader(f"truncated GGUF header at {what}")
        self.used += count
        return data

    def u32(self, what: str) -> int:
        return struct.unpack("<I", self.read(4, what))[0]

    def u64(self, what: str) -> int:
        return struct.unpack("<Q", self.read(8, what))[0]

    def stream(self, count: int, emit: Callable[[bytes], None] | None) -> None:
        if count > self.limit - self.used:
            raise _BadHeader("GGUF header is too large")
        remaining = count
        while remaining:
            part = self.read(min(remaining, 256 * 1024), "metadata value")
            if emit is not None:
                emit(part)
            remaining -= len(part)


def _value(reader: _Reader, vtype: int, emit: Callable[[bytes], None] | None,
           capture: bytearray | None, capture_limit: int, depth: int,
           template_digest=None) -> None:
    """Read or skip one GGUF metadata value, feeding canonical bytes to `emit`."""
    if vtype not in _GGUF_TYPES:
        raise _BadHeader(f"unknown GGUF metadata value type {vtype}")
    if vtype in _SCALAR_SIZE:
        raw = reader.read(_SCALAR_SIZE[vtype], "metadata scalar")
        if emit is not None:
            emit(raw)
        if capture is not None and len(capture) < capture_limit:
            capture.extend(raw[:capture_limit - len(capture)])
        return
    if vtype == _GGUF_STRING:
        length = reader.u64("metadata string length")
        if length > MAX_STRING_BYTES:
            raise _BadHeader("GGUF metadata string is too large")
        if emit is not None:
            emit(struct.pack("<Q", length))
        remaining = length
        while remaining:
            part = reader.read(min(remaining, 256 * 1024), "metadata string")
            if emit is not None:
                emit(part)
            if capture is not None and len(capture) < capture_limit:
                capture.extend(part[:capture_limit - len(capture)])
            if template_digest is not None:
                template_digest.update(part)
            remaining -= len(part)
        return
    # array
    elem_type = reader.u32("metadata array element type")
    if elem_type not in _GGUF_TYPES:
        raise _BadHeader(f"unknown GGUF array element type {elem_type}")
    count = reader.u64("metadata array count")
    if count > MAX_ARRAY_ITEMS:
        raise _BadHeader("GGUF metadata array is too large")
    if depth >= MAX_DEPTH:
        raise _BadHeader("GGUF metadata arrays are nested too deep")
    if emit is not None:
        emit(struct.pack("<I", elem_type) + struct.pack("<Q", count))
    if elem_type in _SCALAR_SIZE:
        total = count * _SCALAR_SIZE[elem_type]
        if total > reader.limit - reader.used:
            raise _BadHeader("GGUF header is too large")
        reader.stream(total, emit)
        return
    for _ in range(count):
        _value(reader, elem_type, emit, None, 0, depth + 1)


def _gguf_int(raw: bytearray, vtype: int) -> int | None:
    fmt = _SCALAR_FORMAT.get(vtype)
    if fmt is None or len(raw) != struct.calcsize(fmt):
        return None
    return struct.unpack(fmt, raw)[0]


def _parse_gguf(handle, out: GGUFHeader) -> None:
    reader = _Reader(handle, MAX_GGUF_HEADER_BYTES)
    magic = reader.read(4, "magic")
    if magic != b"GGUF":
        raise _BadHeader("not a GGUF file (bad magic)")
    version = reader.u32("format version")
    if version not in (2, 3):
        raise _BadHeader(f"unsupported GGUF format version {version}")
    tensor_count = reader.u64("tensor count")
    metadata_count = reader.u64("metadata key count")
    if tensor_count > MAX_TENSOR_COUNT:
        raise _BadHeader("GGUF tensor count is too large")
    if metadata_count > MAX_METADATA_KEYS:
        raise _BadHeader("GGUF metadata key count is too large")
    out.version = version
    out.tensor_count = tensor_count
    out.metadata_key_count = metadata_count

    tokenizer_digest = hashlib.sha256()
    config_digest = hashlib.sha256()
    template_digest = hashlib.sha256()
    tokenizer_entries = 0
    config_entries = 0
    template_found = False
    seen: set[str] = set()
    architecture = ""
    name = ""
    file_type: int | None = None
    parameter_count: int | None = None
    license_text = ""
    source = ""
    revision = ""
    general_type = ""
    base_model = ""
    merge = False
    lora_rank: int | None = None

    for _ in range(metadata_count):
        key_length = reader.u64("metadata key length")
        if key_length == 0 or key_length > MAX_KEY_BYTES:
            raise _BadHeader("GGUF metadata key is invalid or too large")
        key_bytes = reader.read(key_length, "metadata key")
        try:
            key = key_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise _BadHeader("GGUF metadata key is not UTF-8") from None
        if key in seen:
            raise _BadHeader("duplicate GGUF metadata key")
        seen.add(key)
        vtype = reader.u32("metadata value type")
        if vtype not in _GGUF_TYPES:
            raise _BadHeader(f"unknown GGUF metadata value type {vtype}")

        is_tokenizer = key.startswith("tokenizer.")
        group_digest = None
        if is_tokenizer and key != "tokenizer.chat_template":
            group_digest = tokenizer_digest
            tokenizer_entries += 1
        elif not is_tokenizer:
            group_digest = config_digest
            config_entries += 1
        if group_digest is not None:
            group_digest.update(struct.pack("<I", len(key_bytes)))
            group_digest.update(key_bytes)
            group_digest.update(struct.pack("<I", vtype))

        capture: bytearray | None = None
        capture_limit = 0
        template_for_key = None
        string_keys = ("general.architecture", "general.name", "general.license",
                       "general.license.name", "general.source.url",
                       "general.source.huggingface.repository", "general.url",
                       "general.revision", "general.type", "general.base_model.0.name",
                       "general.base_model.name", "general.base_model.0.url")
        scalar_keys = ("general.file_type", "general.parameter_count", "llama.parameter_count",
                       "general.merge", "general.is_merge", "general.adapter.lora_rank",
                       "general.lora_rank", "general.adapter.rank")
        if key in string_keys:
            if vtype == _GGUF_STRING:
                capture, capture_limit = bytearray(), MAX_KEY_BYTES
        elif key in scalar_keys:
            if vtype in _SCALAR_FORMAT or vtype == _GGUF_BOOL:
                capture, capture_limit = bytearray(), 8
        elif key == "tokenizer.chat_template":
            if vtype != _GGUF_STRING:
                raise _BadHeader("GGUF chat template is not a string")
            template_found = True
            template_for_key = template_digest

        _value(reader, vtype, group_digest.update if group_digest is not None else None,
               capture, capture_limit, 0, template_for_key)

        if capture is not None:
            if key in ("general.architecture", "general.name"):
                architecture_text = _clean(capture.decode("utf-8", "replace"))
                if key == "general.architecture":
                    architecture = architecture_text
                else:
                    name = architecture_text
            elif key in ("general.license", "general.license.name"):
                text = _clean(capture.decode("utf-8", "replace"), 256)
                if text and (key == "general.license.name" or not license_text):
                    license_text = text
            elif key == "general.source.huggingface.repository":
                text = _clean(capture.decode("utf-8", "replace"), 256)
                if text:
                    source = "hf:" + text
            elif key in ("general.source.url", "general.url"):
                text = _clean(capture.decode("utf-8", "replace"), 256)
                if text and not source:
                    source = text
            elif key == "general.revision":
                revision = _clean(capture.decode("utf-8", "replace"), 128)
            elif key == "general.type":
                general_type = _clean(capture.decode("utf-8", "replace"), 64).lower()
            elif key in ("general.base_model.0.name", "general.base_model.name"):
                text = _clean(capture.decode("utf-8", "replace"), 256)
                if text and not base_model:
                    base_model = text
            elif key in ("general.merge", "general.is_merge"):
                found = capture[0] != 0 if vtype == _GGUF_BOOL and capture else _gguf_int(capture, vtype)
                merge = bool(found)
            elif key == "general.file_type":
                file_type = _gguf_int(capture, vtype)
            elif key in ("general.parameter_count", "llama.parameter_count"):
                found = _gguf_int(capture, vtype)
                if found is not None and (key == "general.parameter_count" or parameter_count is None):
                    parameter_count = found
            elif key in ("general.adapter.lora_rank", "general.lora_rank", "general.adapter.rank"):
                found = _gguf_int(capture, vtype)
                if found is not None and 0 <= found <= 1_000_000:
                    lora_rank = found

    # Tensor info entries are part of the header. Read and discard them so a
    # truncated header fails; tensor data itself is left unread.
    for _ in range(tensor_count):
        name_length = reader.u64("tensor name length")
        if name_length == 0 or name_length > MAX_KEY_BYTES:
            raise _BadHeader("GGUF tensor name is invalid or too large")
        reader.read(name_length, "tensor name")
        dims = reader.u32("tensor rank")
        if dims > MAX_DIMS:
            raise _BadHeader("GGUF tensor rank is too large")
        reader.read(dims * 8, "tensor dimensions")
        reader.u32("tensor type")
        reader.u64("tensor offset")

    out.architecture = architecture
    out.name = name
    out.file_type = file_type
    out.quant = GGUF_FILE_TYPES.get(file_type, "") if file_type is not None else ""
    out.parameter_count = parameter_count
    out.license = license_text
    out.source = source
    out.revision = revision
    out.general_type = general_type
    out.base_model = base_model
    out.merge = merge
    out.lora_rank = lora_rank
    out.chat_template_sha256 = template_digest.hexdigest() if template_found else ""
    out.tokenizer_sha256 = tokenizer_digest.hexdigest() if tokenizer_entries else ""
    out.config_sha256 = config_digest.hexdigest() if config_entries else ""


def read_gguf(path: str | Path) -> GGUFHeader:
    """Read a GGUF header with bounds and return GGUFHeader. Never raises on bad input."""
    out = GGUFHeader(path=str(path))
    try:
        with open(path, "rb") as handle:
            _parse_gguf(handle, out)
    except _BadHeader as exc:
        out.error = str(exc)[:160]
        return out
    except OSError as exc:
        out.error = f"cannot read file: {exc.strerror or exc}"[:160]
        return out
    try:
        out.size, out.sha256 = stream_sha256(path)
    except OSError as exc:
        out.error = f"cannot hash file: {exc.strerror or exc}"[:160]
    return out


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str):
    raise ValueError(f"invalid JSON constant {value}")


def _json_object(raw: bytes, what: str) -> dict:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _BadHeader(f"{what} is not valid UTF-8") from None
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (ValueError, RecursionError) as exc:
        raise _BadHeader(f"{what} is not valid JSON: {str(exc)[:80]}") from None
    if not isinstance(data, dict):
        raise _BadHeader(f"{what} is not a JSON object")
    return data


def _bounded_bytes(path: Path, limit: int = MAX_JSON_BYTES) -> bytes | None:
    """Read a regular file of at most `limit` bytes, or None."""
    try:
        st = path.stat()
        if not statmod.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        return None
    return raw if len(raw) <= limit else None


def _sidecar_sha256(path: Path) -> str:
    raw = _bounded_bytes(path)
    return hashlib.sha256(raw).hexdigest() if raw is not None else ""


def _sidecar_template_sha256(path: Path) -> str:
    raw = _bounded_bytes(path)
    if raw is None:
        return ""
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return ""
    if not isinstance(data, dict):
        return ""
    return template_sha256(data.get("chat_template"))


def _parse_safetensors(handle, size: int, out: SafetensorsHeader):
    if size < 8:
        raise _BadHeader("truncated safetensors header: missing length")
    length_bytes = handle.read(8)
    if len(length_bytes) != 8:
        raise _BadHeader("truncated safetensors header: missing length")
    header_length = struct.unpack("<Q", length_bytes)[0]
    if header_length == 0:
        raise _BadHeader("safetensors header length is zero")
    if header_length > MAX_SAFETENSORS_HEADER_BYTES:
        raise _BadHeader("safetensors header is too large")
    if header_length > size - 8:
        raise _BadHeader("truncated safetensors header: length exceeds file size")
    raw = handle.read(header_length)
    if len(raw) != header_length:
        raise _BadHeader("truncated safetensors header")
    header = _json_object(raw, "safetensors header")
    data_size = size - 8 - header_length

    metadata_keys: list[str] = []
    quant = ""
    base_model = ""
    merge = False
    lora_rank: int | None = None
    adapter_type = ""
    if "__metadata__" in header:
        metadata = header["__metadata__"]
        if not isinstance(metadata, dict):
            raise _BadHeader("safetensors __metadata__ is not an object")
        if len(metadata) > MAX_METADATA_KEYS:
            raise _BadHeader("safetensors metadata key count is too large")
        for key, value in metadata.items():
            if not isinstance(key, str) or not key or len(key.encode("utf-8")) > MAX_KEY_BYTES:
                raise _BadHeader("safetensors metadata key is invalid or too large")
            if not isinstance(value, str):
                raise _BadHeader("safetensors metadata value is not a string")
            if len(value.encode("utf-8")) > MAX_STRING_BYTES:
                raise _BadHeader("safetensors metadata value is too large")
            metadata_keys.append(key)
            lower = key.lower()
            if not quant and lower in _QUANT_KEYS:
                quant = _clean(value, 64)
            elif lower in ("base_model", "base_model_name_or_path") and not base_model:
                base_model = _clean(value, 256)
            elif lower in ("merge", "merged"):
                merge = value.strip().lower() in ("1", "true", "yes", "on")
            elif lower in ("lora_rank", "lora.rank", "r") and lora_rank is None:
                text = value.strip()
                if text.isdigit() and int(text) <= 1_000_000:
                    lora_rank = int(text)
            elif lower in ("peft_type", "adapter_type", "general.type") and not adapter_type:
                adapter_type = _clean(value, 64).lower()
        metadata_keys.sort()

    dtypes: set[str] = set()
    ranges: list[tuple[int, int]] = []
    total = 0
    tensor_count = 0
    for name, entry in header.items():
        if name == "__metadata__":
            continue
        tensor_count += 1
        if tensor_count > MAX_SAFETENSORS_TENSORS:
            raise _BadHeader("safetensors tensor count is too large")
        if not isinstance(name, str) or not name or len(name.encode("utf-8")) > MAX_TENSOR_NAME_BYTES:
            raise _BadHeader("safetensors tensor name is invalid or too large")
        if not isinstance(entry, dict):
            raise _BadHeader("safetensors tensor entry is not an object")
        dtype = entry.get("dtype")
        if not isinstance(dtype, str) or not _DTYPE_RE.fullmatch(dtype):
            raise _BadHeader("safetensors tensor dtype is invalid")
        shape = entry.get("shape")
        if not isinstance(shape, list) or len(shape) > MAX_DIMS:
            raise _BadHeader("safetensors tensor shape is invalid")
        for dim in shape:
            if isinstance(dim, bool) or not isinstance(dim, int) or not 0 <= dim < 2 ** 63:
                raise _BadHeader("safetensors tensor shape is invalid")
        offsets = entry.get("data_offsets")
        if not isinstance(offsets, list) or len(offsets) != 2:
            raise _BadHeader("safetensors tensor offsets are invalid")
        start, end = offsets
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (start, end)):
            raise _BadHeader("safetensors tensor offsets are invalid")
        if start < 0 or end < start:
            raise _BadHeader("safetensors tensor offsets are invalid")
        if end > data_size:
            raise _BadHeader("truncated safetensors data: offsets exceed file size")
        dtypes.add(dtype)
        ranges.append((start, end))
        total += end - start
        if total > data_size:
            raise _BadHeader("safetensors tensor data ranges overlap or exceed file size")

    ranges.sort()
    for (_, previous_end), (next_start, _) in zip(ranges, ranges[1:]):
        if next_start < previous_end:
            raise _BadHeader("safetensors tensor data ranges overlap")

    out.header_length = header_length
    out.tensor_count = tensor_count
    out.dtypes = sorted(dtypes)
    out.total_tensor_bytes = total
    out.metadata_keys = metadata_keys
    out.quant = quant
    out.base_model = base_model
    out.merge = merge
    out.lora_rank = lora_rank
    out.adapter_type = adapter_type


def read_safetensors(path: str | Path, *, sidecars: bool = True) -> SafetensorsHeader:
    """Read a safetensors header with bounds and return SafetensorsHeader.

    Only the 8-byte header length and the JSON header bytes are read from the
    model file. Sibling config.json and tokenizer_config.json are hashed when
    `sidecars` is true. Never raises on bad input.
    """
    out = SafetensorsHeader(path=str(path))
    try:
        with open(path, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            _parse_safetensors(handle, size, out)
        out.size = size
    except _BadHeader as exc:
        out.error = str(exc)[:160]
        return out
    except OSError as exc:
        out.error = f"cannot read file: {exc.strerror or exc}"[:160]
        return out
    if sidecars:
        folder = Path(path).parent
        out.config_sha256 = _sidecar_sha256(folder / "config.json")
        out.chat_template_sha256 = _sidecar_template_sha256(folder / "tokenizer_config.json")
    return out
