"""Model header readers: bounded GGUF and safetensors parsing, hashes only."""
import dataclasses
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "host"))

from photophore_host import modelheaders  # noqa: E402

TEMPLATE_TEXT = "{{ bos_token }} SECRET_TEMPLATE_TEXT {{ .Prompt }}"


def _gstr(value: bytes) -> bytes:
    return struct.pack("<Q", len(value)) + value


def _kv(key: str, vtype: int, value: bytes) -> bytes:
    return _gstr(key.encode()) + struct.pack("<I", vtype) + value


def _gstr_value(value: bytes) -> bytes:
    return _gstr(value)


def _garr(elem_type: int, values: list[bytes]) -> bytes:
    return (struct.pack("<I", elem_type) + struct.pack("<Q", len(values))
            + b"".join(values))


def make_gguf(*, version: int = 3, metadata_count: int | None = None,
              tensor_count: int = 1, metadata: list[bytes] | None = None,
              tensor_info: bytes | None = None, data: bytes = b"\x00" * 64) -> bytes:
    if metadata is None:
        metadata = [
            _kv("general.architecture", 8, _gstr_value(b"llama")),
            _kv("general.name", 8, _gstr_value(b"test-model")),
            _kv("general.file_type", 4, struct.pack("<I", 15)),
            _kv("general.parameter_count", 10, struct.pack("<Q", 7_000_000_000)),
            _kv("tokenizer.chat_template", 8, _gstr_value(TEMPLATE_TEXT.encode())),
            _kv("tokenizer.ggml.model", 8, _gstr_value(b"gpt2")),
            _kv("tokenizer.ggml.tokens", 9, _garr(8, [_gstr_value(b"a"), _gstr_value(b"b")])),
            _kv("tokenizer.ggml.scores", 9, _garr(6, [struct.pack("<f", 0.0), struct.pack("<f", -1.0)])),
        ]
    if tensor_info is None:
        tensor_info = (_gstr(b"blk.0.weight") + struct.pack("<I", 2)
                       + struct.pack("<QQ", 4, 4) + struct.pack("<I", 0) + struct.pack("<Q", 0))
    count = len(metadata) if metadata_count is None else metadata_count
    header = (b"GGUF" + struct.pack("<I", version) + struct.pack("<Q", tensor_count)
              + struct.pack("<Q", count) + b"".join(metadata))
    if tensor_count == 1:
        header += tensor_info
    return header + data


def make_safetensors(header: dict | bytes, data: bytes = b"") -> bytes:
    raw = header if isinstance(header, bytes) else json.dumps(header, separators=(",", ":")).encode()
    return struct.pack("<Q", len(raw)) + raw + data


def _safetensors_file(tmp_path, data_len: int = 16) -> tuple[Path, dict, bytes, bytes]:
    header = {
        "weight": {"dtype": "BF16", "shape": [2, 2], "data_offsets": [0, data_len // 2]},
        "bias": {"dtype": "F32", "shape": [2], "data_offsets": [data_len // 2, data_len]},
        "__metadata__": {"format": "pt", "quant_type": "Q4_K_M", "note": "x"},
    }
    raw = json.dumps(header, separators=(",", ":")).encode()
    data = b"\xab" * data_len
    path = tmp_path / "model.safetensors"
    path.write_bytes(make_safetensors(header, data))
    return path, header, raw, data


# ------------------------------------------------------------------- GGUF

def test_valid_gguf_returns_metadata_quant_hashes_size_and_sha256(tmp_path):
    blob = make_gguf()
    path = tmp_path / "model.gguf"
    path.write_bytes(blob)
    result = modelheaders.read_gguf(path)
    assert result.error == ""
    assert result.version == 3
    assert result.tensor_count == 1
    assert result.metadata_key_count == 8
    assert result.architecture == "llama"
    assert result.name == "test-model"
    assert result.file_type == 15
    assert result.quant == "Q4_K_M"
    assert result.parameter_count == 7_000_000_000
    assert result.chat_template_sha256 == hashlib.sha256(TEMPLATE_TEXT.encode()).hexdigest()
    assert len(result.tokenizer_sha256) == 64
    assert len(result.config_sha256) == 64
    assert result.size == len(blob)
    assert result.sha256 == hashlib.sha256(blob).hexdigest()
    rendered = json.dumps(dataclasses.asdict(result))
    assert TEMPLATE_TEXT not in rendered
    assert "SECRET_TEMPLATE_TEXT" not in repr(result)


def test_stream_sha256_reads_in_chunks(tmp_path):
    blob = make_gguf()
    path = tmp_path / "model.gguf"
    path.write_bytes(blob)
    size, digest = modelheaders.stream_sha256(path, chunk_size=17)
    assert size == len(blob)
    assert digest == hashlib.sha256(blob).hexdigest()


def test_gguf_bad_magic_fails_cleanly(tmp_path):
    path = tmp_path / "bad.gguf"
    path.write_bytes(b"NOPE" + b"\x00" * 40)
    result = modelheaders.read_gguf(path)
    assert result.error and "magic" in result.error
    assert result.sha256 == ""


def test_gguf_truncated_header_fails_cleanly(tmp_path):
    blob = make_gguf()
    path = tmp_path / "truncated.gguf"
    path.write_bytes(blob[:40])
    result = modelheaders.read_gguf(path)
    assert result.error and "truncated" in result.error


def test_gguf_absurd_string_length_fails_cleanly(tmp_path):
    metadata = [_kv("general.name", 8, struct.pack("<Q", 1 << 50))]
    path = tmp_path / "absurd.gguf"
    path.write_bytes(make_gguf(metadata=metadata, tensor_count=0))
    result = modelheaders.read_gguf(path)
    assert result.error and "too large" in result.error


def test_gguf_absurd_counts_fail_cleanly(tmp_path):
    path = tmp_path / "counts.gguf"
    path.write_bytes(make_gguf(metadata_count=1 << 50, tensor_count=0))
    assert "too large" in modelheaders.read_gguf(path).error
    path.write_bytes(make_gguf(metadata=[], metadata_count=0, tensor_count=1 << 50))
    assert "too large" in modelheaders.read_gguf(path).error


def test_gguf_truncated_tensor_info_fails_cleanly(tmp_path):
    path = tmp_path / "short.gguf"
    path.write_bytes(make_gguf(metadata=[], metadata_count=0, tensor_count=1, tensor_info=b"", data=b""))
    result = modelheaders.read_gguf(path)
    assert result.error and "truncated" in result.error


def test_gguf_unsupported_version_fails_cleanly(tmp_path):
    path = tmp_path / "v9.gguf"
    path.write_bytes(make_gguf(version=9))
    result = modelheaders.read_gguf(path)
    assert result.error and "version" in result.error


# ------------------------------------------------------------- safetensors

def test_valid_safetensors_returns_counts_dtypes_and_metadata_keys(tmp_path):
    path, _, raw, data = _safetensors_file(tmp_path)
    result = modelheaders.read_safetensors(path)
    assert result.error == ""
    assert result.size == len(path.read_bytes())
    assert result.header_length == len(raw)
    assert result.tensor_count == 2
    assert result.dtypes == ["BF16", "F32"]
    assert result.total_tensor_bytes == len(data)
    assert result.metadata_keys == ["format", "note", "quant_type"]
    assert result.quant == "Q4_K_M"
    assert result.chat_template_sha256 == ""
    assert result.config_sha256 == ""


def test_safetensors_reads_only_header_bytes(tmp_path, monkeypatch):
    path, _, raw, _ = _safetensors_file(tmp_path, data_len=4096)
    real_open = open
    reads = []

    class Counting:
        def __init__(self, handle):
            self.handle = handle
            self.count = 0

        def read(self, n=-1):
            chunk = self.handle.read(n)
            self.count += len(chunk)
            return chunk

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self.handle.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(self.handle, name)

    def counting_open(file, mode="rb", *args, **kwargs):
        wrapper = Counting(real_open(file, mode, *args, **kwargs))
        reads.append((str(file), wrapper))
        return wrapper

    monkeypatch.setattr(modelheaders, "open", counting_open, raising=False)
    result = modelheaders.read_safetensors(path)
    assert result.error == ""
    assert len(reads) == 1
    assert reads[0][0] == str(path)
    assert reads[0][1].count == 8 + len(raw)


def test_safetensors_absurd_header_length_fails_cleanly(tmp_path):
    path = tmp_path / "huge.safetensors"
    path.write_bytes(struct.pack("<Q", 1 << 40) + b"{}")
    result = modelheaders.read_safetensors(path)
    assert result.error and "too large" in result.error


def test_safetensors_truncated_header_fails_cleanly(tmp_path):
    path = tmp_path / "short.safetensors"
    path.write_bytes(struct.pack("<Q", 100) + b"{}")
    result = modelheaders.read_safetensors(path)
    assert result.error and "truncated" in result.error
    path.write_bytes(b"\x01\x02\x03")
    result = modelheaders.read_safetensors(path)
    assert result.error and "truncated" in result.error


def test_safetensors_bad_json_fails_cleanly(tmp_path):
    path = tmp_path / "bad.safetensors"
    path.write_bytes(make_safetensors(b"{not json"))
    result = modelheaders.read_safetensors(path)
    assert result.error and "JSON" in result.error


@pytest.mark.parametrize("header,error", [
    ({"weight": {"dtype": "F32", "shape": [2], "data_offsets": [0, 100]}}, "truncated"),
    ({"weight": {"dtype": "F32", "shape": [2], "data_offsets": [5, 4]}}, "offsets"),
    ({"weight": {"dtype": "bad dtype", "shape": [2], "data_offsets": [0, 8]}}, "dtype"),
    ({"weight": {"dtype": "F32", "shape": [-1], "data_offsets": [0, 8]}}, "shape"),
    ({"a": {"dtype": "F32", "shape": [2], "data_offsets": [0, 4]},
      "b": {"dtype": "F32", "shape": [2], "data_offsets": [2, 6]}}, "overlap"),
    ({"__metadata__": ["not", "an", "object"]}, "metadata"),
])
def test_safetensors_malformed_header_fails_cleanly(tmp_path, header, error):
    path = tmp_path / "bad.safetensors"
    path.write_bytes(make_safetensors(header, b"\x00" * 8))
    result = modelheaders.read_safetensors(path)
    assert result.error and error in result.error


def test_safetensors_reads_sibling_template_and_config_hashes(tmp_path):
    path, _, _, _ = _safetensors_file(tmp_path)
    config_bytes = b'{"model_type":"llama","hidden_size":16}'
    template_bytes = json.dumps({"chat_template": TEMPLATE_TEXT, "model_max_length": 128}).encode()
    (tmp_path / "config.json").write_bytes(config_bytes)
    (tmp_path / "tokenizer_config.json").write_bytes(template_bytes)
    result = modelheaders.read_safetensors(path)
    assert result.error == ""
    assert result.config_sha256 == hashlib.sha256(config_bytes).hexdigest()
    assert result.chat_template_sha256 == hashlib.sha256(TEMPLATE_TEXT.encode()).hexdigest()
    rendered = json.dumps(dataclasses.asdict(result))
    assert TEMPLATE_TEXT not in rendered
    assert "SECRET_TEMPLATE_TEXT" not in rendered


def test_safetensors_bad_sidecar_leaves_hash_empty(tmp_path):
    path, _, _, _ = _safetensors_file(tmp_path)
    (tmp_path / "tokenizer_config.json").write_bytes(b"{broken")
    result = modelheaders.read_safetensors(path)
    assert result.error == ""
    assert result.chat_template_sha256 == ""
    assert result.config_sha256 == ""
