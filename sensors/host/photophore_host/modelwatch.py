"""Walk configured model directories and report model.artifact events.

Only metadata and hashes leave a model file. The header readers in
`modelheaders.py` parse GGUF and safetensors headers with strict bounds, and
the whole file is hashed in streamed chunks. Template text, prompts, tensor
data and file contents are never stored or sent.

The walk is bounded by `model_watch_max` files and `MAX_WALK_DIRS` folders.
Files larger than `model_max_bytes` are reported as errors, not hashed. A
malformed file becomes an event with a bounded `error` value; it never stops
the pass. Unchanged files reuse the stored record and are not hashed again
until their size, mtime or a known sidecar changes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat as statmod
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import modelheaders

MAX_MODEL_DIRS = 16
MAX_WALK_DIRS = 500
MAX_ADAPTERS = 20
MAX_LIST = 64
MAX_PATH = 256
MAX_TEXT = 256
DEFAULT_MAX_FILES = 500
DEFAULT_MAX_BYTES = 256 * 1024 ** 3
STATE_FILE = "model-artifacts.json"
REFRESH_S = 86400  # tell the hub the same artifact again once a day
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".cache"}
MODEL_SUFFIXES = {".gguf": "gguf", ".safetensors": "safetensors", ".onnx": "onnx"}
ADAPTER_CONFIG = "adapter_config.json"
ADAPTER_MODEL_NAMES = ("adapter_model.safetensors", "adapter_model.bin", "adapter_model.gguf")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class Result:
    events: list = field(default_factory=list)
    files: int = 0
    errors: int = 0
    checked: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    capped: bool = False
    error: str = ""


def _clean(value: str, limit: int = MAX_TEXT) -> str:
    return _CTRL.sub(" ", str(value or ""))[:limit].strip()


def _list_text(items, limit: int = MAX_LIST, size: int = MAX_TEXT) -> list[str]:
    out: list[str] = []
    for item in items if isinstance(items, (list, tuple)) else ():
        if isinstance(item, str):
            text = _clean(item, size)
            if text and text not in out:
                out.append(text)
                if len(out) >= limit:
                    break
    return out


def _stat_identity(path: Path) -> tuple | None:
    try:
        st = path.stat()
    except OSError:
        return None
    if not statmod.S_ISREG(st.st_mode):
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _bounded_read(path: Path, limit: int = modelheaders.MAX_JSON_BYTES) -> bytes | None:
    try:
        st = path.stat()
        if not statmod.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        return None
    return raw if len(raw) <= limit else None


def _no_constants(value: str):
    raise ValueError(f"invalid JSON constant {value}")


def _adapter_config(path: Path) -> dict:
    """Read adapter_config.json metadata. Hashes only, never the file contents."""
    out = {"error": "", "hash": "", "base_hash": "", "base_model": "",
           "lora_rank": None, "adapter_type": "", "merge": False}
    try:
        st = path.stat()
    except OSError:
        return out
    if not statmod.S_ISREG(st.st_mode):
        return out
    if st.st_size > modelheaders.MAX_JSON_BYTES:
        out["error"] = "adapter_config.json is too large"
        return out
    try:
        raw = path.read_bytes()
    except OSError as exc:
        out["error"] = f"cannot read adapter_config.json: {exc.strerror or exc}"
        return out
    out["hash"] = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_no_constants)
    except (ValueError, UnicodeDecodeError, RecursionError):
        out["error"] = "adapter_config.json is not valid JSON"
        return out
    if not isinstance(data, dict):
        out["error"] = "adapter_config.json is not a JSON object"
        return out
    base = data.get("base_model_name_or_path") or data.get("base_model")
    if isinstance(base, str) and base.strip():
        out["base_model"] = _clean(base, 256)
        out["base_hash"] = hashlib.sha256(base.strip().encode("utf-8")).hexdigest()
    explicit = data.get("base_model_sha256")
    if isinstance(explicit, str) and _HEX64.fullmatch(explicit.lower()):
        out["base_hash"] = explicit.lower()
    rank = data.get("r") if "r" in data else data.get("lora_rank")
    if isinstance(rank, int) and not isinstance(rank, bool) and 0 <= rank <= 1_000_000:
        out["lora_rank"] = rank
    adapter_type = data.get("peft_type") or data.get("adapter_type")
    if isinstance(adapter_type, str):
        out["adapter_type"] = _clean(adapter_type, 64).lower()
    out["merge"] = data.get("merge") is True or data.get("merged") is True
    return out


def _file_hash(path: Path) -> tuple[int, str]:
    return modelheaders.stream_sha256(path)


def _sidecars_for(candidate: Path, fmt: str) -> list[Path]:
    if candidate.is_dir():
        return []
    folder = candidate.parent
    names: list[str] = [ADAPTER_CONFIG, *ADAPTER_MODEL_NAMES]
    if fmt == "safetensors":
        names += ["config.json", "tokenizer_config.json"]
    return [folder / name for name in names]


def _identity(candidate: Path, fmt: str) -> list | None:
    main = candidate / "model_index.json" if candidate.is_dir() else candidate
    main_id = _stat_identity(main)
    if main_id is None:
        return None
    sidecars = [[str(p), list(_stat_identity(p)) if _stat_identity(p) else None]
                for p in _sidecars_for(candidate, fmt)]
    return [list(main_id), sidecars]


def _walk(directory: Path, limit: int, result: Result) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    visited = 0

    def ignore(_exc: OSError) -> None:
        return None

    for root, dirs, names in os.walk(directory, topdown=True, onerror=ignore, followlinks=False):
        visited += 1
        if visited > MAX_WALK_DIRS:
            result.capped = True
            break
        root_path = Path(root)
        dirs[:] = sorted(d for d in dirs
                         if d not in SKIP_DIRS and not (root_path / d).is_symlink())
        sorted_names = sorted(names)
        if "model_index.json" in sorted_names and not root_path.is_symlink():
            key = str(root_path)
            if key not in seen:
                if len(found) >= limit:
                    result.capped = True
                    break
                found.append(root_path)
                seen.add(key)
            dirs[:] = []
            continue
        for name in sorted_names:
            if name.startswith("."):
                continue
            if Path(name).suffix.lower() not in MODEL_SUFFIXES:
                continue
            path = root_path / name
            if path.is_symlink() or not path.is_file():
                continue
            key = str(path)
            if key in seen:
                continue
            if len(found) >= limit:
                result.capped = True
                return found
            found.append(path)
            seen.add(key)
    return found


def _base_data(candidate: Path, fmt: str, st: os.stat_result) -> dict:
    return {
        "format": fmt, "path": _clean(str(candidate), MAX_PATH), "size": int(st.st_size),
        "mtime": int(st.st_mtime), "downloaded_at": "", "source": "", "family": "",
        "revision": "", "license": "", "model_id": "", "sha256": "",
        "chat_template_sha256": "", "tokenizer_sha256": "", "config_sha256": "",
        "quant": "", "tensor_count": 0, "metadata_key_count": 0, "header_length": 0,
        "file_type": None, "version": 0, "parameter_count": None, "dtypes": [],
        "total_tensor_bytes": 0, "metadata_keys": [], "architecture": "", "name": "",
        "adapter": False, "adapter_files": [], "adapter_hashes": [],
        "adapter_base_model_sha256": "", "adapter_type": "", "merge": False,
        "lora_rank": None, "error": "",
    }


def _malformed(data: dict, error: str) -> tuple[str, str, dict]:
    data["error"] = _clean(error, 160)
    return "medium", f"Malformed model artifact: {data['path']}", data


def _artifact_record(candidate: Path, st: os.stat_result, max_bytes: int) -> tuple[str, str, dict]:
    is_dir = candidate.is_dir()
    if is_dir:
        fmt = "diffusers"
    else:
        fmt = MODEL_SUFFIXES.get(candidate.suffix.lower(), "")
    data = _base_data(candidate, fmt, st)
    if is_dir and st.st_size > max_bytes:
        return _malformed(data, "model artifact is larger than model_max_bytes")
    if not is_dir and st.st_size > max_bytes:
        return _malformed(data, "model file is larger than model_max_bytes")

    base_merge = False
    base_model = ""
    lora_rank = None
    adapter_flag = False
    adapter_type = ""

    if fmt == "gguf":
        header = modelheaders.read_gguf(candidate)
        if header.error:
            return _malformed(data, header.error)
        if header.size > max_bytes:
            return _malformed(data, "model file is larger than model_max_bytes")
        data.update({
            "size": header.size, "sha256": header.sha256, "version": header.version,
            "tensor_count": header.tensor_count, "metadata_key_count": header.metadata_key_count,
            "architecture": header.architecture, "name": header.name,
            "file_type": header.file_type, "quant": header.quant,
            "parameter_count": header.parameter_count, "license": header.license,
            "source": header.source, "revision": header.revision,
            "family": header.architecture,
            "chat_template_sha256": header.chat_template_sha256,
            "tokenizer_sha256": header.tokenizer_sha256, "config_sha256": header.config_sha256,
        })
        data["model_id"] = _clean(header.name or candidate.stem, 128)
        base_merge, base_model = header.merge, header.base_model
        lora_rank = header.lora_rank
        adapter_flag = header.general_type in ("adapter", "lora")
        adapter_type = header.general_type
    elif fmt == "safetensors":
        header = modelheaders.read_safetensors(candidate)
        if header.error:
            return _malformed(data, header.error)
        try:
            size, digest = _file_hash(candidate)
        except OSError as exc:
            return _malformed(data, f"cannot hash file: {exc.strerror or exc}")
        if size > max_bytes:
            return _malformed(data, "model file is larger than model_max_bytes")
        data.update({
            "size": size, "sha256": digest, "header_length": header.header_length,
            "tensor_count": header.tensor_count, "dtypes": _list_text(header.dtypes, 32, 32),
            "total_tensor_bytes": header.total_tensor_bytes,
            "metadata_keys": _list_text(header.metadata_keys, MAX_LIST, 128),
            "quant": header.quant, "chat_template_sha256": header.chat_template_sha256,
            "config_sha256": header.config_sha256, "family": "",
        })
        data["model_id"] = _clean(candidate.stem, 128)
        base_merge, base_model = header.merge, header.base_model
        lora_rank = header.lora_rank
        adapter_type = header.adapter_type
        adapter_flag = header.adapter_type in ("adapter", "lora", "peft")
    elif fmt == "onnx":
        try:
            size, digest = _file_hash(candidate)
        except OSError as exc:
            return _malformed(data, f"cannot hash file: {exc.strerror or exc}")
        if size > max_bytes:
            return _malformed(data, "model file is larger than model_max_bytes")
        data.update({"size": size, "sha256": digest})
        data["model_id"] = _clean(candidate.stem, 128)
    elif fmt == "diffusers":
        main = candidate / "model_index.json"
        raw = _bounded_read(main)
        if raw is None:
            return _malformed(data, "model_index.json is missing or too large")
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_no_constants)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _malformed(data, "model_index.json is not valid JSON")
        if not isinstance(parsed, dict):
            return _malformed(data, "model_index.json is not a JSON object")
        digest = hashlib.sha256(raw).hexdigest()
        data.update({"size": len(raw), "sha256": digest, "config_sha256": digest,
                     "family": "diffusers"})
        data["model_id"] = _clean(candidate.name, 128)
    else:
        return _malformed(data, "unsupported model format")

    # Adapters and merge metadata: adapter_config.json beside the artifact, or
    # the format's own metadata. Only hashes leave the config file.
    folder = candidate if is_dir else candidate.parent
    adapter_files: list[str] = []
    adapter_hashes: list[str] = []
    config_path = folder / ADAPTER_CONFIG
    base_hash = ""
    if config_path.is_file() and not config_path.is_symlink():
        cfg = _adapter_config(config_path)
        if cfg["hash"]:
            adapter_files.append(_clean(str(config_path), MAX_PATH))
            adapter_hashes.append(cfg["hash"])
        if cfg["error"]:
            return _malformed(data, cfg["error"])
        adapter_flag = True
        if cfg["base_hash"]:
            base_hash = cfg["base_hash"]
        if cfg["base_model"] and not base_model:
            base_model = cfg["base_model"]
        if cfg["lora_rank"] is not None:
            lora_rank = cfg["lora_rank"]
        if cfg["adapter_type"]:
            adapter_type = cfg["adapter_type"]
        if cfg["merge"]:
            base_merge = True
        for name in ADAPTER_MODEL_NAMES:
            sibling = folder / name
            if sibling.is_symlink() or not sibling.is_file() or str(sibling) == str(candidate):
                continue
            try:
                sibling_size, sibling_hash = _file_hash(sibling)
            except OSError:
                continue
            if sibling_size > max_bytes:
                continue
            adapter_files.append(_clean(str(sibling), MAX_PATH))
            adapter_hashes.append(sibling_hash)
    if adapter_flag:
        if data["path"] not in adapter_files:
            adapter_files.append(data["path"])
        if data["sha256"] and data["sha256"] not in adapter_hashes:
            adapter_hashes.insert(0, data["sha256"])
    if not base_hash and base_model:
        base_hash = hashlib.sha256(base_model.strip().encode("utf-8")).hexdigest()
    merged = base_merge or adapter_type in ("merge", "merged")
    data.update({
        "adapter": bool(adapter_flag), "adapter_files": sorted(set(adapter_files))[:MAX_ADAPTERS],
        "adapter_hashes": sorted(set(adapter_hashes))[:MAX_ADAPTERS],
        "adapter_base_model_sha256": base_hash if _HEX64.fullmatch(base_hash or "") else "",
        "adapter_type": adapter_type, "merge": bool(merged), "lora_rank": lora_rank,
    })
    label = data["model_id"] or data["path"]
    extras = []
    if data["adapter"]:
        extras.append("adapter")
    if data["merge"]:
        extras.append("merge")
    if data["quant"]:
        extras.append(data["quant"])
    tail = f" ({', '.join(extras)})" if extras else ""
    summary = f"{fmt} model {label}: sha256 {data['sha256'][:12]}{tail}"
    return "info", _clean(summary, 512), data


def _load_state(state_dir: Path) -> dict:
    try:
        raw = (Path(state_dir) / STATE_FILE).read_text()
        data = json.loads(raw)
    except (OSError, ValueError):
        return {}
    records = data.get("records") if isinstance(data, dict) else None
    return records if isinstance(records, dict) else {}


def _save_state(state_dir: Path, records: dict) -> None:
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / STATE_FILE
    tmp = directory / f".{STATE_FILE}.tmp"
    tmp.write_text(json.dumps({"v": 1, "records": records}, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _dirs(cfg) -> tuple[list[Path], list[dict]]:
    out: list[Path] = []
    skipped: list[dict] = []
    seen: set[str] = set()
    for item in getattr(cfg, "model_dirs", ()) or ():
        text = str(item)
        if len(out) >= MAX_MODEL_DIRS:
            skipped.append({"source": text[:128], "why": "model directory cap reached"})
            break
        path = Path(text)
        if not path.is_absolute() or ".." in path.parts or "\0" in text:
            skipped.append({"source": text[:128], "why": "not an absolute path without .."})
            continue
        key = str(path)
        if key in seen:
            continue
        if not path.is_dir():
            skipped.append({"source": _clean(key, 128), "why": "missing or not a directory"})
            continue
        seen.add(key)
        out.append(path)
    return out, skipped


def observe(cfg, make: Callable, now: float | None = None) -> Result:
    """One bounded model walk. `make(severity, target, summary, data)` builds an event."""
    result = Result()
    if not getattr(cfg, "model_watch", False):
        return result
    limit = max(1, int(getattr(cfg, "model_watch_max", DEFAULT_MAX_FILES)))
    max_bytes = max(1, int(getattr(cfg, "model_max_bytes", DEFAULT_MAX_BYTES)))
    dirs, skipped = _dirs(cfg)
    result.not_checked.extend(skipped)
    state_dir = Path(getattr(cfg, "state_dir", "."))
    previous = _load_state(state_dir)
    stamp = time.time() if now is None else float(now)
    records: dict = {}

    candidates: list[Path] = []
    for directory in dirs:
        if not os.access(directory, os.R_OK | os.X_OK):
            result.not_checked.append({"source": _clean(str(directory), 128), "why": "directory is not readable"})
            continue
        result.checked.append(_clean(str(directory), MAX_PATH))
        remaining = limit - len(candidates)
        if remaining <= 0:
            result.capped = True
            break
        candidates.extend(_walk(directory, remaining, result))

    for candidate in candidates:
        if len(records) >= max(limit, 1):
            result.capped = True
            break
        fmt = "diffusers" if candidate.is_dir() else MODEL_SUFFIXES.get(candidate.suffix.lower(), "")
        identity = _identity(candidate, fmt)
        if identity is None:
            result.not_checked.append({"source": _clean(str(candidate), 128), "why": "file disappeared or is not regular"})
            continue
        key = _clean(str(candidate), MAX_PATH)
        cached = previous.get(key)
        if isinstance(cached, dict) and cached.get("identity") == identity \
                and isinstance(cached.get("event"), dict):
            result.files += 1
            age = stamp - float(cached.get("sent") or 0)
            if 0 <= age < REFRESH_S:
                records[key] = cached
                continue
            event = cached["event"]
            result.events.append(make(event["severity"], key, event["summary"], event["data"]))
            records[key] = {**cached, "sent": stamp}
            continue
        main = candidate / "model_index.json" if candidate.is_dir() else candidate
        try:
            st = main.stat()
            severity, summary, data = _artifact_record(candidate, st, max_bytes)
        except Exception as exc:  # a bad file is a bounded error, not a crash
            st_ok = _stat_identity(main)
            size = st_ok[2] if st_ok else 0
            data = _base_data(candidate, fmt, type("S", (), {"st_size": size, "st_mtime": time.time()})())
            severity = "medium"
            data["error"] = _clean(f"{type(exc).__name__}: {exc}", 160)
            summary = f"Malformed model artifact: {data['path']}"
        result.events.append(make(severity, key, summary, data))
        result.files += 1
        if data.get("error"):
            result.errors += 1
        records[key] = {
            "identity": identity,
            "sent": stamp,
            "event": {"severity": severity, "summary": summary, "data": data},
        }
    try:
        _save_state(state_dir, records)
    except OSError as exc:
        result.error = _clean(str(exc), 120)
    return result
