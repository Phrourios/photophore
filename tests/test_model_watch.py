# ruff: noqa: S101  # pytest test assertions are the checks
"""Model directory walk: bounded metadata and hashes only, cache, no secrets."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "host"))

from photophore_host import collect as collectmod  # noqa: E402
from photophore_host import modelwatch  # noqa: E402
from photophore_host.config import Config, load  # noqa: E402

TEMPLATE_TEXT = "{{ bos_token }} SECRET_TEMPLATE_TEXT {{ .Prompt }}"


def _gstr(value: bytes) -> bytes:
    return struct.pack("<Q", len(value)) + value


def _kv(key: str, vtype: int, value: bytes) -> bytes:
    return _gstr(key.encode()) + struct.pack("<I", vtype) + value


def _string(value: bytes) -> bytes:
    return _gstr(value)


def make_gguf(*, name: str = "secret-model-name", file_type: int = 15,
              template: str = TEMPLATE_TEXT, license_text: str = "apache-2.0") -> bytes:
    metadata = [
        _kv("general.architecture", 8, _string(b"llama")),
        _kv("general.name", 8, _string(name.encode())),
        _kv("general.file_type", 4, struct.pack("<I", file_type)),
        _kv("general.license", 8, _string(license_text.encode())),
        _kv("general.parameter_count", 10, struct.pack("<Q", 7_000_000_000)),
        _kv("tokenizer.chat_template", 8, _string(template.encode())),
        _kv("tokenizer.ggml.model", 8, _string(b"gpt2")),
        _kv("tokenizer.ggml.tokens", 9, struct.pack("<I", 8) + struct.pack("<Q", 1) + _string(b"a")),
    ]
    tensor = (_gstr(b"blk.0.weight") + struct.pack("<I", 2) + struct.pack("<QQ", 4, 4)
              + struct.pack("<I", 0) + struct.pack("<Q", 0))
    return (b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 1) + struct.pack("<Q", len(metadata))
            + b"".join(metadata) + tensor + b"\x00" * 32)


def make_safetensors(tmp_path, name: str = "adapter_model.safetensors") -> Path:
    header = {
        "weight": {"dtype": "BF16", "shape": [2, 2], "data_offsets": [0, 8]},
        "__metadata__": {"format": "pt", "quant_type": "Q4_K_M", "note": "SECRET_METADATA_VALUE"},
    }
    raw = json.dumps(header, separators=(",", ":")).encode()
    path = tmp_path / name
    path.write_bytes(struct.pack("<Q", len(raw)) + raw + b"\x00" * 8)
    return path


def _make_cfg(tmp_path, **over) -> Config:
    cfg = Config(sensor_name="host-1", hub_url="http://hub", key="k" * 30,
                 state_dir=tmp_path / "state", docker=False, ufw=False)
    for key, value in over.items():
        setattr(cfg, key, value)
    return cfg


def _make(severity, target, summary, data):
    return {"kind": "model.artifact", "severity": severity, "target": target,
            "summary": summary, "data": data}


def test_config_turns_on_model_watch_only_when_directories_are_set(tmp_path):
    path = tmp_path / "host.toml"
    key = tmp_path / "key"
    key.write_text("k" * 30)
    key.chmod(0o600)
    base = (f'[sensor]\nname = "host-1"\nhub_url = "http://10.0.0.1:8421"\n'
            f'key_file = "{key}"\nallow_plaintext = true\nstate_dir = "{tmp_path}"\n[host]\n')
    path.write_text(base)
    assert load(path).model_watch is False
    path.write_text(base + f'model_dirs = ["{tmp_path}"]\n')
    cfg = load(path)
    assert cfg.model_watch is True and cfg.model_dirs == (str(tmp_path),)
    path.write_text(base + 'model_dirs = ["relative/path"]\n')
    with pytest.raises(ValueError, match="absolute"):
        load(path)
    path.write_text(base + 'model_watch = true\nmodel_watch_max = 0\n')
    with pytest.raises(ValueError, match="model_watch_max"):
        load(path)


def test_walk_reports_gguf_and_safetensors_hashes_and_no_template_or_metadata(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    gguf = models / "model.gguf"
    blob = make_gguf()
    gguf.write_bytes(blob)
    safe = make_safetensors(models)
    cfg = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(models),))
    result = modelwatch.observe(cfg, _make, now=1000.0)
    assert result.files == 2 and result.errors == 0 and not result.capped
    by_path = {event["data"]["path"]: event for event in result.events}
    g = by_path[str(gguf)]["data"]
    assert g["format"] == "gguf" and g["sha256"] == hashlib.sha256(blob).hexdigest()
    assert g["quant"] == "Q4_K_M" and g["license"] == "apache-2.0"
    assert g["chat_template_sha256"] == hashlib.sha256(TEMPLATE_TEXT.encode()).hexdigest()
    assert g["adapter"] is False and g["error"] == ""
    s = by_path[str(safe)]["data"]
    assert s["format"] == "safetensors" and s["quant"] == "Q4_K_M"
    assert s["tensor_count"] == 1 and s["error"] == ""
    blob_text = json.dumps(result.events)
    for secret in ("SECRET_TEMPLATE_TEXT", "SECRET_METADATA_VALUE", "tensor_data"):
        assert secret not in blob_text


def test_adapter_config_and_sidecar_change_are_reported_as_adapter(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    make_safetensors(models, "adapter_model.safetensors")
    (models / "adapter_config.json").write_text(json.dumps({
        "base_model_name_or_path": "meta-llama/Llama-3", "r": 16, "peft_type": "LORA",
        "merge": False, "secret": "SECRET_ADAPTER_CONFIG",
    }))
    cfg = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(models),))
    result = modelwatch.observe(cfg, _make, now=1000.0)
    data = result.events[0]["data"]
    assert data["adapter"] is True and data["lora_rank"] == 16
    assert data["adapter_type"] == "lora"
    assert data["adapter_base_model_sha256"] == hashlib.sha256(b"meta-llama/Llama-3").hexdigest()
    assert str(models / "adapter_config.json") in data["adapter_files"]
    assert "SECRET_ADAPTER_CONFIG" not in json.dumps(result.events)


def test_unchanged_files_are_not_hashed_again_and_refresh_once_a_day(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    path = models / "model.gguf"
    path.write_bytes(make_gguf())
    cfg = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(models),))
    first = modelwatch.observe(cfg, _make, now=1000.0)
    assert len(first.events) == 1
    second = modelwatch.observe(cfg, _make, now=1100.0)
    assert second.events == [] and second.files == 1
    later = modelwatch.observe(cfg, _make, now=1000.0 + modelwatch.REFRESH_S + 1)
    assert len(later.events) == 1
    path.write_bytes(make_gguf(file_type=16))
    changed = modelwatch.observe(cfg, _make, now=1000.0 + modelwatch.REFRESH_S + 2)
    assert len(changed.events) == 1
    assert changed.events[0]["data"]["quant"] == "Q5_K_M" or changed.events[0]["data"]["file_type"] == 16


def test_malformed_files_become_bounded_errors_and_symlinks_are_skipped(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    bad = models / "bad.gguf"
    bad.write_bytes(b"NOPE" + b"\x00" * 32)
    outside = tmp_path / "outside.gguf"
    outside.write_bytes(make_gguf())
    (models / "link.gguf").symlink_to(outside)
    cfg = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(models),))
    result = modelwatch.observe(cfg, _make, now=1000.0)
    assert result.files == 1 and result.errors == 1
    data = result.events[0]["data"]
    assert data["path"] == str(bad) and "magic" in data["error"]
    assert not any(e["data"]["path"] == str(models / "link.gguf") for e in result.events)


def test_walk_is_capped_and_unreadable_or_missing_directory_is_a_gap(tmp_path):
    models = tmp_path / "models"
    models.mkdir()
    for index in range(3):
        (models / f"m{index}.gguf").write_bytes(make_gguf(name=f"model-{index}"))
    cfg = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(models),),
                    model_watch_max=2)
    result = modelwatch.observe(cfg, _make, now=1000.0)
    assert len(result.events) == 2 and result.capped is True
    cfg2 = _make_cfg(tmp_path, model_watch=True, model_dirs=(str(tmp_path / "missing"),))
    missing = modelwatch.observe(cfg2, _make, now=1000.0)
    assert missing.events == [] and missing.not_checked[0]["why"] == "missing or not a directory"
    off = modelwatch.observe(_make_cfg(tmp_path), _make, now=1000.0)
    assert off.events == []


def test_collect_includes_model_artifact_and_the_hub_accepts_its_metadata_only(tmp_path):
    from app import platform_store as store

    models = tmp_path / "models"
    models.mkdir()
    path = models / "model.gguf"
    path.write_bytes(make_gguf())
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "tcp").write_text("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
    (proc / "net" / "tcp6").write_text("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
    cfg = _make_cfg(tmp_path, proc_root=proc, model_watch=True, model_dirs=(str(models),))
    events = collectmod.collect(cfg, euid=1000)
    artifacts = [e for e in events if e["kind"] == "model.artifact"]
    assert len(artifacts) == 1 and artifacts[0]["target"] == str(path)
    valid, reason = store.validate_event(artifacts[0], "host-1")
    assert valid and reason is None
    # The hub refuses content-bearing keys and oversized or malformed hashes.
    bad = json.loads(json.dumps(artifacts[0]))
    bad["data"]["chat_template"] = "SECRET_TEMPLATE_TEXT"
    valid, reason = store.validate_event(bad, "host-1")
    assert not valid and "chat_template" in reason
    bad = json.loads(json.dumps(artifacts[0]))
    bad["data"]["sha256"] = "not-a-hash"
    valid, reason = store.validate_event(bad, "host-1")
    assert not valid and "sha256" in reason
    other = json.loads(json.dumps(artifacts[0]))
    other["sensor_id"] = "scanner-1"
    valid, reason = store.validate_event(other, "scanner-1", kinds=store.KINDS_BY_SENSOR["scanner"])
    assert valid is None and "unknown kind" in reason
