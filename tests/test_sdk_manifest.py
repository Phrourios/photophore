"""The connector manifest is data, checked offline and without a hub checkout."""
import copy
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))

from photophore_sdk import __version__, contract, manifest  # noqa: E402
from photophore_sdk.__main__ import main as cli_main  # noqa: E402

EXAMPLE = ROOT / "sdk" / "examples" / "arr" / "connector.json"


def example() -> dict:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def test_example_manifest_is_valid_and_files_match():
    value, errors = manifest.check(EXAMPLE)
    assert errors == []
    assert value["id"] == "arr-guard"
    assert value["execution"] == "out-of-process"


def test_bad_id_and_version_are_named():
    value = example()
    value["id"] = "Bad Id"
    value["version"] = "1.0"
    errors = manifest.validate(value)
    assert any("id must be" in error for error in errors)
    assert any("semantic version" in error for error in errors)


def test_event_kind_must_match_the_ext_gate():
    value = example()
    value["events"] = ["ext.finding", "scan.run"]
    errors = manifest.validate(value)
    assert "event scan.run is not allowed for out-of-process" in errors


def test_unknown_field_is_rejected_but_extension_is_allowed():
    value = example()
    value["typo"] = True
    assert any("unknown field: typo" in error for error in manifest.validate(value))
    value.pop("typo")
    value["x-vendor"] = {"note": "allowed"}
    assert manifest.validate(value) == []


def test_hash_mismatch_is_reported_without_running_code():
    value = example()
    value["files"][0]["sha256"] = "0" * 64
    errors = manifest.verify_files(EXAMPLE.parent, value)
    assert errors and "sha256 does not match" in errors[0]


def test_missing_file_and_unsafe_path_are_reported():
    value = example()
    value["files"][0]["path"] = "../outside.py"
    errors = manifest.verify_files(EXAMPLE.parent, value)
    assert errors and "escapes the connector directory" in errors[0]

    value["files"][0]["path"] = "does-not-exist.py"
    errors = manifest.verify_files(EXAMPLE.parent, value)
    assert errors and "does not exist" in errors[0]


def test_settings_schema_rejects_refs_and_remote_fetch_temptation():
    value = example()
    value["settings_schema"]["properties"]["secret"] = {"$ref": "https://example.com/schema.json"}
    errors = manifest.validate(value)
    assert any("unsupported schema key" in error for error in errors)


def test_range_helper_handles_the_documented_form():
    assert contract.satisfies("0.1.0", ">=0.1.0 <0.4.0")
    assert not contract.satisfies("0.4.0", ">=0.1.0 <0.4.0")
    assert contract.satisfies("1.2.3", ">=1.0.0 <=1.2.3")
    assert not contract.valid_range(">=0.1")
    assert not contract.valid_range("^0.1.0")


def test_contract_matches_the_hub_constants():
    from app import platform_store as store

    assert contract.EXT_EVENTS == store.KINDS_BY_SENSOR["ext"]
    assert set(contract.INTEGRATION_EVENTS) == set(store.INTEGRATION_EVENT_KINDS)
    assert contract.MAX_BODY_BYTES == store.MAX_BODY_BYTES
    assert contract.MAX_BATCH == store.MAX_BATCH
    assert contract.MAX_DATA_BYTES == store.MAX_DATA_BYTES


def test_sdk_package_metadata_matches_the_runtime_version():
    data = tomllib.loads((ROOT / "sdk" / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == __version__
    assert data["project"]["name"] == "photophore-sdk"


def test_cli_verify_returns_zero_for_the_example(capsys):
    assert cli_main(["verify", str(EXAMPLE)]) == 0
    assert "is valid" in capsys.readouterr().out


def test_cli_verify_returns_one_and_json_for_a_bad_manifest(tmp_path, capsys):
    value = example()
    value["events"] = ["scan.run"]
    path = tmp_path / "connector.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    assert cli_main(["verify", str(path), "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False
    assert any("scan.run" in error for error in result["errors"])


def test_cli_verify_returns_two_for_a_missing_file(tmp_path, capsys):
    assert cli_main(["verify", str(tmp_path / "missing.json")]) == 2
    assert "cannot read file" in capsys.readouterr().err


def test_manifest_is_a_deep_copy_in_tests():
    # Guard against a test mutating the example for a later case.
    assert copy.deepcopy(example())["id"] == "arr-guard"
