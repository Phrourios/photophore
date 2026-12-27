"""Built-in integrations expose the same manifest shape without changing."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))

from app import version  # noqa: E402
from app.integrations import manifest  # noqa: E402
from photophore_sdk import manifest as sdk_manifest  # noqa: E402


def test_both_builtins_describe_as_valid_in_process_manifests():
    for name in ("repograph", "exploitgraph", "git"):
        value = manifest.describe(name)
        assert sdk_manifest.validate(value) == [], name
        assert value["id"] == name
        assert value["execution"] == "in-process"
        assert value["api"] == "integration.v1"
        assert value["sensor_kind"] == "integration"
        assert value["first_party"] is True
        assert value["version"] == version.RELEASE
        assert value["requires_hub"] == f">={version.RELEASE}"
        assert value["events"]


def test_builtin_events_are_the_kinds_the_hub_allows():
    from app import platform_store as store

    allowed = set(store.INTEGRATION_EVENT_KINDS)
    for name in ("repograph", "exploitgraph", "git"):
        assert set(manifest.describe(name)["events"]) <= allowed


def test_describe_does_not_execute_sync_or_status(monkeypatch):
    from app import integrations

    called = []
    monkeypatch.setattr(integrations.repograph, "sync", lambda *a, **k: called.append("sync"))
    monkeypatch.setattr(integrations.repograph, "status", lambda *a, **k: called.append("status"))
    assert manifest.describe("repograph")["id"] == "repograph"
    assert called == []


def test_release_is_the_numeric_part_of_a_prerelease_version():
    from app import version

    assert version.VERSION.startswith(version.RELEASE)
    assert re.fullmatch(r"\d+\.\d+\.\d+", version.RELEASE)
