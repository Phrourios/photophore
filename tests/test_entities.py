"""Entity ids, row resolution and the asset ingest hook."""
import pytest

from app import alerts as alerts_mod
from app import cases as cases_mod
from app import db as dbmod
from app import entities
from app import findings as findings_mod
from app import platform_store as store
from tests.test_platform_admin import add, make_sensor


def test_make_and_parse_entity_ids():
    for kind in entities.KINDS:
        value = entities.make_id(kind, 7)
        assert value == f"{kind}:7"
        assert entities.parse_id(value) == (kind, 7)
        assert entities.is_entity_id(value)
    for bad in ("", "asset:0", "asset:-1", "asset:abc", "nope:1", "asset:1:2", 5):
        assert not entities.is_entity_id(bad)
        with pytest.raises(ValueError):
            entities.parse_id(bad)
    for bad_kind in ("nope", ""):
        with pytest.raises(ValueError):
            entities.make_id(bad_kind, 1)
    for bad_pk in (0, -2, True, "1"):
        with pytest.raises(ValueError):
            entities.make_id("asset", bad_pk)


def test_resolve_each_entity_kind(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    event_pk = add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {})
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap answers without authentication",
        {"service": "llama-swap", "finding": "no-auth"}, ts="2026-12-15T10:00:00Z")
    findings_mod.derive(conn)
    finding = findings_mod.list_findings(conn)[0]
    alert = alerts_mod.list_alerts(conn)[0]
    asset = conn.execute("SELECT id FROM assets WHERE address='192.168.1.10'").fetchone()
    case = cases_mod.create_case(conn, "Probe", "admin")

    sensor_id = entities.make_id("sensor", scanner["id"])
    assert entities.resolve(conn, sensor_id)["name"] == "scanner-1"
    event_id = entities.make_id("event", event_pk)
    assert entities.resolve(conn, event_id)["id"] == event_pk
    finding_id = entities.make_id("finding", finding["id"])
    assert entities.resolve(conn, finding_id)["title"] == finding["title"]
    alert_id = entities.make_id("alert", alert["id"])
    assert entities.resolve(conn, alert_id)["id"] == alert["id"]
    asset_id = entities.make_id("asset", asset["id"])
    resolved_asset = entities.resolve(conn, asset_id)
    assert resolved_asset["address"] == "192.168.1.10"
    assert resolved_asset["site_id"] == store.SITE_ID
    case_id = entities.make_id("case", case["id"])
    assert entities.resolve(conn, case_id)["title"] == "Probe"

    assert entities.resolve(conn, "event:99999") is None
    assert entities.resolve(conn, "bogus") is None
    assert entities.resolve(conn, "bogus:1") is None


def test_assets_filled_from_scan_host_and_host_inventory(admin_client):
    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    host = make_sensor(conn, "host-1", "host")
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {},
        ts="2026-12-15T10:00:00Z")
    add(conn, scanner, "scan.host", "info", "192.168.1.10", "host up", {},
        ts="2026-12-15T11:00:00Z")
    add(conn, host, "host.inventory", "info", "host-1", "host inventory", {},
        ts="2026-12-15T09:30:00Z")

    rows = {r["address"]: dict(r) for r in conn.execute("SELECT * FROM assets")}
    assert set(rows) == {"192.168.1.10", "host-1"}
    assert rows["192.168.1.10"]["first_seen"] == "2026-12-15T10:00:00Z"
    assert rows["192.168.1.10"]["last_seen"] == "2026-12-15T11:00:00Z"
    assert rows["192.168.1.10"]["site_id"] == 1
    assert rows["host-1"]["first_seen"] == "2026-12-15T09:30:00Z"
    assert rows["host-1"]["last_seen"] == "2026-12-15T09:30:00Z"
    assert conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 2

    # The helper ignores other event kinds and blank targets.
    assert entities.record_asset_event(conn, 1, "ai.exposure", "192.168.1.99", "2026-01-01T00:00:00Z") is None
    assert entities.record_asset_event(conn, 1, "scan.host", "  ", "2026-01-01T00:00:00Z") is None
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 2
