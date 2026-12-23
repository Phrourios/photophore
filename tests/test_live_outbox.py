"""The outbox table, write hooks, prune cap and in-process publisher."""
import asyncio
import json
import threading
import uuid

from app import db as dbmod
from app import findings, outbox, schema
from app import platform_store as store


def _sensor(conn, name="scanner-1", kind="scanner"):
    store.register_sensor(conn, name, kind, "", ["192.168.1.40"], 900)
    return store.active_sensor(conn, name)


def _event(sensor, kind, severity, target="192.168.1.10:9090", summary="test event", data=None):
    return {
        "v": 1, "sensor_id": sensor["name"], "event_id": str(uuid.uuid4()),
        "ts": "2026-12-15T10:00:00Z", "kind": kind, "severity": severity,
        "target": target, "summary": summary, "data": data or {},
    }


def _outbox(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM outbox ORDER BY id")]


def test_migration_creates_outbox_table(admin_client):
    conn = dbmod.get_conn()
    assert schema.latest() >= 3
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(outbox)")}
    assert cols == {"id", "ts", "topic", "entity", "site_id", "payload"}
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()


def test_ingest_writes_outbox_for_each_new_event(admin_client):
    conn = dbmod.get_conn()
    sensor = _sensor(conn)
    ev = _event(sensor, "ai.exposure", "high", summary="llama-swap with no auth")
    result = store.ingest_batch(conn, sensor, [ev])
    assert result["accepted"] == 1
    event_pk = conn.execute("SELECT id FROM events").fetchone()["id"]
    rows = _outbox(conn)
    assert len(rows) == 1
    row = rows[0]
    assert row["topic"] == "event"
    assert row["entity"] == f"event:{event_pk}"
    assert row["site_id"] == 1
    assert row["ts"] == "2026-12-15T10:00:00Z"
    payload = json.loads(row["payload"])
    assert payload["event_id"] == event_pk
    assert payload["sensor"] == "scanner-1"
    assert payload["kind"] == "ai.exposure"
    assert payload["severity"] == "high"
    assert payload["summary"] == "llama-swap with no auth"
    assert payload["interval_s"] == 900
    assert payload["last_seen"] > 0

    # A duplicate event is not stored again and writes no second outbox row.
    again = store.ingest_batch(conn, sensor, [ev])
    assert again["duplicates"] == 1
    assert len(_outbox(conn)) == 1

    # A rejected event writes nothing.
    bad = _event(sensor, "unknown.kind", "high")
    rejected = store.ingest_batch(conn, sensor, [bad])
    assert rejected["rejected"]
    assert len(_outbox(conn)) == 1


def test_ingest_outbox_rolls_back_with_event(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    sensor = _sensor(conn, name="unifi-1", kind="unifi")
    from app import rollups

    def boom(*args, **kwargs):
        raise RuntimeError("write failed")

    # Force an error after the event and its outbox row were inserted but
    # before the single commit.
    monkeypatch.setattr(rollups, "store_events", boom)
    ev = _event(sensor, "net.flow.rollup", "info")
    try:
        store.ingest_batch(conn, sensor, [ev])
    except RuntimeError:
        conn.rollback()
    else:
        raise AssertionError("expected the write to fail")
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0


def test_findings_and_alerts_write_outbox(admin_client):
    conn = dbmod.get_conn()
    sensor = _sensor(conn)
    store.ingest_batch(conn, sensor, [_event(
        sensor, "ai.exposure", "high",
        data={"service": "llama-swap", "auth": "none", "finding": "no-auth"},
    )])
    findings.derive(conn)
    rows = _outbox(conn)
    topics = [r["topic"] for r in rows]
    assert topics == ["event", "finding", "alert"]
    finding_row, alert_row = rows[1], rows[2]
    fpayload = json.loads(finding_row["payload"])
    finding_pk = conn.execute("SELECT id FROM findings").fetchone()["id"]
    assert finding_row["entity"] == f"finding:{finding_pk}"
    assert fpayload["action"] == "opened"
    assert fpayload["state"] == "open"
    assert fpayload["severity"] == "high"
    assert fpayload["kind"] == "ai.exposure"
    apayload = json.loads(alert_row["payload"])
    alert_pk = conn.execute("SELECT id FROM alerts").fetchone()["id"]
    assert alert_row["entity"] == f"alert:{alert_pk}"
    assert apayload["alert_id"] == alert_pk
    assert apayload["finding_id"] == finding_pk
    assert apayload["severity"] == "high"

    # A state change writes a finding row.
    findings.set_state(conn, finding_pk, findings.STATE_RESOLVED)
    last = _outbox(conn)[-1]
    spayload = json.loads(last["payload"])
    assert last["topic"] == "finding"
    assert spayload["action"] == "state"
    assert spayload["state"] == "resolved"
    assert spayload["previous_state"] == "open"


def test_resolve_and_reopen_emit_finding_rows(admin_client):
    conn = dbmod.get_conn()
    sensor = _sensor(conn)
    store.ingest_batch(conn, sensor, [_event(
        sensor, "ai.exposure", "high",
        data={"service": "llama-swap", "auth": "none", "finding": "no-auth"},
    )])
    findings.derive(conn)
    store.ingest_batch(conn, sensor, [_event(
        sensor, "scan.diff", "info", data={"change": "ai-gone", "proof": "checked"},
    )])
    findings.derive(conn)
    finding_rows = [r for r in _outbox(conn) if r["topic"] == "finding"]
    assert json.loads(finding_rows[-1]["payload"])["action"] == "resolved"
    assert json.loads(finding_rows[-1]["payload"])["state"] == "resolved"

    # Rebuild replays findings without writing new finding outbox rows.
    before = len(finding_rows)
    findings.rebuild(conn)
    after = [r for r in _outbox(conn) if r["topic"] == "finding"]
    assert len(after) == before


def test_prune_keeps_newest_cap(admin_client):
    conn = dbmod.get_conn()
    ids = []
    for n in range(6):
        ids.append(outbox.write(conn, "event", f"event:{n}", {"severity": "info"}))
    conn.commit()
    removed = outbox.prune(conn, cap=3)
    conn.commit()
    assert removed == 3
    left = [r["id"] for r in conn.execute("SELECT id FROM outbox ORDER BY id")]
    assert left == ids[-3:]
    assert outbox.prune(conn, cap=3) == 0


def test_write_prunes_on_its_own(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setattr(outbox, "MAX_ROWS", 2)
    monkeypatch.setattr(outbox, "PRUNE_EVERY", 2)
    ids = []
    for n in range(4):
        ids.append(outbox.write(conn, "event", f"event:{n}", {"severity": "info"}))
    conn.commit()
    left = [r["id"] for r in conn.execute("SELECT id FROM outbox ORDER BY id")]
    assert left == ids[-2:]


def test_publisher_wakes_async_waiter():
    async def run():
        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        before = outbox.PUBLISHER.waiter_count()
        token = outbox.PUBLISHER.register(loop, event)
        try:
            assert outbox.PUBLISHER.waiter_count() == before + 1
            timer = threading.Timer(0.05, outbox.publish)
            timer.start()
            await asyncio.wait_for(event.wait(), timeout=2)
            timer.cancel()
        finally:
            outbox.PUBLISHER.unregister(token)
        assert outbox.PUBLISHER.waiter_count() == before

    asyncio.run(run())
