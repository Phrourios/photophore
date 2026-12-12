"""Pure rollup store and aggregator: schema, folding, top-N, retention."""
import sqlite3
import threading
import uuid

import pytest

from app import platform_store as store
from app import rollups


@pytest.fixture()
def conn(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    dbmod.init_schema()
    return dbmod.get_conn()


def event(kind="net.flow.rollup", target="192.168.1.20", ts="2026-12-12T15:04:05Z", **data):
    return {
        "v": 1, "sensor_id": "unifi-1", "event_id": str(uuid.uuid4()), "ts": ts,
        "kind": kind, "severity": "info", "target": target, "summary": "rollup",
        "data": data,
    }


def flow(client="192.168.1.20", dest="example.org", count=1, bytes_in=100, bytes_out=10,
         first="2026-12-12T15:01:00Z", last="2026-12-12T15:02:00Z"):
    return event(**{"dim": {"client": client, "dest": dest}, "count": count,
                    "bytes_in": bytes_in, "bytes_out": bytes_out,
                    "first_seen": first, "last_seen": last})


def unifi(conn, name="unifi-1"):
    return store.register_sensor(conn, name, "unifi", "", ["192.168.1.40"], 900)


def test_net_rollups_table_has_the_unique_window_kind_dimension_key(conn):
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(net_rollups)")}
    assert {"site_id", "window_start", "kind", "dim_key", "count", "bytes_in",
            "bytes_out", "bucket", "provenance"} <= columns
    row = rollups.row_for("net.flow.rollup", "192.168.1.20",
                          {"dim": {"client": "192.168.1.20", "dest": "example.org"}},
                          "2026-12-12T15:04:05Z")
    rollups.upsert(conn, [row])
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO net_rollups (site_id, window_start, kind, dim_key) VALUES (1,?,?,?)",
            (row["window_start"], row["kind"], row["dim_key"]),
        )


def test_window_is_floored_to_the_hour():
    assert rollups.window_start("2026-12-12T15:59:59Z") == "2026-12-12T15:00:00Z"
    assert rollups.window_start("2026-12-12T15:00:00Z", 300) == "2026-12-12T15:00:00Z"
    assert rollups.window_start("not-a-time") is None
    assert rollups.window_start("2026-12-12T15:00:00Z", 5) is None


def test_fold_sums_counters_and_keeps_first_and_last(conn):
    rows = rollups.fold_events([flow(count=2, bytes_in=100, bytes_out=10),
                                flow(count=1, bytes_in=50, bytes_out=5,
                                     first="2026-12-12T15:00:30Z",
                                     last="2026-12-12T15:03:00Z")])
    assert len(rows) == 1
    row = rows[0]
    assert (row["count"], row["bytes_in"], row["bytes_out"]) == (3, 150, 15)
    assert row["first_seen"] == "2026-12-12T15:00:30Z"
    assert row["last_seen"] == "2026-12-12T15:03:00Z"
    rollups.upsert(conn, rows)
    stored = conn.execute("SELECT * FROM net_rollups").fetchall()
    assert len(stored) == 1 and stored[0]["count"] == 3


def test_ingest_folds_accepted_unifi_events_once(conn):
    key = unifi(conn)
    sensor = store.active_sensor(conn, "unifi-1")
    result = store.ingest_batch(conn, sensor, [flow(), flow()])
    assert result["accepted"] == 2
    # Same event_id again is a duplicate and must not double the counters.
    again = store.ingest_batch(conn, sensor, [flow()])
    assert again["accepted"] == 1
    row = conn.execute("SELECT * FROM net_rollups").fetchone()
    assert row["count"] == 3
    assert key  # the registered key is not needed here


def test_scanner_gate_rejects_telemetry_kinds(conn):
    store.register_sensor(conn, "scanner-1", "scanner", "", ["192.168.1.40"], 900)
    sensor = store.active_sensor(conn, "scanner-1")
    rejected = flow()
    rejected["sensor_id"] = "scanner-1"
    result = store.ingest_batch(conn, sensor, [rejected])
    assert result["accepted"] == 0
    assert "not allowed for a scanner sensor" in result["rejected"][0]["reason"]
    assert conn.execute("SELECT COUNT(*) FROM net_rollups").fetchone()[0] == 0


def test_top_n_keeps_the_largest_and_folds_the_rest(conn):
    events = [flow(dest=f"dest{i:02d}.example", bytes_in=(i + 1) * 1000, bytes_out=0)
              for i in range(25)]
    rollups.store_events(conn, store.SITE_ID, None, events)
    rows = conn.execute("SELECT * FROM net_rollups ORDER BY bucket, dim_key").fetchall()
    assert len(rows) == rollups.TOP_N + 1
    other = [row for row in rows if row["bucket"] == "other"]
    assert len(other) == 1
    assert other[0]["dim_key"] == "192.168.1.20\x1fother"
    kept = [row for row in rows if row["bucket"] == "top"]
    assert len(kept) == rollups.TOP_N
    assert min(row["bytes_in"] for row in kept) == 6000
    collapsed = [event for event in events
                 if int(event["data"]["dim"]["dest"][4:6]) < 5]
    assert other[0]["bytes_in"] == sum(event["data"]["bytes_in"] for event in collapsed)
    assert other[0]["count"] == len(collapsed)


def test_a_later_fold_merges_into_the_existing_other_bucket(conn):
    rollups.store_events(conn, store.SITE_ID, None,
                         [flow(dest=f"d{i}", bytes_in=100) for i in range(25)])
    rollups.store_events(conn, store.SITE_ID, None,
                         [flow(dest=f"new{i}", bytes_in=1) for i in range(25)])
    rows = conn.execute("SELECT * FROM net_rollups").fetchall()
    assert len(rows) == rollups.TOP_N + 1
    other = conn.execute("SELECT * FROM net_rollups WHERE bucket='other'").fetchone()
    assert other["count"] == 30  # 5 collapsed in the first pass, 25 in the second


def test_top_n_is_per_client(conn):
    rollups.store_events(conn, store.SITE_ID, None,
                         [flow(client="10.0.0.1", dest=f"a{i}", bytes_in=100) for i in range(25)]
                         + [flow(client="10.0.0.2", dest=f"b{i}", bytes_in=100) for i in range(25)])
    rows = conn.execute("SELECT client, bucket, COUNT(*) AS n FROM net_rollups "
                        "GROUP BY client, bucket").fetchall()
    counts = {(row["client"], row["bucket"]): row["n"] for row in rows}
    assert counts[("10.0.0.1", "top")] == rollups.TOP_N
    assert counts[("10.0.0.1", "other")] == 1
    assert counts[("10.0.0.2", "top")] == rollups.TOP_N


def test_retention_prune_removes_only_old_windows(conn):
    old = flow()
    old["ts"] = "2026-06-01T00:00:00Z"
    fresh = flow(dest="fresh.example")
    rollups.store_events(conn, store.SITE_ID, None, [old, fresh])
    from datetime import datetime, timezone

    now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc).timestamp()
    removed = rollups.prune(conn, days=90, now=now)
    assert removed == 1
    left = conn.execute("SELECT dest FROM net_rollups").fetchall()
    assert [row["dest"] for row in left] == ["fresh.example"]


def test_read_helpers_answer_the_dashboard_questions(conn):
    rollups.store_events(conn, store.SITE_ID, None, [
        flow(client="192.168.1.20", dest="api.openai.com", bytes_in=900, bytes_out=100),
        flow(client="192.168.1.21", dest="example.org", bytes_in=50, bytes_out=5),
        event("web.category.rollup", **{"dim": {"client": "192.168.1.20", "category": "ads",
                                                "action": "blocked"}, "count": 7}),
        event("net.health", target="UDM Pro", **{"dim": {"scope": "wan"},
                                                 "latency_ms": 12.4}),
    ])
    assert [row["client"] for row in rollups.totals(conn)] == ["192.168.1.20", "192.168.1.21"]
    assert rollups.destinations(conn)[0]["dest"] == "api.openai.com"
    categories = rollups.category_totals(conn)
    assert categories[0]["category"] == "ads" and categories[0]["count"] == 7
    assert rollups.health(conn)[0]["action"] == "wan"
    assert rollups.stats(conn)["rows"] == 4


def test_aggregator_source_has_no_network_code():
    from pathlib import Path

    source = Path(rollups.__file__).read_text(encoding="utf-8")
    for word in ("import socket", "import urllib", "import http.client", "requests"):
        assert word not in source
