"""Asset drift needs a list of the hosts that should exist, from any machine."""
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"))

from photophore_sdk import hostlist  # noqa: E402

from app.integrations import pairs, repograph  # noqa: E402


def stamp(hours_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ping_map(path: Path, finished: str | None, rows: list[tuple]) -> Path:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE runs (id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT)")
    conn.execute("CREATE TABLE observations (run_id INTEGER, target TEXT, name TEXT, address TEXT, "
                 "port INTEGER, state TEXT)")
    conn.execute("INSERT INTO runs VALUES (1, ?, ?)", (finished or stamp(), finished))
    conn.executemany("INSERT INTO observations VALUES (1, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()
    return path


ROWS = [("a", "nas", "192.168.1.10", 22, "filtered"), ("a", "nas", "192.168.1.10", 443, "closed"),
        ("b", "gpu", "192.168.1.11", 22, "filtered")]


def pushed(monkeypatch, *docs):
    items = [{"node": f"node-{i}", "doc": doc} for i, doc in enumerate(docs)]
    monkeypatch.setattr(repograph.store, "artifact_documents",
                        lambda conn, kind: items if kind == "host-list" else [])


def doc(hosts, hours_ago=0):
    return {"schema": "photophore.host-list", "schema_version": "1.0",
            "observed_at": stamp(hours_ago), "hosts": hosts}


def test_the_sdk_writes_addresses_names_and_state_only(tmp_path):
    out = hostlist.build(ping_map(tmp_path / "o.db", stamp(), ROWS))
    assert out["schema"] == "photophore.host-list"
    assert out["hosts"] == [{"address": "192.168.1.10", "name": "nas", "up": True},
                            {"address": "192.168.1.11", "name": "gpu", "up": False}]


def test_an_unfinished_run_is_not_a_list(tmp_path):
    db = ping_map(tmp_path / "o.db", None, ROWS)
    assert hostlist.build(db) is None
    assert hostlist.main([str(db), str(tmp_path / "out.json")]) == 1
    assert not (tmp_path / "out.json").exists()


def test_a_pushed_list_is_used_when_the_hub_has_no_ping_map(tmp_path, monkeypatch):
    pushed(monkeypatch, doc([{"address": "192.168.1.10", "name": "nas", "up": True}, {"address": "not-an-ip"},
                             "text", {"address": "192.168.1.11", "up": "yes"}]))
    got = repograph.host_list(None, {"store_dir": str(tmp_path)})
    assert set(got["targets"]) == {"192.168.1.10", "192.168.1.11"}
    assert got["targets"]["192.168.1.11"]["up"] is False  # only true is true
    assert (got["source"], got["note"]) == ("node node-0", "")


@pytest.mark.parametrize("hours", [30, 24 * 30])
def test_an_old_list_compares_nothing(tmp_path, monkeypatch, hours):
    pushed(monkeypatch, doc([{"address": "192.168.1.10", "up": True}], hours))
    got = repograph.host_list(None, {"store_dir": str(tmp_path)})
    assert got["targets"] == {}
    assert "older than 24 hours" in got["note"]


def test_a_fresh_local_ping_map_wins_over_a_pushed_list(tmp_path, monkeypatch):
    pushed(monkeypatch, doc([{"address": "192.168.1.99", "up": True}]))
    ping_map(tmp_path / "observations.db", stamp(), ROWS)
    got = repograph.host_list(None, {"store_dir": str(tmp_path)})
    assert set(got["targets"]) == {"192.168.1.10", "192.168.1.11"}
    assert got["source"] == "local"


def test_the_push_command_sends_every_kind_the_hub_takes(tmp_path, monkeypatch):
    from photophore_sdk import __main__ as cli
    from photophore_sdk import node

    from app import platform_store

    sent = []
    monkeypatch.setattr(node, "push", lambda path, kind, **kw: sent.append(kind) or {})
    (tmp_path / "x.json").write_text("{}")
    for kind in platform_store.ARTIFACTS_BY_ROLE["code"]:
        cli.main(["node", "push", "--kind", kind, "--name", "n", str(tmp_path / "x.json")])
    assert sent == list(platform_store.ARTIFACTS_BY_ROLE["code"])


def test_an_export_alone_is_not_active_drift():
    status = {"available": True, "export_present": True}

    def state(summary):
        return pairs.evaluate(status, {}, {"status": "ok", "summary": summary}, None)[0]

    alone = state({"export": {"hosts": 58}})
    assert alone["state"] == "ready"
    assert "code-node-sync.sh" in alone["next_step"]
    compared = state({"export": {"hosts": 58}, "observations": {"targets": 34}})
    assert (compared["state"], compared["number"]) == ("active", 34)
