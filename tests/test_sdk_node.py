"""SDK fleet node: join against the real ingest app, files, heartbeat."""
import json
import os
import stat

import pytest
from fastapi.testclient import TestClient

from app import db as dbmod
from app import platform_store as store
from sdk.photophore_sdk import node as node_mod
from sdk.photophore_sdk.__main__ import main as sdk_main

NODE_ADDR = "192.168.1.40"


@pytest.fixture()
def ingest(admin_client):
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=(NODE_ADDR, 50000)) as c:
        yield c


def poster_for(ingest):
    def poster(url, payload):
        r = ingest.post(url.split("8421", 1)[1], json=payload)
        return r.status_code, r.json()
    return poster


def sender_for(ingest):
    def sender(url, body, headers):
        r = ingest.post(url.split("8421", 1)[1], content=body,
                        headers={**headers, "content-type": "application/json"})
        return r.status_code, r.json()
    return sender


def tok():
    return store.create_join_token(dbmod.get_conn(), "code", "games", "", ["192.168.1.0/24"], 2)


def test_join_writes_private_config_and_key(ingest, tmp_path):
    cfg = tmp_path / "node"
    result = node_mod.join("https://hub.lan:8421", tok(), "dev-alice", config_dir=cfg,
                           poster=poster_for(ingest))
    assert result["status"] == "pending" and result["role"] == "code"
    for name in ("node.json", "node.key"):
        assert stat.S_IMODE((cfg / name).stat().st_mode) == 0o600
    config = json.loads((cfg / "node.json").read_text())
    assert config["sensor"] == "dev-alice" and config["team"] == "games"
    assert "key" not in config
    with pytest.raises(node_mod.NodeError, match="already joined"):
        node_mod.join("https://hub.lan:8421", tok(), "dev-alice", config_dir=cfg, poster=poster_for(ingest))


def test_refused_join_writes_nothing(ingest, tmp_path):
    with pytest.raises(node_mod.NodeError, match="refused the join"):
        node_mod.join("https://hub.lan:8421", "ppj_" + "z" * 32, "dev-alice",
                      config_dir=tmp_path / "n", poster=poster_for(ingest))
    assert not (tmp_path / "n").exists()


def test_plain_http_to_lan_hub_needs_opt_in(tmp_path):
    with pytest.raises(ValueError, match="http to a non-loopback"):
        node_mod.join("http://hub.lan:8421", "ppj_x", "dev-alice", config_dir=tmp_path)


def test_heartbeat_pending_then_approved(ingest, tmp_path):
    cfg = tmp_path / "node"
    node_mod.join("https://hub.lan:8421", tok(), "dev-alice", config_dir=cfg, poster=poster_for(ingest))
    r = node_mod.heartbeat(config_dir=cfg, versions={"phrour-repograph": "0.3.3"}, sender=sender_for(ingest))
    assert r.get("status") == 403 and r["pending"] == 1  # kept in the outbox
    pk = store.active_sensor(dbmod.get_conn(), "dev-alice")["id"]
    store.approve_node(dbmod.get_conn(), pk, "admin")
    r = node_mod.heartbeat(config_dir=cfg, versions={"phrour-repograph": "0.3.3"}, sender=sender_for(ingest))
    assert r["pending"] == 0 and r["sent"] == 2  # the queued one and the new one
    row = dbmod.get_conn().execute("SELECT heartbeat FROM fleet_nodes WHERE sensor_pk=?", (pk,)).fetchone()
    assert json.loads(row["heartbeat"])["versions"] == {"phrour-repograph": "0.3.3"}


def test_tool_versions_uses_last_word_and_skips_missing(monkeypatch):
    monkeypatch.setattr(node_mod.shutil, "which", lambda t: "/bin/" + t if t == "exploit-graph" else None)
    assert node_mod.tool_versions(runner=lambda exe: "exploit-graph 0.3.0") == {"exploit-graph": "0.3.0"}


def test_cli_join_needs_a_token(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("PHOTOPHORE_JOIN_TOKEN", raising=False)
    rc = sdk_main(["node", "join", "--hub", "https://hub.lan:8421", "--name", "dev-alice",
                   "--config-dir", str(tmp_path)])
    assert rc == 2 and "PHOTOPHORE_JOIN_TOKEN" in capsys.readouterr().err


def test_cli_heartbeat_without_config_fails(tmp_path, capsys):
    assert sdk_main(["node", "heartbeat", "--config-dir", str(tmp_path / "none")]) == 1
    assert "node join" in capsys.readouterr().err
