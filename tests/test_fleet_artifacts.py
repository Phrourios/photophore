"""Fleet step 2: code nodes push declared inventories and reach documents.

The design test (research/2026-12-14-fleet-architecture.md, section 10): two
code nodes with different repositories produce two declared inventories at
the hub, and no cross-team join without a shared host.
"""
import hashlib
import json
import subprocess

import pytest
from fastapi.testclient import TestClient

from app import db as dbmod
from app import integrations as integ
from app import platform_store as store
from app import signing
from app.integrations import exploitgraph as eg
from tests.test_integrations import scan
from tests.test_repograph_declared import declared_doc

NODE_ADDR = "192.168.1.40"


@pytest.fixture()
def ingest(admin_client):
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=(NODE_ADDR, 50000)) as c:
        yield c


@pytest.fixture()
def no_local_store(tmp_path, monkeypatch):
    # The host running the tests may hold a real Repograph store.
    monkeypatch.setenv("PHOTOPHORE_REPOGRAPH_STORE_DIR", str(tmp_path / "no-store"))


def conn():
    return dbmod.get_conn()


def node(ingest, name="dev-alice", role="code", team="payments", approve=True):
    tok = store.create_join_token(conn(), role, team, "", ["192.168.1.0/24"], 24, "admin")
    r = ingest.post("/ingest/v1/join", json={"token": tok, "name": name, "hostname": "box"})
    assert r.status_code == 201, r.text
    pk = store.active_sensor(conn(), name)["id"]
    if approve:
        assert store.approve_node(conn(), pk, "admin")
    return name, r.json()["key"], pk


def envelope(kind, name, doc, override=None):
    content = json.dumps(doc, sort_keys=True)
    env = {"v": 1, "kind": kind, "name": name, "content": content,
           "sha256": hashlib.sha256(content.encode()).hexdigest()}
    env.update(override or {})
    return env


def push(ingest, sensor, key, env):
    body = json.dumps(env).encode()
    headers = signing.signed_headers(sensor, key, body)
    headers["content-type"] = "application/json"
    return ingest.post("/ingest/v1/artifact", content=body, headers=headers)


def reach_doc(repo="payments-api"):
    return {"schema": "phrour-repograph.reach", "schema_version": "1.0", "repo": repo,
            "generator": {"name": "phrour-repograph", "version": "0.5.0"},
            "packages": [{"name": "requests", "chains": [{"file": "app/http.py", "line": 3}]}],
            "starts": [], "files": {}, "coverage": {}, "limits": [], "store": {}}


DECL = declared_doc([("192.168.1.20", 8443, 8443, "api", 3)], repo="payments-api")


# ------------------------------------------------------------------ route

def test_pending_node_refused_then_stored_after_approval(ingest):
    name, key, pk = node(ingest, approve=False)
    assert push(ingest, name, key, envelope("declared-inventory", name, DECL)).status_code == 403
    assert store.list_artifacts(conn()) == []
    store.approve_node(conn(), pk, "admin")
    r = push(ingest, name, key, envelope("declared-inventory", name, DECL))
    assert r.status_code == 201 and r.json()["changed"] is True
    # The same content again only refreshes the time.
    r = push(ingest, name, key, envelope("declared-inventory", name, DECL))
    assert r.status_code == 200 and r.json()["changed"] is False
    rows = store.list_artifacts(conn())
    assert len(rows) == 1 and rows[0]["kind"] == "declared-inventory" and rows[0]["team"] == "payments"


def test_new_content_replaces_the_old_row(ingest):
    name, key, _ = node(ingest)
    push(ingest, name, key, envelope("declared-inventory", name, DECL))
    newer = declared_doc([("192.168.1.20", 9443, 9443, "api", 4)], repo="payments-api")
    assert push(ingest, name, key, envelope("declared-inventory", name, newer)).status_code == 201
    docs = store.artifact_documents(conn(), "declared-inventory")
    assert len(docs) == 1 and docs[0]["doc"]["repos"][0]["bindings"][0]["host_port"] == 9443


@pytest.mark.parametrize("override, reason", [
    ({"sha256": "0" * 64}, "sha256 does not match"),
    ({"kind": "source-code"}, "unknown artifact kind"),
    ({"name": "../etc"}, "artifact name"),
    ({"v": 2}, "exactly v=1"),
    ({"extra": 1}, "exactly v=1"),
    ({"content": {"schema": "x"}}, "JSON text"),
])
def test_bad_envelopes_are_refused(ingest, override, reason):
    name, key, pk = node(ingest)
    r = push(ingest, name, key, envelope("declared-inventory", name, DECL, override))
    assert r.status_code == 422 and reason in r.json()["error"]
    assert reason in store.get_sensor(conn(), pk)["last_error"]
    assert store.list_artifacts(conn()) == []


def test_schema_is_checked(ingest):
    name, key, _ = node(ingest)
    wrong = {**DECL, "schema": "something.else"}
    assert push(ingest, name, key, envelope("declared-inventory", name, wrong)).status_code == 422
    v2 = {**DECL, "schema_version": "2.0"}
    assert "1.x" in push(ingest, name, key, envelope("declared-inventory", name, v2)).json()["error"]
    # A reach document is named after its repo.
    r = push(ingest, name, key, envelope("reach", "other-repo", reach_doc("payments-api")))
    assert r.status_code == 422 and "named after its repo" in r.json()["error"]
    assert push(ingest, name, key, envelope("reach", "payments-api", reach_doc())).status_code == 201


def test_reach_artifact_accepts_a_repo_name_with_host_and_path(ingest):
    name, key, _ = node(ingest)
    repo = "git.example.test/team/project"
    r = push(ingest, name, key, envelope("reach", repo, reach_doc(repo)))
    assert r.status_code == 201 and r.json()["changed"] is True
    docs = store.artifact_documents(conn(), "reach")
    assert [d["name"] for d in docs] == [repo]


def test_review_node_may_not_push_a_declared_inventory(ingest):
    name, key, _ = node(ingest, "appsec-1", role="review", team="appsec")
    r = push(ingest, name, key, envelope("declared-inventory", name, DECL))
    assert r.status_code == 422 and "review node may not push" in r.json()["error"]


def test_sensor_keys_and_bad_signatures_cannot_push(ingest):
    key = store.register_sensor(conn(), "scanner-1", "scanner", "", [f"{NODE_ADDR}/32"], 900)
    assert push(ingest, "scanner-1", key, envelope("declared-inventory", "x", DECL)).status_code == 403
    name, key, _ = node(ingest)
    assert push(ingest, name, "0" * 64, envelope("declared-inventory", name, DECL)).status_code == 401
    assert store.list_artifacts(conn()) == []


def test_size_and_count_caps(ingest, monkeypatch):
    name, key, _ = node(ingest)
    monkeypatch.setattr(store, "MAX_ARTIFACT_BYTES", 100)
    r = push(ingest, name, key, envelope("declared-inventory", name, DECL))
    assert r.status_code == 422 and "over 100 bytes" in r.json()["error"]
    monkeypatch.setattr(store, "MAX_ARTIFACT_BYTES", 8 * 1024 * 1024)
    monkeypatch.setattr(store, "MAX_ARTIFACTS_PER_NODE", 2)
    for repo in ("a-repo", "b-repo"):
        assert push(ingest, name, key, envelope("reach", repo, reach_doc(repo))).status_code == 201
    r = push(ingest, name, key, envelope("reach", "c-repo", reach_doc("c-repo")))
    assert r.status_code == 422 and "already holds 2" in r.json()["error"]
    # Replacing a held artifact is still allowed at the cap.
    changed = {**reach_doc("a-repo"), "starts": [{"module": "main"}]}
    assert push(ingest, name, key, envelope("reach", "a-repo", changed)).status_code == 201


def test_revoked_node_artifacts_are_not_used(ingest):
    name, key, pk = node(ingest)
    push(ingest, name, key, envelope("declared-inventory", name, DECL))
    assert len(store.artifact_documents(conn(), "declared-inventory")) == 1
    store.revoke_node(conn(), pk)
    assert store.artifact_documents(conn(), "declared-inventory") == []


# ------------------------------------------------------------------ design test

def test_two_code_nodes_two_inventories_and_no_cross_team_join(ingest, no_local_store):
    c = conn()
    # One server per team. 192.168.1.20 runs payments; 192.168.1.30 runs games.
    scan(c, {"192.168.1.20": [(8443, "https", "nginx", "1.27"), (22, "ssh", "OpenSSH", "9.6p1"),
                              (9000, "http", "minio", "2024")],
             "192.168.1.30": [(7777, "game", "", "")]})
    alice, akey, _ = node(ingest, "dev-alice", team="payments")
    bob, bkey, _ = node(ingest, "dev-bob", team="games")
    payments = declared_doc([("192.168.1.20", 8443, 8443, "api", 3),   # explicit: payments owns .20
                             ("0.0.0.0", 22, 22, "ssh", 5)], repo="payments-api")
    games = declared_doc([("192.168.1.30", 7777, 7777, "server", 2),   # explicit: games owns .30
                          ("0.0.0.0", 9000, 9000, "assets", 8),        # wildcard: only games hosts
                          ("::", 8443, 8443, "lobby", 9)], repo="game-server")
    assert push(ingest, alice, akey, envelope("declared-inventory", alice, payments)).status_code == 201
    assert push(ingest, bob, bkey, envelope("declared-inventory", bob, games)).status_code == 201

    docs = store.artifact_documents(c, "declared-inventory")
    assert sorted((d["node"], d["team"], d["doc"]["repos"][0]["repo"]) for d in docs) == [
        ("dev-alice", "payments", "payments-api"), ("dev-bob", "games", "game-server")]

    out = integ.run(c, "repograph")
    assert out["status"] == "ok" and out["source"] == "fleet"
    assert len(out["fleet"]["inventories"]) == 2
    # Each team is credited only on its own host.
    assert out["fleet"]["teams_seen"] == {"games": ["192.168.1.30:7777"],
                                          "payments": ["192.168.1.20:22", "192.168.1.20:8443"]}
    # games' wildcard 9000 does not cover payments' server: still undeclared there.
    assert out["undeclared_ports"] == ["192.168.1.20:9000"]
    # games' wildcard bindings were placed on its own host only, and not seen there.
    not_seen = sorted((b["address"], b["port"], b["team"]) for b in out["declared_not_seen"])
    assert not_seen == [("192.168.1.30", 8443, "games"), ("192.168.1.30", 9000, "games")]
    assert out["fleet"]["unplaced_wildcard"] == 0


def test_wildcard_from_a_team_with_no_host_is_unplaced(ingest, no_local_store):
    c = conn()
    scan(c, {"192.168.1.20": [(22, "ssh", "OpenSSH", "9.6p1")]})
    name, key, _ = node(ingest, team="games")
    push(ingest, name, key, envelope("declared-inventory", name,
                                     declared_doc([("0.0.0.0", 22, 22, "ssh", 1)], repo="g")))
    out = integ.run(c, "repograph")
    assert out["fleet"]["unplaced_wildcard"] == 1
    assert out["undeclared_ports"] == ["192.168.1.20:22"] and out["declared_not_seen"] == []


def test_without_store_or_fleet_repograph_is_unavailable(admin_client, no_local_store):
    out = integ.run(conn(), "repograph")
    assert out["status"] == "unavailable" and "no code node" in out["reason"]


# ------------------------------------------------------------------ ExploitGraph reach

def test_exploitgraph_uses_the_newest_pushed_reach_document(ingest, tmp_path):
    name, key, _ = node(ingest)
    push(ingest, name, key, envelope("reach", "old-repo", reach_doc("old-repo")))
    push(ingest, name, key, envelope("reach", "payments-api", reach_doc("payments-api")))
    c = conn()
    path, source = eg.pick_reach(c, {"reach_path": ""}, tmp_path)
    assert source["kind"] == "fleet" and source["node"] == "dev-alice" and source["not_used"] == 1
    assert json.loads(open(path).read())["repo"] == source["repo"]
    # A configured file wins.
    own = tmp_path / "own.json"
    own.write_text("{}")
    assert eg.pick_reach(c, {"reach_path": str(own)}, tmp_path) == (str(own), {"kind": "setting"})


def test_no_reach_anywhere(admin_client, tmp_path):
    assert eg.pick_reach(conn(), {"reach_path": ""}, tmp_path) == ("", None)


# ------------------------------------------------------------------ Fleet page

def test_advanced_view_lists_artifacts(admin_client, ingest):
    name, key, _ = node(ingest)
    push(ingest, name, key, envelope("declared-inventory", name, DECL))
    html = admin_client.get("/fleet?view=advanced").text
    assert "Artifacts" in html and "declared-inventory" in html and "dev-alice" in html
    basic = admin_client.get("/fleet?view=basic").text
    assert "1 artifact<" in basic


# ------------------------------------------------------------------ code-node script

SCRIPT = "deploy/code-node/code-node-sync.sh"

RG_STUB = r"""#!/usr/bin/env bash
echo "rg $*" >> "$STUB_LOG"
out=""; repo=""
while [ $# -gt 0 ]; do
  [ "$1" = "--out" ] && out="$2"; [ "$1" = "--repo" ] && repo="$2"; shift
done
case "$out" in
  *declared.json) printf '{"repos": [{"repo": "game server"}, {"repo": "lobby"}]}' > "$out" ;;
  *) printf '{"repo": "%s"}' "$repo" > "$out" ;;
esac
"""

# -c runs the real python (the script reads node.json and lists repos with it);
# -m photophore_sdk only logs, so no hub is needed.
PY_STUB = r"""#!/usr/bin/env bash
if [ "$1" = "-c" ]; then exec python3 "$@"; fi
echo "py $*" >> "$STUB_LOG"
exit "${STUB_PUSH_RC:-0}"
"""


def _code_node(tmp_path, repos, push_rc="0"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("phrour-repograph", RG_STUB), ("py-stub", PY_STUB)):
        p = bin_dir / name
        p.write_text(text)
        p.chmod(0o755)
    store_dir = tmp_path / "store"
    store_dir.mkdir()
    (store_dir / "graph.db").write_bytes(b"")
    node_dir = tmp_path / "node"
    node_dir.mkdir()
    (node_dir / "node.json").write_text(json.dumps({"sensor": "dev-bob", "hub": "https://hub.lan:8421"}))
    log = tmp_path / "calls.log"
    env = dict(PATH=f"{bin_dir}:/usr/bin:/bin", HOME=str(tmp_path), TMPDIR=str(tmp_path), STUB_LOG=str(log),
               REPOGRAPH_STORE=str(store_dir), PHOTOPHORE_NODE_DIR=str(node_dir),
               PHOTOPHORE_SDK_PY=str(bin_dir / "py-stub"), PHOTOPHORE_NODE_REPOS=repos,
               STUB_PUSH_RC=push_rc, PHOTOPHORE_DROP_PATHS="1")
    proc = subprocess.run(["bash", SCRIPT], env=env, capture_output=True, text=True, timeout=60)
    return proc, log.read_text().splitlines() if log.exists() else []


def test_code_node_script_pushes_declared_reach_then_heartbeat(tmp_path):
    proc, calls = _code_node(tmp_path, "all")
    assert proc.returncode == 0, proc.stderr
    pushes = [c for c in calls if c.startswith("py ")]
    assert "--kind declared-inventory --name dev-bob --drop-paths" in pushes[0]
    # Repo names with spaces survive, one reach push per repo.
    assert [c for c in calls if " reach --repo " in c] == [
        c for c in calls if c.startswith("rg ") and "reach" in c]
    assert sum(" reach --repo game server " in c for c in calls) == 1
    assert sum("--kind reach" in c for c in pushes) == 2
    assert pushes[-1].endswith("heartbeat --config-dir " + str(tmp_path / "node"))


def test_code_node_script_reports_a_failed_push(tmp_path):
    proc, calls = _code_node(tmp_path, "lobby", push_rc="1")
    assert proc.returncode == 1 and "declared inventory push failed" in proc.stderr
    assert any("heartbeat" in c for c in calls)  # still runs the heartbeat


def test_code_node_script_needs_a_joined_node(tmp_path):
    (tmp_path / "bin").mkdir()
    rg = tmp_path / "bin" / "phrour-repograph"
    rg.write_text("#!/bin/sh\n")
    rg.chmod(0o755)
    (tmp_path / "store").mkdir()
    (tmp_path / "store" / "graph.db").write_bytes(b"")
    env = dict(PATH=f"{tmp_path / 'bin'}:/usr/bin:/bin", HOME=str(tmp_path),
               REPOGRAPH_STORE=str(tmp_path / "store"), PHOTOPHORE_NODE_DIR=str(tmp_path / "none"))
    proc = subprocess.run(["bash", SCRIPT], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 2 and "run node join first" in proc.stderr
