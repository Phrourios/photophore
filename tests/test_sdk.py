"""External integration SDK: signing, outbox, hub contract, and the example plugin."""
import http.server
import sys
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))
sys.path.insert(0, str(ROOT / "sdk" / "examples" / "arr"))

from photophore_sdk import Client  # noqa: E402
from photophore_sdk import signing as sdk_signing  # noqa: E402


@pytest.fixture()
def ingest(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=("192.168.1.77", 40000)) as c:
        yield c


def sender_for(ingest):
    def sender(url, body, headers):
        r = ingest.post("/ingest/v1/events", content=body, headers=headers)
        return r.status_code, r.json()

    return sender


def make_client(tmp_path, kind="ext", name="arr-guard", source="192.168.1.77"):
    from app import db as dbmod
    from app import platform_store as store

    key = store.register_sensor(dbmod.get_conn(), name, kind, "", [source], 900)
    key_file = tmp_path / f"{name}.key"
    key_file.write_text(key)
    return Client("http://127.0.0.1:8421", name, key_file,
                  outbox_file=tmp_path / f"{name}.jsonl")


def test_client_refuses_plaintext_to_a_lan_hub(tmp_path):
    with pytest.raises(ValueError, match="http to a non-loopback"):
        Client("http://192.168.1.10:8421", "arr-guard", tmp_path / "k")
    client = Client("http://192.168.1.10:8421", "arr-guard", tmp_path / "k",
                    allow_plaintext=True)
    assert client.hub_url == "http://192.168.1.10:8421"


def connect():
    from app import db as dbmod

    return dbmod.get_conn()


# ------------------------------------------------------------------ signing

def test_signed_headers_match_the_hub():
    from app import signing as hub_signing

    body = b'{"events":[]}'
    ours = sdk_signing.signed_headers("arr-guard", "k" * 30, body, ts=1_700_000_000, nonce="n" * 20)
    theirs = hub_signing.signed_headers("arr-guard", "k" * 30, body, ts=1_700_000_000, nonce="n" * 20)
    assert ours == theirs


# ------------------------------------------------------------------ contract

def test_ext_finding_becomes_a_tracked_finding(ingest, tmp_path):
    client = make_client(tmp_path)
    client.finding("http://192.168.1.20:8989", "ui-no-auth",
                   "Sonarr UI has no sign-in", "Turn on authentication.", "medium")
    out = client.send(sender_for(ingest))
    assert out == {"sent": 1, "rejected": 0, "pending": 0}
    assert client.size() == 0

    row = connect().execute("SELECT * FROM findings").fetchone()
    assert row["kind"] == "ext"
    assert row["target"] == "http://192.168.1.20:8989"
    assert row["title"] == "Sonarr UI has no sign-in"
    assert row["fix"] == "Turn on authentication."
    assert row["severity"] == "medium" and row["state"] == "open"


def test_ext_clear_resolves_the_finding(ingest, tmp_path):
    client = make_client(tmp_path)
    target = "http://192.168.1.20:8989"
    client.finding(target, "ui-no-auth", "Sonarr UI has no sign-in", "Turn on authentication.")
    client.send(sender_for(ingest))
    client.clear(target, "ui-no-auth")
    assert client.send(sender_for(ingest))["sent"] == 1

    row = connect().execute("SELECT * FROM findings").fetchone()
    assert row["state"] == "resolved"


def test_scanner_key_cannot_send_ext_finding(ingest, tmp_path):
    client = make_client(tmp_path, kind="scanner", name="scanner-1")
    client.finding("http://192.168.1.20:8989", "ui-no-auth", "x", "y")
    captured = {}

    def sender(url, body, headers):
        r = ingest.post("/ingest/v1/events", content=body, headers=headers)
        captured["result"] = r.json()
        return r.status_code, r.json()

    out = client.send(sender)
    assert out["sent"] == 0 and out["rejected"] == 1
    assert "not allowed for a scanner" in captured["result"]["rejected"][0]["reason"]
    assert connect().execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert connect().execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_outbox_keeps_events_while_the_hub_is_down(ingest, tmp_path):
    client = make_client(tmp_path)
    client.finding("http://192.168.1.20:8989", "ui-no-auth", "Sonarr UI has no sign-in", "Turn it on.")

    def down(url, body, headers):
        raise OSError("connection refused")

    out = client.send(down)
    assert out["pending"] == 1 and client.size() == 1

    out = client.send(sender_for(ingest))
    assert out == {"sent": 1, "rejected": 0, "pending": 0}
    assert connect().execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1


def test_health_sends_a_heartbeat(ingest, tmp_path):
    client = make_client(tmp_path)
    client.health()
    assert client.send(sender_for(ingest))["sent"] == 1
    kinds = {r[0] for r in connect().execute("SELECT kind FROM events")}
    assert kinds == {"sensor.health"}


def test_cli_parses_the_documented_form():
    from photophore_sdk.__main__ import build_parser

    args = build_parser().parse_args([
        "send", "--hub", "http://127.0.0.1:8421", "--sensor", "arr-guard",
        "--key-file", "/tmp/k", "finding", "--target", "http://192.168.1.20:8989",
        "--code", "ui-no-auth", "--title", "T", "--fix", "F",
    ])
    assert args.kind == "finding" and args.code == "ui-no-auth" and args.severity == "medium"


# ------------------------------------------------------------------ example plugin

class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        mode = self.server.mode
        if mode == "dashboard":
            body = b"<html><head><title>Sonarr</title></head><body><app-root></app-root></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
        elif mode == "login":
            body = b""
            self.send_response(302)
            self.send_header("Location", "/login")
        else:
            body = b"<html><head><title>Something else</title></head></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve(mode):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.mode = mode
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_arr_guard_flags_open_ui_and_clears_login(ingest, tmp_path):
    import arr_guard

    client = make_client(tmp_path, name="arr-guard")
    sonarr, radarr, other = _serve("dashboard"), _serve("login"), _serve("other")
    try:
        cfg = {"apps": {
            "sonarr": f"http://127.0.0.1:{sonarr.server_port}",
            "radarr": f"http://127.0.0.1:{radarr.server_port}",
            "bazarr": f"http://127.0.0.1:{other.server_port}",
        }}
        outcomes = arr_guard.run(cfg, client, sender=sender_for(ingest))
    finally:
        for srv in (sonarr, radarr, other):
            srv.shutdown()

    actions = {(action, app) for action, app, _ in outcomes}
    assert actions == {("finding", "sonarr"), ("clear", "radarr")}

    row = connect().execute("SELECT * FROM findings").fetchone()
    assert row["kind"] == "ext" and row["title"] == "Sonarr UI has no sign-in"
    assert row["severity"] == "medium"
    assert client.size() == 0
