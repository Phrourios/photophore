#!/usr/bin/env python3
"""Prove the AI exposure path end to end on loopback.

This script starts six fake AI servers (Ollama, llama-swap, Open WebUI with
signup enabled, LM Studio, ComfyUI and llama.cpp). It starts the real ingest
app and the real hub on loopback ports, with a scratch PHOTOPHORE_DATA
directory. It registers a scanner through app.platform_store, runs the
scanner's AI checker against the six ports, builds ai.exposure events in the
same shapes sensors/scanner/photophore_scanner/run.py uses, signs them and
pushes them through the scanner outbox to the ingest app. It then loads the
hub's /findings page as a signed-in admin and checks that all six services
are tracked.

No nmap is needed and nothing leaves the machine. The nmap discovery and
version-detection path is covered by unit tests (tests/test_scanner.py); this
script exercises the exposure path that follows it: check, event, signature,
ingest, findings.

Exit status is 0 only when every check passes. Each check prints one line.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

SENSOR = "smoke-scanner"
CHECKS = ROOT / "sensors" / "scanner" / "checks"

# Auth is off on every fake service. Open WebUI also has signup enabled, so
# its two config flags are the findings the checker must raise.
SEEDED = {
    "ollama": {
        "/api/version": {"version": "0.12.6"},
        "/api/tags": {"models": [{"name": "llama3.1:8b"}]},
    },
    "llama-swap": {
        "/running": {"running": [{"model": "m", "state": "ready"}]},
        "/api/version": {"version": "v257"},
        "/v1/models": {"data": [{"id": "m"}]},
    },
    "open-webui": {
        "/api/config": {
            "name": "Open WebUI",
            "version": "0.13.3",
            "features": {"auth": False, "enable_signup": True},
        },
    },
    "lm-studio": {
        "/api/v0/models": {"data": [{"id": "m"}], "object": "list"},
    },
    "comfyui": {
        "/system_stats": {"system": {"comfyui_version": "0.3.60"}, "devices": [{}]},
    },
    "llama.cpp-server": {
        "/props": {"default_generation_settings": {}},
        "/v1/models": {"data": [{"id": "m"}]},
    },
}

FAILURES: list[str] = []


def check(label, fn, ctx):
    try:
        extra = fn(ctx)
    except Exception as exc:  # a failed check must not hide the next one
        FAILURES.append(label)
        print(f"FAIL {label}: {exc}")
        return False
    print(f"ok   {label}" + (f": {extra}" if extra else ""))
    return True


def norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


class FakeHandler(BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):
        entry = self.routes.get(self.path)
        if entry is None:
            data = b"404 page not found"
            status, content_type = 404, "text/plain"
        else:
            status, body = entry if isinstance(entry, tuple) else (200, entry)
            data = json.dumps(body).encode()
            content_type = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def serve(routes: dict) -> ThreadingHTTPServer:
    handler = type("BoundFakeHandler", (FakeHandler,), {"routes": routes})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def start_uvicorn(app, port: int = 0):
    import uvicorn

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                            access_log=False, proxy_headers=False, server_header=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("uvicorn did not start in 20 s")
        time.sleep(0.02)
    bound = server.servers[0].sockets[0].getsockname()[1]
    return server, thread, bound


def stop_uvicorn(server, thread):
    if server is None:
        return
    server.should_exit = True
    thread.join(timeout=10)


def step_database(ctx):
    from app import auth, db as dbmod, findings, platform_store as store

    dbmod.init_schema()
    conn = dbmod.get_conn()
    ctx["conn"] = conn
    ctx["dbmod"] = dbmod
    ctx["findings"] = findings
    admin = auth.create_user(conn, "admin", "smoke-password-123", is_admin=1)
    dbmod.set_setting(conn, "first_run_done", "1")
    ctx["token"] = auth.create_session(conn, admin["id"], "photophore-smoke")
    key = store.register_sensor(conn, SENSOR, "scanner", "smoke", ["127.0.0.1/32"], 900)
    ctx["sensor_key"] = key
    return "admin, session and scanner registered"


def step_zero_state(ctx):
    counts = ctx["findings"].derive(ctx["conn"])
    assert all(v == 0 for v in counts.values()), f"expected zero counts, got {counts}"
    return "derive reports zero findings on an empty database"


def step_fakes(ctx):
    servers = {name: serve(routes) for name, routes in SEEDED.items()}
    ctx["fake"] = servers
    ports = sorted(srv.server_address[1] for srv in servers.values())
    return f"{len(servers)} servers on ports {', '.join(str(p) for p in ports)}"


def step_ingest(ctx):
    from app.ingest import create_ingest_app

    server, thread, port = start_uvicorn(create_ingest_app())
    ctx["ingest"] = (server, thread)
    ctx["ingest_port"] = port
    return f"ingest on 127.0.0.1:{port}"


def step_hub(ctx):
    from app.main import create_app

    server, thread, port = start_uvicorn(create_app())
    ctx["hub"] = (server, thread)
    ctx["hub_port"] = port
    return f"hub on 127.0.0.1:{port}"


def step_checker(ctx):
    from photophore_scanner.checks import Checker, load_checks
    from photophore_scanner.probe import Prober
    from photophore_scanner.scope import Scope

    scope = Scope.from_dict({"include": ["127.0.0.1/32"]})
    checker = Checker(Prober(scope, timeout=2), load_checks(CHECKS))
    ai = {}
    found = {}
    for name, srv in ctx["fake"].items():
        svc = checker.inspect("127.0.0.1", srv.server_address[1])
        assert svc is not None, f"{name} was not identified on port {srv.server_address[1]}"
        ai[svc.key()] = svc
        found[name] = svc.service
    assert set(found) == set(SEEDED), f"identified {sorted(found)}"
    ctx["ai"] = ai
    ctx["scope"] = scope
    return "6 of 6 services identified with auth off"


def step_push(ctx):
    from photophore_scanner.config import Config
    from photophore_scanner.nmapscan import Host, Port
    from photophore_scanner.run import make_event, push
    from photophore_scanner.state import State, changes, snapshot

    host = Host(ip="127.0.0.1")
    for srv in ctx["fake"].values():
        port = srv.server_address[1]
        host.ports[port] = Port(port=port, service="http")
    snap = snapshot({"127.0.0.1": host}, ctx["ai"])
    events = [make_event(SENSOR, *item) for item in changes(None, snap)]
    exposures = [e for e in events if e["kind"] == "ai.exposure"]
    assert len(exposures) >= len(SEEDED), f"only {len(exposures)} ai.exposure events"
    assert all(e["sensor_id"] == SENSOR and e["v"] == 1 for e in events)

    state_dir = Path(ctx["data_dir"]) / "scanner-state"
    state = State(state_dir)
    state.enqueue(events)
    cfg = Config(sensor_name=SENSOR, hub_url=f"http://127.0.0.1:{ctx['ingest_port']}",
                 key=ctx["sensor_key"], state_dir=state_dir, scope=ctx["scope"],
                 checks_dir=CHECKS)
    pushed = push(cfg, state, log=lambda *a: None)
    assert pushed == len(events), f"pushed {pushed} of {len(events)} events"
    assert state.outbox_size() == 0, "outbox still has events after a successful push"
    return f"{len(events)} signed events accepted ({len(exposures)} ai.exposure)"


def step_findings(ctx):
    import httpx
    from app import config

    with httpx.Client(base_url=f"http://127.0.0.1:{ctx['hub_port']}", follow_redirects=False,
                      cookies={config.SESSION_COOKIE: ctx["token"]}) as client:
        response = client.get("/findings")
    assert response.status_code == 200, f"/findings answered {response.status_code}"
    body = response.text
    assert "Evidence" in body and "Target" in body, "/findings did not render its table"

    expected = {f"127.0.0.1:{srv.server_address[1]}": name for name, srv in ctx["fake"].items()}
    rows = ctx["conn"].execute(
        "SELECT target, title, severity FROM findings WHERE state='open'"
    ).fetchall()
    targets = {row["target"] for row in rows}
    assert targets == set(expected), f"findings targets {sorted(targets)}"
    for target, name in expected.items():
        assert target in body, f"{target} missing from /findings"
        titles = [row["title"] for row in rows if row["target"] == target]
        assert any(norm(name) in norm(title) for title in titles), \
            f"no {name} finding on {target}: {titles}"
    return f"{len(rows)} open findings across 6 services"


def main() -> int:
    data_dir = Path(tempfile.mkdtemp(prefix="photophore-smoke-"))
    os.environ["PHOTOPHORE_DATA"] = str(data_dir)
    ctx = {"data_dir": str(data_dir)}
    fake = {}
    hub = ingest = None
    try:
        if not check("scratch database, admin and scanner", step_database, ctx):
            return 1
        if not check("derive zero state", step_zero_state, ctx):
            return 1
        if not check("fake AI servers", step_fakes, ctx):
            return 1
        fake = ctx.get("fake", {})
        if not check("ingest app", step_ingest, ctx):
            return 1
        if not check("hub app", step_hub, ctx):
            return 1
        ingest, hub = ctx.get("ingest"), ctx.get("hub")
        if not check("scanner AI checker", step_checker, ctx):
            return 1
        if not check("signed push through the outbox", step_push, ctx):
            return 1
        if not check("hub /findings as admin", step_findings, ctx):
            return 1
    finally:
        if hub:
            stop_uvicorn(*hub)
        if ingest:
            stop_uvicorn(*ingest)
        for srv in fake.values():
            srv.shutdown()
            srv.server_close()
        shutil.rmtree(data_dir, ignore_errors=True)

    if FAILURES:
        print(f"smoke: {len(FAILURES)} check(s) failed")
        return 1
    print("smoke: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
