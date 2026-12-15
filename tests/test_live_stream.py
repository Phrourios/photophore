"""Live page, poll fallback and SSE stream: auth, filters, resume, keep-alive."""
import json
import socket
import threading
import time
import uuid

import httpx
import uvicorn

from app import db as dbmod
from app import outbox, schema
from app import platform_store as store
from tests.helpers import make_user


def _sensor(conn, name="scanner-1", kind="scanner"):
    store.register_sensor(conn, name, kind, "", ["192.168.1.40"], 900)
    return store.active_sensor(conn, name)


def _event(sensor, kind, severity, summary, data=None):
    return {
        "v": 1, "sensor_id": sensor["name"], "event_id": str(uuid.uuid4()),
        "ts": "2026-12-15T10:00:00Z", "kind": kind, "severity": severity,
        "target": "192.168.1.10:9090", "summary": summary, "data": data or {},
    }


def test_live_routes_signed_out_redirect(client):
    for path in ("/live", "/live/stream", "/live/poll"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303, (path, r.status_code)
        assert r.headers["location"] == "/login"


def test_live_routes_require_admin(admin_client):
    conn = dbmod.get_conn()
    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    r = admin_client.post("/login", data={"username": "member", "password": "member password 1"},
                          follow_redirects=False)
    assert r.status_code == 303
    for path in ("/live", "/live/stream", "/live/poll"):
        assert admin_client.get(path).status_code == 404, path


def test_live_page_pulse_filters_and_escaping(admin_client):
    conn = dbmod.get_conn()
    sensor = _sensor(conn)
    store.ingest_batch(conn, sensor, [
        _event(sensor, "ai.exposure", "high", "<b>llm exposed</b>",
               {"finding": "no-auth", "service": "llama-swap"}),
        _event(sensor, "sensor.health", "low", "low noise"),
    ])
    html = admin_client.get("/live").text
    assert "Live" in html
    assert "/static/js/live.js" in html
    assert "pulse-strip" in html
    assert 'data-sensor="scanner-1"' in html
    assert "&lt;b&gt;llm exposed&lt;/b&gt;" in html
    assert "<b>llm exposed</b>" not in html
    assert "low noise" in html
    assert "finding:" in html and "event:" in html

    high = admin_client.get("/live?severity=high").text
    assert "low noise" not in high
    assert "llm exposed" in high

    findings_only = admin_client.get("/live?topic=finding").text
    assert "finding:" in findings_only
    assert ">event:" not in findings_only

    assert "llm exposed" not in admin_client.get("/live?site=99").text
    assert "llm exposed" in admin_client.get("/live?site=1").text


def test_pulse_strip_is_on_every_admin_page(admin_client):
    conn = dbmod.get_conn()
    _sensor(conn)
    for path in ("/dashboard", "/events", "/findings", "/sensors", "/live"):
        html = admin_client.get(path).text
        assert "pulse-strip" in html, path
    conn.execute("UPDATE sensors SET last_seen=0 WHERE name='scanner-1'")
    conn.commit()
    html = admin_client.get("/dashboard").text
    assert "is-stale" in html


def test_poll_returns_rows_and_advances_cursor(admin_client):
    conn = dbmod.get_conn()
    sensor = _sensor(conn)
    store.ingest_batch(conn, sensor, [
        _event(sensor, "sensor.health", "low", "first low"),
        _event(sensor, "ai.exposure", "high", "second high"),
    ])
    r = admin_client.get("/live/poll?after=0")
    assert r.status_code == 200
    data = r.json()
    assert len(data["rows"]) == 2
    assert data["rows"][0]["id"] < data["rows"][1]["id"]
    assert data["rows"][0]["payload"]["summary"] == "first low"
    assert data["next"] == data["rows"][1]["id"]
    assert data["more"] is False

    high = admin_client.get("/live/poll?after=0&severity=high").json()
    assert [row["payload"]["summary"] for row in high["rows"]] == ["second high"]
    assert high["next"] == data["next"]  # skipped low row is behind the cursor

    empty = admin_client.get(f"/live/poll?after={data['next']}").json()
    assert empty["rows"] == [] and empty["next"] == data["next"]

    topic = admin_client.get("/live/poll?after=0&topic=finding").json()
    assert topic["rows"] == []

    bad = admin_client.get("/live/poll?after=notanumber&severity=bogus&topic=bogus")
    assert bad.status_code == 200 and len(bad.json()["rows"]) == 2


def _start_server(app):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = sock.getsockname()[1]
    config = uvicorn.Config(app, log_level="error", lifespan="on", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    deadline = time.time() + 8
    while not server.started:
        if time.time() > deadline or not thread.is_alive():
            sock.close()
            raise RuntimeError("test server did not start")
        time.sleep(0.02)
    return server, thread, sock, port


def _stop_server(server, thread, sock):
    server.should_exit = True
    thread.join(timeout=5)
    sock.close()
    assert not thread.is_alive()


def _cookie_header(client):
    return "; ".join(f"{k}={v}" for k, v in client.cookies.items())


def test_stream_resumes_from_last_event_id_and_sends_keepalive(admin_client, monkeypatch):
    from app.main import create_app

    conn = dbmod.get_conn()
    r1 = outbox.write(conn, "event", "event:1", {"severity": "high", "kind": "k1"})
    r2 = outbox.write(conn, "event", "event:2", {"severity": "low", "kind": "k2"})
    r3 = outbox.write(conn, "event", "event:3", {"severity": "high", "kind": "k3"})
    conn.commit()

    monkeypatch.setattr(outbox, "POLL_INTERVAL", 0.05)
    monkeypatch.setattr(outbox, "KEEPALIVE_S", 0.2)
    server, thread, sock, port = _start_server(create_app())
    base = f"http://127.0.0.1:{port}"
    headers = {"Cookie": _cookie_header(admin_client)}
    try:
        # Exact resume after r1 with a severity filter: r2 is skipped, r3 arrives.
        with httpx.stream("GET", base + "/live/stream?severity=high",
                          headers={**headers, "Last-Event-ID": str(r1)},
                          timeout=httpx.Timeout(5.0, read=3.0)) as resp:
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("text/event-stream")
            assert resp.headers["cache-control"] == "no-cache"
            got = []
            for line in resp.iter_lines():
                if line.startswith("data:"):
                    got.append(json.loads(line[5:].strip()))
                    if len(got) == 1:
                        break
            assert [row["id"] for row in got] == [r3]
            assert got[0]["payload"]["kind"] == "k3"

        # With the newest id as Last-Event-ID and no new rows, a keep-alive
        # comment arrives on the 15 s timer (shortened here).
        with httpx.stream("GET", base + "/live/stream",
                          headers={**headers, "Last-Event-ID": str(r3)},
                          timeout=httpx.Timeout(5.0, read=3.0)) as resp:
            assert resp.status_code == 200
            saw_keepalive = False
            for line in resp.iter_lines():
                if line.startswith(":") and "keep-alive" in line:
                    saw_keepalive = True
                    break
            assert saw_keepalive
    finally:
        _stop_server(server, thread, sock)
    assert r1 < r2 < r3
    assert schema.latest() >= 3


def test_stream_ends_when_the_session_is_gone(admin_client, monkeypatch):
    from app.main import create_app
    from app.routers import live as live_router

    monkeypatch.setattr(outbox, "POLL_INTERVAL", 0.05)
    monkeypatch.setattr(outbox, "KEEPALIVE_S", 0.1)
    monkeypatch.setattr(live_router, "SESSION_RECHECK_S", 0.1)
    server, thread, sock, port = _start_server(create_app())
    headers = {"Cookie": _cookie_header(admin_client)}
    try:
        with httpx.stream("GET", f"http://127.0.0.1:{port}/live/stream", headers=headers,
                          timeout=httpx.Timeout(5.0, read=3.0)) as resp:
            assert resp.status_code == 200
            lines = resp.iter_lines()
            assert any(line.startswith(":") for line in lines)  # stream is open
            conn = dbmod.get_conn()
            conn.execute("DELETE FROM sessions")  # logout everywhere
            conn.commit()
            # The server must close the stream; iteration then ends without a read timeout.
            for _ in lines:
                pass
    finally:
        _stop_server(server, thread, sock)
