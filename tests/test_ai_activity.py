"""AI activity: sensor engine, /proc origins, hub gate, findings and page."""
import json
import os
import queue
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app import db as dbmod, findings, learning
from app import platform_store as store
from tests.test_phase1_local_ai_activity import DATA_DEFS, find_forbidden_keys, load_json, validate_schema
from tests.test_platform_admin import add, make_sensor

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "ai-activity"))
sys.path.insert(0, str(ROOT / "sensors" / "host"))

from photophore_ai_activity import __main__ as mainmod
from photophore_ai_activity import config as configmod
from photophore_ai_activity import engine as enginemod
from photophore_ai_activity import llamaswap, origin, procfs
from photophore_host import procs as hostprocs

SCHEMA = load_json("schema.json")
T0 = 1_797_000_000.0
SERVICE = configmod.Service("swap-1", "llama-swap", 8080)


def check(events):
    for event in events:
        if event["kind"] in DATA_DEFS:
            validate_schema(event["data"], SCHEMA["$defs"][DATA_DEFS[event["kind"]]], SCHEMA)
            assert not find_forbidden_keys(event["data"], set(SCHEMA["x-forbiddenKeys"]))
        clean, reason = store.validate_event(event, event["sensor_id"])
        assert reason is None, reason
    return events


def who(name, key):
    out = origin.Resolver("h", b"k").blank()
    out.update(kind="process", method="socket_inode", confidence="strong", candidate_count=1,
               key="hmac-sha256:" + key * 32, process={
                   "pid": 7, "started_at": "2026-12-16T10:04:25Z", "uid": 1, "comm": name, "exe": "/x",
                   "argv": [name], "cwd": "/", "parent_chain": [], "cgroup": "/", "systemd_unit": "",
                   "container": None})
    return out


class Rig:
    """An engine whose callers are named by the request's remote_ip field."""

    def __init__(self):
        self.engine = enginemod.Engine(
            "models-1", SERVICE, "model-host",
            lambda ip, headers, busy, age: who(ip, {"alice": "a", "bob": "b"}.get(ip, "c")),
            origin.Resolver("h", b"k").blank)

    def request(self, rid, model, caller, now, path="/v1/chat/completions"):
        self.engine.inflight({"op": "upsert", "requests": [{
            "id": rid, "model": model, "path": path, "method": "POST", "remote_ip": caller,
            "headers": {}, "timestamp": "2026-12-16T10:08:27.021512-07:00"}]}, now)

    def done(self, rid, now):
        self.engine.inflight({"op": "remove", "id": rid}, now)

    def models(self, now, **states):
        self.engine.model_states({"a": "stopped", "b": "stopped", **states}, now)

    def take(self):
        return check(self.engine.take())


def ops(events):
    return [(e["data"]["op"], e["data"]["model"]["id"]) for e in events if e["kind"] == "ai.model_event"]


# ------------------------------------------------------------------ engine

def test_a_swap_names_the_caller_and_the_model_in_use_it_displaced():
    rig = Rig()
    rig.models(T0, a="ready")
    assert rig.take() == []  # the state at connect is not a change
    rig.request("1", "a", "alice", T0 + 1)
    rig.request("2", "b", "bob", T0 + 2)
    rig.engine.tick(T0 + 5)
    queued = rig.take()
    assert ops(queued) == [("queued", "b")]
    assert queued[0]["data"]["previous"]["active_requests"] == 1
    rig.done("1", T0 + 9)
    rig.models(T0 + 9, a="stopping")
    rig.models(T0 + 10)
    rig.models(T0 + 10, b="starting")
    rig.models(T0 + 40, b="ready")
    rig.done("2", T0 + 50)
    events = rig.take()
    assert ops(events) == [("unload_started", "a"), ("unloaded", "a"), ("load_started", "b"), ("loaded", "b")]
    load = next(e for e in events if e["data"].get("op") == "load_started")
    assert load["data"]["previous"]["model"] == "a"
    assert load["data"]["previous"]["active_requests"] == 1
    assert load["data"]["previous"]["origin"]["process"]["comm"] == "alice"
    assert load["data"]["origin"]["process"]["comm"] == "bob"
    assert load["summary"] == "b: load started for bob (pid 7), displaced a in use by alice (pid 7)"
    request = next(e for e in events if e["kind"] == "ai.request" and e["data"]["model"]["requested"] == "b")
    assert request["data"]["correlation"]["caused_model_event"] == load["event_id"]
    assert request["data"]["correlation"]["id"] == load["data"]["trigger"]["correlation_id"]
    assert request["data"]["result"] == {"duration_ms": 48000, "queue_wait_ms": 38000}


def test_models_that_run_side_by_side_are_not_a_displacement():
    rig = Rig()
    rig.models(T0, a="ready")
    rig.request("1", "a", "alice", T0 + 1)
    rig.request("2", "b", "bob", T0 + 2)
    rig.models(T0 + 2.1, a="ready", b="starting")
    rig.engine.tick(T0 + 9)
    events = rig.take()
    assert ops(events) == [("load_started", "b")]
    assert events[0]["data"]["previous"] is None


def test_a_load_waits_for_its_request_then_says_it_found_none():
    rig = Rig()
    rig.models(T0)
    rig.models(T0 + 1, a="starting")
    rig.request("1", "a", "alice", T0 + 1.5)  # the two streams can arrive out of order
    load = rig.take()
    assert load[0]["data"]["trigger"]["kind"] == "request"
    rig.models(T0 + 2, a="starting", b="starting")
    assert rig.take() == []
    rig.engine.tick(T0 + 5)
    lonely = rig.take()
    assert ops(lonely) == [("load_started", "b")]
    assert lonely[0]["data"]["origin"]["confidence"] == "unattributed"
    assert lonely[0]["data"]["trigger"]["kind"] == "unknown"


def test_an_idle_unload_does_not_blame_the_next_caller():
    rig = Rig()
    rig.models(T0, a="ready")
    rig.models(T0 + 1)
    rig.request("1", "b", "bob", T0 + 5)
    rig.models(T0 + 5, b="starting")
    events = rig.take()
    assert events[0]["data"]["not_checked"] == ["runtime_idle_timeout", "runtime_unload_call"]
    assert events[1]["data"]["previous"]["active_requests"] == 0


def test_a_failed_load_is_an_event():
    rig = Rig()
    rig.models(T0)
    rig.request("1", "a", "alice", T0)
    rig.models(T0 + 1, a="starting")
    rig.models(T0 + 4)
    assert ops(rig.take()) == [("load_started", "a"), ("failed", "a")]


def test_routine_calls_become_one_row_and_an_hourly_count():
    rig = Rig()
    rig.models(T0, a="ready")
    for i in range(500):
        rig.request(str(i), "a", "alice", T0 + i)
        rig.done(str(i), T0 + i + 0.5)
    assert len(rig.take()) == 1
    rig.engine.flush_rollups(T0 + 600)
    rows = rig.take()
    assert [r["data"]["count"] for r in rows] == [500]
    assert rows[0]["data"]["not_checked"] == ["runtime_status", "tokens"]


def test_rollups_keep_the_top_callers_and_fold_the_rest():
    rig = Rig()
    rig.engine.resolve = lambda ip, headers, busy, age: dict(who("p", "a"), key=f"hmac-sha256:{int(ip):032x}")
    rig.models(T0, a="ready")
    for i in range(3000):
        rig.request(str(i), "a", str(i), T0)
        rig.done(str(i), T0)
    rig.take()
    rig.engine.flush_rollups(T0)
    rows = rig.take()
    assert len(rows) == 21 and sum(r["data"]["count"] for r in rows) == 3000
    assert rows[-1]["data"]["dim"]["bucket"] == "other"


def test_a_lost_stream_invents_no_change():
    rig = Rig()
    rig.models(T0, a="ready")
    rig.request("1", "a", "alice", T0)
    rig.engine.lost(T0 + 1)
    rig.models(T0 + 60, b="ready")
    assert ops(rig.take()) == []


# ------------------------------------------------------------------ adapter

def sse(kind, data, wrap=json.dumps):
    return b"data:" + json.dumps({"type": kind, "data": wrap(data)}).encode() + b"\n"


@pytest.mark.parametrize("wrap", [json.dumps, lambda x: x])
def test_the_adapter_reads_state_and_requests_only(wrap):
    assert llamaswap.parse(b"event:message\n") is None
    assert llamaswap.parse(sse("logData", {"data": "secret prompt"}, wrap)) is None
    assert llamaswap.parse(sse("profileChanged", {"active": None}, wrap)) is None
    states = [{"id": "a", "state": "ready"}, {"id": "p/x", "peerID": "p", "state": ""}]
    assert llamaswap.parse(sse("modelStatus", states, wrap)) == ("models", {"a": "ready"})
    assert llamaswap.parse(sse("inflight", {"operation": "snapshot"}, wrap)) == (
        "inflight", {"op": "snapshot", "requests": []})
    for bad in ({"operation": "upsert"}, {"operation": "new"}, [], {"operation": "remove"}):
        with pytest.raises(llamaswap.AdapterError):
            llamaswap.parse(sse("inflight", bad, wrap))


def test_only_allowlisted_headers_are_kept():
    kept = origin.claims({
        "User-Agent": "agent/1\n", "Authorization": "Bearer x", "Cookie": "y", "X-Photophore-Agent": "n" * 500,
        "Traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"})
    assert "Bearer" not in json.dumps(kept) and '"y"' not in json.dumps(kept)
    assert kept["user_agent"] == "agent/1 " and len(kept["agent"]) == 128
    assert kept["trace_id"].startswith("4bf9")
    assert origin.claims({"Cookie": "y"}) is None and origin.claims(None) is None


def test_the_redaction_copy_matches_the_host_sensor():
    argv = ("vllm", "--api-key", "sk-1", "--token=t", "http://u:p@h/", "--model", "m")
    assert procfs.redact_argv(argv) == hostprocs.redact_argv(argv)
    assert "sk-1" not in " ".join(procfs.redact_argv(argv))


@pytest.mark.parametrize("argv,kept", [
    (["ollama", "run", "llama3:8b", "tell me my diagnosis"], ["ollama", "run", "llama3:8b", "[text]"]),
    (["ollama", "run", "m:1", "tell", "me", "why"], ["ollama", "run", "m:1", "[text]"]),
    (["curl", "-d", '{"messages":1}', "http://h/v1"], ["curl", "-d", "[text]"]),
    (["llm", "--prompt=hello", "--n=4"], ["llm", "--prompt=[text]", "--n=4"]),
    (["llm", "-p", "hello"], ["llm", "-p", "[text]"]),
    (["python3", "-c", "print('x')"], ["python3", "-c", "[text]"]),
    (["python3", "-m", "nightly_agent", "--model", "q", "--token", "t"],
     ["python3", "-m", "nightly_agent", "--model", "q", "--token", "[redacted]"]),
    (["node", "/opt/app/agent.js", "--config=/etc/a.json"], ["node", "/opt/app/agent.js", "--config=/etc/a.json"]),
])
def test_free_text_on_a_command_line_never_leaves_the_host(argv, kept):
    assert procfs.safe_argv(argv) == kept


# ------------------------------------------------------------------ /proc

def fake_proc(root, rows, holders, name="tcp"):
    """rows: (src, dst, inode) as hex address pairs. holders: pid -> (comm, unit, inodes)."""
    (root / "net").mkdir(parents=True)
    lines = ["header"] + [
        f"0: {a} {b} 01 0:0 0:0 0 0 0 {inode} 1" for a, b, inode in rows]
    (root / "net" / name).write_text("\n".join(lines))
    (root / "stat").write_text("cpu 0\nbtime 1000\n")
    for pid, (comm, unit, inodes) in holders.items():
        base = root / str(pid)
        (base / "fd").mkdir(parents=True)
        for i, inode in enumerate(inodes):
            os.symlink(f"socket:[{inode}]", base / "fd" / str(i))
        os.symlink(f"/usr/bin/{comm}", base / "exe")
        (base / "cmdline").write_bytes(f"{comm}\0--api-key\0sk-secret".encode())
        (base / "cgroup").write_text(f"0::/system.slice/{unit}\n")
        (base / "stat").write_text(f"{pid} ({comm} x) S 0 1 1 0 -1 " + "0 " * 13 + "500 0\n")
    return root


LO, LAN, PEER = "0100007F", "0A01A8C0", "1401A8C0"  # 127.0.0.1, 192.168.1.10, 192.168.1.20


def mirror(addr, port, inode, server_inode="1", to=LO):
    return [(f"{addr}:{port:04X}", f"{to}:1F90", inode), (f"{to}:1F90", f"{addr}:{port:04X}", server_inode)]


def quiet(port):
    raise OSError("no sock_diag for a fake /proc")


def resolve(root, ip="127.0.0.1", **kw):
    kw.setdefault("last_sent", quiet)
    return origin.Resolver("model-host", b"k", root, **kw).resolve(SERVICE, ip, {"X-Photophore-Agent": "claims"})


def test_one_local_client_is_a_strong_origin(tmp_path):
    root = fake_proc(tmp_path / "p", mirror(LO, 40000, "50"), {
        42: ("python3", "nightly.service", ["50"]), 9: ("llama-swap", "swap.service", ["1"])})
    out = resolve(root)
    assert (out["confidence"], out["method"], out["process"]["pid"]) == ("strong", "socket_inode", 42)
    assert out["process"]["systemd_unit"] == "nightly.service" and out["automation"]["class"] == "service"
    assert "systemd_timer" in out["not_checked"] and "sk-secret" not in json.dumps(out)
    assert out["claimed"]["agent"] == "claims"
    hidden = resolve(root, hash_paths=True)
    assert "/usr/bin" not in json.dumps(hidden) and hidden["key"] == out["key"]


def test_two_clients_are_both_listed_and_none_is_picked(tmp_path):
    out = resolve(fake_proc(tmp_path / "p", mirror(LO, 40000, "50") + mirror(LO, 40001, "51"), {
        42: ("python3", "a.service", ["50"]), 43: ("node", "b.service", ["51"])}))
    assert out["confidence"] == "probable" and out["process"] is None and out["key"] is None
    assert [c["systemd_unit"] for c in out["candidates"]] == ["a.service", "b.service"]
    # One readable owner beside one we may not read is not a single candidate.
    out = resolve(fake_proc(tmp_path / "q", mirror(LO, 40000, "50") + mirror(LO, 40001, "51"), {
        42: ("python3", "a.service", ["50"])}))
    assert out["confidence"] == "probable" and "proc_permission_denied" in out["not_checked"]


def test_a_socket_that_only_listens_is_ruled_out(tmp_path):
    root = fake_proc(tmp_path / "p", mirror(LO, 40000, "50") + mirror(LO, 40001, "51"), {
        42: ("python3", "a.service", ["50"]), 43: ("qs", "dashboard.service", ["51"])})
    out = resolve(root, last_sent=lambda port: {"50": 3, "51": 90_000})
    assert (out["confidence"], out["process"]["pid"]) == ("strong", 42)
    # A socket the kernel says nothing about stays a candidate.
    assert resolve(root, last_sent=lambda port: {"50": 3})["confidence"] == "probable"
    late = origin.Resolver("h", b"k", root, last_sent=lambda port: {"50": 8_000, "51": 90_000})
    assert late.resolve(SERVICE, "127.0.0.1", age=8)["process"]["pid"] == 42
    assert late.resolve(SERVICE, "127.0.0.1")["confidence"] == "unattributed"
    assert "socket_activity" in resolve(root)["not_checked"]


def test_a_socket_that_serves_another_request_and_our_own_are_ruled_out(tmp_path, monkeypatch):
    rows = mirror(LO, 40000, "50") + mirror(LO, 40001, "51") + mirror(LO, 40002, "52")
    root = fake_proc(tmp_path / "p", rows, {
        42: ("python3", "a.service", ["50"]), 43: ("node", "b.service", ["51"]), 44: ("me", "s.service", ["52"])})
    monkeypatch.setattr(origin.os, "getpid", lambda: 44)
    resolver = origin.Resolver("h", b"k", root, last_sent=quiet)
    assert resolver.resolve(SERVICE, "127.0.0.1")["candidate_count"] == 2
    out = resolver.resolve(SERVICE, "127.0.0.1", busy={("127.0.0.1", 40000)})
    assert out["process"]["pid"] == 43
    out = resolver.resolve(SERVICE, "127.0.0.1", busy={("127.0.0.1", 40000), ("127.0.0.1", 40001)})
    assert out["confidence"] == "unattributed"


def test_a_connection_to_the_same_port_on_another_machine_is_not_a_client(tmp_path):
    rows = [(f"{LAN}:9C40", f"{PEER}:1F90", "50")]
    out = resolve(fake_proc(tmp_path / "p", rows, {42: ("curl", "x.scope", ["50"])}))
    assert out["confidence"] == "unattributed" and out["not_checked"] == ["short_lived_connection"]


def test_remote_and_hidden_clients(tmp_path):
    root = fake_proc(tmp_path / "p", [(f"{LAN}:1F90", f"{PEER}:9C40", "1"), (f"{LO}:1F90", f"{LO}:9C41", "1")], {})
    out = resolve(root, "192.168.1.20")
    assert (out["kind"], out["confidence"]) == ("remote", "strong")
    assert out["remote"] == {"addr": "192.168.1.20", "port": 40000}
    # An address the runtime names without a socket can come from a proxy header.
    assert resolve(root, "203.0.113.9")["confidence"] == "probable"
    assert resolve(root)["not_checked"] == ["container_netns"]
    assert resolve(tmp_path / "none")["not_checked"] == ["proc_net"]


def test_a_v4_client_of_a_dual_stack_listener_is_local(tmp_path):
    root = fake_proc(tmp_path / "p", mirror(LO, 40000, "50")[:1], {42: ("python3", "a.service", ["50"])})
    six = "0000000000000000FFFF0000"
    (root / "net" / "tcp6").write_text(f"h\n0: {six}{LO}:1F90 {six}{LO}:9C40 01 0:0 0:0 0 0 0 1 1")
    assert resolve(root)["process"]["pid"] == 42


# ------------------------------------------------------------------ end to end

class FakeSwap(BaseHTTPRequestHandler):
    """The part of llama-swap this sensor reads, with one slot for a model."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        feed = queue.Queue()
        self.server.feeds.append(feed)
        self.wfile.write(sse("modelStatus", self.server.states()) + sse("logData", {"data": "PROMPT TEXT"}))
        self.wfile.write(sse("inflight", {"operation": "snapshot"}))
        while (item := feed.get()) is not None:
            self.wfile.write(item)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.server.serve(self, body["model"])


class SwapServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), FakeSwap)
        self.feeds, self.loaded, self.lock, self.n = [], "a", threading.Lock(), 0

    def states(self, **over):
        return [{"id": m, "state": over.get(m, "ready" if m == self.loaded else "stopped")} for m in "ab"]

    def send(self, item):
        for feed in self.feeds:
            feed.put(item)

    def serve(self, handler, model):
        self.n += 1
        rid = str(self.n)
        self.send(sse("inflight", {"operation": "upsert", "request": {
            "id": rid, "model": model, "req_path": "/v1/chat/completions", "method": "POST",
            "remote_ip": handler.client_address[0], "timestamp": datetime.now(timezone.utc).isoformat(),
            "req_headers": {"User-Agent": handler.headers.get("User-Agent", ""), "Authorization": "Bearer no"}}}))
        with self.lock:
            if model != self.loaded:
                old, self.loaded = self.loaded, ""
                self.send(sse("modelStatus", self.states(**{old: "stopping"})))
                self.send(sse("modelStatus", self.states(**{model: "starting"})))
                time.sleep(0.3)
                self.loaded = model
                self.send(sse("modelStatus", self.states()))
            time.sleep(0.3)
        handler.send_response(200)
        handler.end_headers()
        self.send(sse("inflight", {"operation": "remove", "id": rid}))


LISTENER = ("import sys,urllib.request as u;"
            "u.urlopen(f'http://127.0.0.1:{sys.argv[1]}/api/events').read()")
CLIENT = ("import sys,json,urllib.request as u;"
          "u.urlopen(u.Request(f'http://127.0.0.1:{sys.argv[1]}/v1/chat/completions',"
          "json.dumps({'model':sys.argv[2],'prompt':'PROMPT TEXT'}).encode())).read()")


@pytest.mark.skipif(not Path("/proc/net/tcp").exists(), reason="needs Linux /proc")
def test_real_sockets_from_two_processes_to_a_hub_page(tmp_path, admin_client):
    server = SwapServer()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cfg = configmod.Config("models-1", "http://127.0.0.1", "k", tmp_path,
                           (configmod.Service("swap-1", "llama-swap", server.server_port),), "model-host")
    events, stop = [], threading.Event()
    worker = threading.Thread(target=mainmod.loop, args=(cfg, events.append, lambda: None, stop), daemon=True)
    worker.start()
    # Dashboards that sit on the event stream, as on a real model host.
    idle = [subprocess.Popen([sys.executable, "-c", LISTENER, str(server.server_port)]) for _ in range(3)]
    try:
        for _ in range(200):
            if len(server.feeds) == 4:
                break
            time.sleep(0.05)
        time.sleep(origin.SEND_SLACK_S + 0.3)
        run = []
        for n, model in enumerate("ab"):  # b arrives while a is being served
            run.append(subprocess.Popen([sys.executable, "-c", CLIENT, str(server.server_port), model]))
            for _ in range(200):
                if server.n > n:
                    break
                time.sleep(0.01)
        pids = [p.pid for p in run]
        assert [p.wait(20) for p in run] == [0, 0]
        for _ in range(100):
            if sum(e["kind"] == "ai.request" for e in events) == 2 and any(
                    e["data"].get("status") == "ok" for e in events):
                break
            time.sleep(0.05)
        events = list(events)  # what follows is the gap report for the closed stream
    finally:
        stop.set()
        for process in idle:
            process.kill()
            process.wait()
        server.send(None)
        server.shutdown()
        worker.join(5)
    check(events)
    assert "PROMPT TEXT" not in json.dumps(events) and "Bearer" not in json.dumps(events)
    requests = {e["data"]["model"]["requested"]: e["data"] for e in events if e["kind"] == "ai.request"}
    for model, pid in zip("ab", pids):
        got = requests[model]["origin"]
        assert (got["confidence"], got["method"]) == ("strong", "socket_inode"), got
        assert got["process"]["pid"] == pid
    load = next(e for e in events if e["data"].get("op") == "load_started")
    assert load["data"]["model"]["id"] == "b" and load["data"]["previous"]["model"] == "a"

    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "models-1", "ai-activity")
    assert store.ingest_batch(conn, sensor, events)["rejected"] == []
    findings.derive(conn)
    page = admin_client.get("/activity").text
    assert "load started" in page and "swap-1 ok" in page and "PROMPT" not in page


# ------------------------------------------------------------------ hub

def sample(name):
    return next(e["event"] for e in load_json("timeline.json")["events"] if e["name"] == name)


def test_the_hub_refuses_content_and_other_sensors(admin_client):
    event = json.loads(json.dumps(sample("request.sample")))
    name = event["sensor_id"]
    assert store.validate_event(event, name)[1] is None
    event["data"]["endpoint"]["extra"] = [{"Prompt": "hello"}]
    assert "is content" in store.validate_event(event, name)[1]
    event = json.loads(json.dumps(sample("request.sample")))
    del event["data"]["origin"]["confidence"]
    assert "confidence" in store.validate_event(event, name)[1]
    conn = dbmod.get_conn()
    host = make_sensor(conn, "host-1", "host")
    out = store.ingest_batch(conn, host, [dict(sample("request.sample"), sensor_id="host-1")])
    assert "not allowed for a host sensor" in out["rejected"][0]["reason"]


def feed(conn, sensor, events):
    events = check(events)
    assert store.ingest_batch(conn, sensor, events)["rejected"] == []
    findings.derive(conn)


def contention(rig, at):
    rig.request(f"{at}1", "a", "alice", at)
    rig.models(at + 1, a="ready")
    rig.request(f"{at}2", "b", "bob", at + 2)
    rig.models(at + 3, a="stopping")
    rig.models(at + 4, b="starting")
    rig.models(at + 9, b="ready")
    rig.done(f"{at}1", at + 10)
    rig.done(f"{at}2", at + 10)
    return rig.take()


def test_repeated_contention_is_one_finding_per_caller(admin_client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "models-1", "ai-activity")
    rig = Rig()
    for hour in range(5):
        feed(conn, sensor, contention(rig, T0 + hour * 3600))
    rows = {r["title"]: r["severity"] for r in conn.execute("SELECT * FROM findings")}
    assert rows == {
        "b displaced a while alice used it, called by bob": "high",
        "First calls to a from alice": "low", "First calls to b from bob": "low"}


def test_a_new_caller_alerts_in_production_and_only_once(admin_client):
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "models-1", "ai-activity")
    rig, now = Rig(), time.time() + 5
    rig.models(now, a="ready")

    def call(rid, caller, at):
        rig.request(rid, "a", caller, at)
        rig.done(rid, at + 1)
        feed(conn, sensor, rig.take())

    call("1", "alice", now)
    learning.end_early(conn, "admin")
    learning.start_production(conn, "admin")
    before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    call("2", "alice", now + 4000)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == before
    for i in range(3):
        call(f"m{i}", "mallory", now + 4000 * (i + 2))
    rows = conn.execute("SELECT title, severity FROM alerts ORDER BY id").fetchall()[before:]
    assert [(r["title"], r["severity"]) for r in rows] == [
        ("New finding: First calls to a from mallory", "medium")]


def test_the_page_says_when_nothing_is_watching(admin_client, client):
    page = admin_client.get("/activity").text
    assert "Empty does not mean quiet" in page
    conn = dbmod.get_conn()
    sensor = make_sensor(conn, "models-1", "ai-activity")
    rig = Rig()
    feed(conn, sensor, contention(rig, time.time() - 60))
    rig.engine.flush_rollups(time.time())
    feed(conn, sensor, rig.take())
    add(conn, sensor, "sensor.health", "low", "models-1", "degraded",
        {"services": {"swap-1": "ConnectionRefusedError"}, "gaps": {"swap-1": 2}})
    page = admin_client.get("/activity").text
    assert "ConnectionRefusedError" in page and "2 gaps" in page
    assert "alice" in page and "in use" in page
