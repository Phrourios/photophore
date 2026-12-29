"""Host sensor: procfs parsing, secret names only, Docker and UFW findings,
and the signed path into the real ingest app."""
import json
import socketserver
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "host"))

from photophore_host import collect as collectmod  # noqa: E402
from photophore_host import docker, net, procs, ufw  # noqa: E402
from photophore_host.config import Config, load  # noqa: E402
from photophore_host.outbox import Outbox, push  # noqa: E402

SECRET_VALUE = "top-secret-value-123"
OTHER_SECRET = "ghp_secretvalue456"

TCP_HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt "
              "  uid  timeout inode\n")


def tcp_row(port, address_hex, inode, state="0A"):
    return (f"   0: {address_hex}:{port:04X} 00000000:0000 {state} "
            f"00000000:00000000 00:00000000 00000000 1000 0 {inode} 1 0 0 10 0\n")


def build_proc(root: Path) -> Path:
    """A fake /proc with two listeners, one AI process and one other process."""
    (root / "net").mkdir(parents=True)
    (root / "net" / "tcp").write_text(
        TCP_HEADER
        + tcp_row(11434, "00000000", 111)          # 0.0.0.0:11434, ollama
        + tcp_row(9000, "0100007F", 222)           # 127.0.0.1:9000, nothing owns it
        + tcp_row(22, "0100007F", 333, state="01")  # not listening
    )
    (root / "net" / "tcp6").write_text(
        TCP_HEADER + tcp_row(8080, "0" * 32, 444)  # [::]:8080
    )

    ollama = root / "4242"
    (ollama / "fd").mkdir(parents=True)
    (ollama / "cmdline").write_bytes(b"ollama\0serve\0")
    (ollama / "comm").write_text("ollama\n")
    (ollama / "environ").write_bytes(
        b"PATH=/usr/bin\0OLLAMA_API_KEY=" + SECRET_VALUE.encode() + b"\0HOME=/root\0"
    )
    (ollama / "fd" / "3").symlink_to("socket:[111]")

    other = root / "5150"
    other.mkdir()
    (other / "cmdline").write_bytes(b"/usr/bin/python3\0app.py\0")
    (other / "comm").write_text("python3\n")
    (other / "environ").write_bytes(b"PATH=/usr/bin\0GITHUB_TOKEN=" + OTHER_SECRET.encode() + b"\0")
    return root


def make_cfg(tmp_path, proc_root, **over):
    cfg = Config(
        sensor_name="host-1",
        hub_url="http://hub",
        key="k" * 30,
        state_dir=tmp_path / "state",
        proc_root=proc_root,
        docker=False,
        ufw=False,
        ai_ports=frozenset({11434, 8080}),
    )
    for key, value in over.items():
        setattr(cfg, key, value)
    return cfg


def exposure(events, code):
    return [e for e in events if e["kind"] == "host.exposure" and e["data"]["code"] == code]


# ------------------------------------------------------------------ procfs

def test_parse_tcp_keeps_listeners_only(tmp_path):
    proc = build_proc(tmp_path / "proc")
    text = (proc / "net" / "tcp").read_text()
    found = net.parse_tcp(text, "tcp")
    assert [(l.address, l.port) for l in found] == [("0.0.0.0", 11434), ("127.0.0.1", 9000)]


def test_ipv6_wildcard_and_owner_mapping(tmp_path):
    proc = build_proc(tmp_path / "proc")
    found = net.listeners(proc)
    by_port = {l.port: l for l in found}
    assert by_port[11434].pid == 4242 and by_port[11434].process == "ollama"
    assert by_port[8080].address == "::" and by_port[8080].wildcard()
    assert by_port[9000].pid is None and not by_port[9000].wildcard()


def test_ai_process_match_is_not_a_substring_match(tmp_path):
    assert procs.looks_like_ai(("/usr/bin/lmsensor",)) is None
    assert procs.looks_like_ai(("/usr/bin/ollama", "serve")) == "ollama"
    assert procs.looks_like_ai(("/usr/bin/python3", "-m", "vllm.entrypoints.openai.api_server")) == "vllm"
    assert procs.looks_like_ai(("/opt/comfyui/main.py",)) == "comfyui"


def test_processes_report_argv_and_uid(tmp_path):
    found = procs.processes(build_proc(tmp_path / "proc"))
    assert len(found) == 1
    assert found[0].pid == 4242 and found[0].pattern == "ollama"
    assert found[0].argv == ("ollama", "serve")


# ------------------------------------------------------------------ findings

def test_wildcard_ai_bind_is_a_high_finding(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc))
    wild = exposure(events, "wildcard-bind")
    by_port = {e["data"]["port"]: e for e in wild}
    assert by_port[11434]["severity"] == "high"
    assert by_port[11434]["data"]["process"] == "ollama"
    assert by_port[8080]["severity"] == "high"  # AI port in the config is enough
    assert 9000 not in by_port  # loopback is fine
    for event in wild:
        assert event["data"]["fix"]


def test_wildcard_non_ai_bind_is_not_a_finding(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc, ai_ports=frozenset({1234})))
    wild = exposure(events, "wildcard-bind")
    assert {e["data"]["port"]: e["severity"] for e in wild} == {11434: "high"}
    inv = [e for e in events if e["kind"] == "host.inventory"][0]
    assert "8080" in inv["data"]["raw_listeners"]  # still visible in the inventory
    assert any(e["data"]["port"] == 11434 and e["data"]["pid"] == 4242 for e in wild)


def test_inventory_lists_listeners_and_processes(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc))
    inv = [e for e in events if e["kind"] == "host.inventory"]
    assert len(inv) == 1 and inv[0]["severity"] == "info"
    data = inv[0]["data"]
    assert data["listeners"] == 3 and data["ai_processes"] == 1
    assert data["listening_ports"] == [8080, 9000, 11434]
    assert "11434" in data["raw_listeners"] and "ollama" in data["raw_processes"]
    assert "listen=11434" in data["raw_processes"]


def test_secret_env_names_leave_but_values_never_do(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc))
    blob = json.dumps(events)
    assert SECRET_VALUE not in blob and OTHER_SECRET not in blob
    names = [e for e in events if e["kind"] == "host.inventory"][0]["data"]["secret_env_names"]
    assert "OLLAMA_API_KEY" in names and "GITHUB_TOKEN" in names
    assert not any("secretvalue" in name.lower() or "top-secret" in name for name in names)


def test_ufw_allow_rules_for_ai_ports(tmp_path):
    sample = (
        "Status: active\n\n"
        "To                         Action      From\n"
        "--                         ------      ----\n"
        "11434/tcp                  ALLOW       Anywhere\n"
        "22/tcp                     ALLOW       Anywhere\n"
        "8188                       ALLOW       192.168.1.0/24\n"
        "11434/tcp (v6)             ALLOW       Anywhere (v6)\n"
    )
    result = types.SimpleNamespace(returncode=0, stdout=sample, stderr="")
    status = ufw.status({11434, 8188}, runner=lambda *a, **k: result, euid=0)
    assert status["state"] == "active"
    assert [rule["ports"] for rule in status["ai_allows"]] == ["11434", "8188", "11434"]
    assert status["ai_allows"][2]["source"] == "Anywhere"

    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc, ufw=True,
                                         ai_ports=frozenset({11434, 8188})),
                                euid=0, ufw_runner=lambda *a, **k: result)
    flagged = exposure(events, "ufw-ai-allow")
    assert {e["target"] for e in flagged} == {"ufw/11434", "ufw/8188"}
    assert all(e["severity"] == "medium" and e["data"]["fix"] for e in flagged)


def test_ufw_is_skipped_without_root(tmp_path):
    def boom(*_a, **_k):
        raise AssertionError("ufw must not run as a normal user")

    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc, ufw=True), ufw_runner=boom, euid=1000)
    assert exposure(events, "ufw-ai-allow") == []
    inv = [e for e in events if e["kind"] == "host.inventory"][0]
    assert inv["data"]["ufw"] == "skipped"


# ------------------------------------------------------------------ docker

DOCKER_BODY = [{
    "Id": "abc123",
    "Names": ["/ollama"],
    "Image": "ollama/ollama",
    "Ports": [
        {"IP": "0.0.0.0", "PrivatePort": 11434, "PublicPort": 11434, "Type": "tcp"},
        {"IP": "127.0.0.1", "PrivatePort": 9090, "PublicPort": 9090, "Type": "tcp"},
    ],
}]


@pytest.fixture()
def docker_socket(tmp_path):
    path = tmp_path / "docker.sock"
    body = json.dumps(DOCKER_BODY).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path.startswith("/containers/json")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = socketserver.UnixStreamServer(str(path), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield path
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_docker_socket_read_and_published_ports(tmp_path, docker_socket):
    assert docker.socket_usable(docker_socket)
    published = docker.published(docker.containers(docker_socket))
    assert [p["public_port"] for p in published] == [11434, 9090]
    assert published[0]["wildcard"] is True and published[1]["wildcard"] is False


def test_docker_wildcard_publish_is_a_finding(tmp_path, docker_socket):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc, docker=True, docker_socket=docker_socket))
    found = exposure(events, "docker-wildcard-publish")
    assert len(found) == 1
    event = found[0]
    assert event["severity"] == "high" and event["data"]["public_port"] == 11434
    assert event["data"]["container"] == "ollama" and event["data"]["fix"]


def test_docker_missing_socket_skips_cleanly(tmp_path):
    proc = build_proc(tmp_path / "proc")
    events = collectmod.collect(make_cfg(tmp_path, proc, docker=True,
                                         docker_socket=tmp_path / "missing.sock"))
    inv = [e for e in events if e["kind"] == "host.inventory"][0]
    assert inv["data"]["docker_checked"] is False and inv["data"]["docker_error"]
    assert exposure(events, "docker-wildcard-publish") == []


# ------------------------------------------------------------------ config, signing, kinds

def test_config_load(tmp_path):
    key = tmp_path / "key"
    key.write_text("secret-value\n")
    key.chmod(0o600)
    path = tmp_path / "host.toml"
    path.write_text(
        f'[sensor]\nname="host-1"\nhub_url="http://192.168.1.10:8421/"\nallow_plaintext=true\nkey_file="{key}"\n'
        f'state_dir="{tmp_path}"\n'
        f'[host]\ninterval_s=300\ndocker=false\ndocker_socket="/run/docker.sock"\n'
        f'ufw=false\nai_ports=[11434, 8000]\n'
    )
    cfg = load(path)
    assert cfg.hub_url == "http://192.168.1.10:8421"
    assert cfg.interval_s == 300 and cfg.docker is False and cfg.ufw is False
    assert cfg.ai_ports == frozenset({11434, 8000})
    path.write_text(path.read_text().replace("interval_s=300", "interval_s=5"))
    with pytest.raises(ValueError):
        load(path)


def test_key_file_must_be_owner_only(tmp_path):
    key = tmp_path / "key"
    key.write_text("secret-value\n")
    path = tmp_path / "host.toml"
    path.write_text(
        f'[sensor]\nname="host-1"\nhub_url="http://192.168.1.10:8421/"\nallow_plaintext=true\nkey_file="{key}"\n'
        f'state_dir="{tmp_path}"\n'
    )
    key.chmod(0o600)
    assert load(path).key == "secret-value"
    key.chmod(0o644)
    with pytest.raises(ValueError, match="must not be readable by group or others"):
        load(path)


def test_signing_copy_matches_the_hub():
    assert (ROOT / "app" / "signing.py").read_text() == \
        (ROOT / "sensors" / "host" / "photophore_host" / "signing.py").read_text()


def test_secretfile_copy_matches_the_sdk():
    assert (ROOT / "sdk" / "photophore_sdk" / "secretfile.py").read_text() == \
        (ROOT / "sensors" / "host" / "photophore_host" / "secretfile.py").read_text()


def test_platform_registers_the_host_kind():
    from app import platform_store as store

    assert "host" in store.SENSOR_KINDS
    assert {"host.inventory", "host.exposure"} <= set(store.EVENT_KINDS)
    assert set(store.KINDS_BY_SENSOR["host"]) == {
        "host.inventory", "host.exposure", "host.automation", "model.artifact", "sensor.health"}


def test_outbox_cap_keeps_newest(tmp_path):
    small = Outbox(tmp_path / "state", max_rows=5)
    for i in range(20):
        small.enqueue({"n": i})
    assert small.size() == 5 and [e["n"] for _, e in small.pending(10)] == [15, 16, 17, 18, 19]


# ------------------------------------------------------------------ hub path

@pytest.fixture()
def ingest(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    from app.ingest import create_ingest_app

    with TestClient(create_ingest_app(), client=("192.168.1.50", 40000)) as c:
        yield c


def test_host_events_land_in_the_hub(tmp_path, ingest):
    from app import db as dbmod
    from app import platform_store as store

    key = store.register_sensor(dbmod.get_conn(), "host-1", "host", "", ["192.168.1.50"], 900)
    proc = build_proc(tmp_path / "proc")
    cfg = make_cfg(tmp_path, proc, key=key, docker=False, ufw=False)
    outbox = Outbox(cfg.state_dir)
    for event in collectmod.collect(cfg, euid=1000):
        outbox.enqueue(event)

    def sender(url, body, headers):
        response = ingest.post("/ingest/v1/events", content=body, headers=headers)
        return response.status_code, response.json()

    queued = outbox.size()
    sent = push(cfg, outbox, sender, log=lambda *_: None)
    assert outbox.size() == 0 and sent == queued

    conn = dbmod.get_conn()
    rows = {(r[0], r[1]) for r in conn.execute("SELECT kind, severity FROM events")}
    assert ("host.inventory", "info") in rows
    assert ("host.exposure", "high") in rows
    assert conn.execute("SELECT rejected FROM sensors").fetchone()[0] == 0
    stored = conn.execute("SELECT data FROM events").fetchall()
    blob = "".join(r[0] for r in stored)
    assert SECRET_VALUE not in blob and OTHER_SECRET not in blob


def test_secret_values_in_argv_are_redacted(tmp_path):
    proc = build_proc(tmp_path / "proc")
    (proc / "4242" / "cmdline").write_bytes(
        b"vllm\0serve\0--api-key\0sk-live-SECRET123\0--port\0" b"8000\0")
    events = collectmod.collect(make_cfg(tmp_path, proc))
    blob = json.dumps(events)
    assert "sk-live-SECRET123" not in blob
    inv = [e for e in events if e["kind"] == "host.inventory"][0]
    assert "--api-key [redacted]" in inv["data"]["raw_processes"]
    assert procs.redact_argv(["--api-key=abc", "--port", "1"]) == ("--api-key=[redacted]", "--port", "1")
    assert procs.redact_argv(["serve", "https://user:pw@host/x"])[1] == "https://[redacted]@host/x"
