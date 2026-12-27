"""Jobs that start by themselves, and whether their code needs a model."""
import json
import os
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensors" / "host"))

from photophore_host import aisigns, automations, docker  # noqa: E402
from photophore_host.collect import collect  # noqa: E402
from photophore_host.config import Config  # noqa: E402


@pytest.fixture
def home(tmp_path):
    folder = tmp_path / "root/home/dana"
    (folder / ".config/systemd/user/timers.target.wants").mkdir(parents=True)
    return folder


def put(path: Path, text: str, mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


def unit(home, name, command, extra="", timer="*-*-* 03:00:00", enabled=True):
    folder = home / ".config/systemd/user"
    put(folder / f"{name}.service", f"[Service]\n{extra}\nExecStart={command}\n")
    if timer:
        put(folder / f"{name}.timer", f"[Timer]\nOnCalendar={timer}\n")
        if enabled:
            (folder / f"timers.target.wants/{name}.timer").symlink_to(folder / f"{name}.timer")


def scan(home):
    return {r["name"]: r for r in automations.scan([home], home.parents[1]).records}


def signs(home, command, cwd=None):
    return aisigns.Reader(home, cwd or home, home.parents[1]).follow(command, "unit")


@pytest.mark.parametrize("name,body,use,routes", [
    ("a.py", "import anthropic\n", "calls", ["anthropic"]),
    ("a.py", "from google import genai\n", "calls", ["google"]),
    ("a.py", "import os, openai as o\n", "calls", ["openai"]),
    ("a.py", "requests.post(base + '/v1/chat/completions')\n", "calls", ["any"]),
    ("a.py", "subprocess.run(['claude', '-p', text])\n", "agent", []),
    ("a.py", "AGENT = '/usr/local/bin/pi'\n", "agent", []),
    ("a.py", "HOME = '/home/pi'\n", "none", []),
    ("a.py", "KNOWN = {'api.openai.com'}\n", "mentions", ["openai"]),
    ("a.py", '"""Once used /v1/chat/completions."""\n# import openai\n', "none", []),
    ("a.mjs", "import OpenAI from 'openai'\n", "calls", ["openai"]),
    ("a.mjs", "// import OpenAI from 'openai'\n", "none", []),
    ("a.sh", "git pull\nclaude -p 'sort the tickets'\n", "agent", []),
    ("a.sh", "echo claude is a name\n", "none", []),
    ("a.sh", "curl -s http://127.0.0.1:11434/api/generate -d @x\n", "calls", ["local"]),
    ("a.sh", "python3 - <<'E'\nimport anthropic\nE\n", "calls", ["anthropic"]),
])
def test_what_code_says(home, name, body, use, routes):
    found = signs(home, str(put(home / "app" / name, body)))
    assert (found.use, found.routes) == (use, routes)


def test_local_modules_and_scripts_are_followed(home):
    put(home / "app/lib/llm.py", "import os\nfrom openai import OpenAI\n")
    put(home / "app/lib/__init__.py", "")
    put(home / "app/main.py", "from lib import llm\n")
    put(home / "run.sh", "#!/bin/bash\ncd ~/app\nexec .venv/bin/python -m uvicorn \\\n  main:app --port 1\n")
    found = signs(home, str(home / "run.sh"))
    assert found.use == "calls"
    assert found.found[0] == {"sign": "calls", "name": "openai", "route": "openai",
                              "file": str(home / "app/lib/llm.py"), "line": 2}


@pytest.mark.parametrize("body", [
    "docker run --rm team/report\n", "ssh build-01 ./report\n", "cd /gone\npython3 -m report\n", "npx report-tool run\n"])
def test_code_that_was_not_read_is_never_clean(home, body):
    found = signs(home, str(put(home / "job.sh", body)))
    assert found.use == "unknown" and found.unread


def test_a_missing_script_and_a_program_are_not_clean(home):
    assert signs(home, "/usr/bin/python3 /srv/gone.py").unread == [{"file": "/srv/gone.py", "why": "file not found"}]
    put(home / "tool", "\x7fELF\0\0", 0o755)
    assert signs(home, str(home / "tool")).use == "unknown"


def test_code_in_a_circle_and_deep_code_end(home):
    put(home / "a.py", "import b\n")
    put(home / "b.py", "import a\n")
    assert signs(home, str(home / "a.py")).use == "none"
    for i in range(60):
        put(home / f"deep/m{i}.py", f"import m{i + 1}\n")
    found = signs(home, str(home / "deep/m0.py"))
    assert found.capped and found.use == "unknown" and len(found.files) <= aisigns.MAX_FILES


def test_timers_services_and_what_nothing_starts(home):
    put(home / "job.py", "import anthropic\n")
    unit(home, "nightly", "/usr/bin/python3 %h/job.py")
    unit(home, "paused", "/usr/bin/python3 %h/job.py", enabled=False)
    unit(home, "unused", "/usr/bin/python3 %h/none.py", timer="")
    jobs = scan(home)
    assert jobs["nightly"]["trigger"] == "timer" and jobs["nightly"]["schedule"] == "*-*-* 03:00:00"
    assert jobs["nightly"]["enabled"] and jobs["nightly"]["ai_use"] == "calls"
    assert not jobs["paused"]["enabled"] and "unused" not in jobs


def test_a_unit_linked_from_a_project_is_read(home):
    real = put(home / "work/desk/systemd/desk.service", "[Service]\nExecStart=/usr/bin/claude -p x\n")
    folder = home / ".config/systemd/user"
    (folder / "desk.service").symlink_to(real)
    (folder / "default.target.wants").mkdir()
    (folder / "default.target.wants/desk.service").symlink_to(real)
    assert scan(home)["desk"]["ai_use"] == "agent"


def test_cron_tables(home):
    root = home.parents[1]
    put(home / "sum.py", "from openai import OpenAI\n")
    put(root / "etc/crontab", "SHELL=/bin/sh\n# m h\n0 6 * * 1-5 dana python3 /srv/x.py\n")
    put(root / "etc/cron.d/team", f"@daily dana cd {home} && python3 sum.py --token hunter2\n")
    put(root / "var/spool/cron/dana", "*/5 * * * * claude --dangerously-skip-permissions -p 'secret words'%stdin\n")
    jobs = automations.scan([home], root).records
    assert sorted((j["ai_use"], j["owner"], j["schedule"]) for j in jobs) == [
        ("agent", "dana", "*/5 * * * *"), ("calls", "dana", "@daily"), ("unknown", "dana", "0 6 * * 1-5")]
    assert next(j for j in jobs if j["ai_use"] == "agent")["open_permissions"]
    assert "hunter2" not in json.dumps(jobs) and "secret" not in json.dumps(jobs)


def test_agent_schedulers_keep_the_prompt_here(home):
    put(home / ".claude/scheduled-tasks/morning/SKILL.md", "Read the private mail")
    put(home / ".hermes/cron/jobs.json", json.dumps({"jobs": [
        {"id": "ab12", "name": "Read the private mail", "prompt": "private", "schedule_display": "every 1h"},
        {"id": "cd34", "enabled": False}, "junk"]}))
    jobs = scan(home)
    assert {(n, j["enabled"]) for n, j in jobs.items()} == {("morning", True), ("ab12", True), ("cd34", False)}
    assert "private" not in json.dumps(jobs)
    put(home / ".hermes/cron/jobs.json", "[" * 5000)
    assert set(scan(home)) == {"morning"}


def test_built_with_is_a_sign_and_never_a_verdict(home):
    unit(home, "job", "/usr/bin/python3 %h/repo/src/job.py")
    put(home / "repo/src/job.py", "print(1)\n")
    assert scan(home)["job"]["built_with"] == []
    (home / "repo/.git").mkdir()
    put(home / "repo/CLAUDE.md", "")
    assert scan(home)["job"]["built_with"] == ["CLAUDE.md"]


def config(home, tmp_path):
    return Config(sensor_name="host-1", hub_url="", key="", state_dir=tmp_path / "state", docker=False, ufw=False,
                  proc_root=tmp_path / "proc", automations=True, agent_homes=(str(home),),
                  systemd_root=home.parents[1])


def test_one_event_when_new_when_changed_and_once_a_day(home, tmp_path, monkeypatch):
    put(home / "job.py", "print(1)\n")
    unit(home, "job", "/usr/bin/python3 %h/job.py")
    cfg = config(home, tmp_path)
    clock = [1_000_000.0]
    monkeypatch.setattr("photophore_host.collect.time.time", lambda: clock[0])

    def run():
        events = collect(cfg)
        return [(e["kind"], e["severity"], e["data"].get("code_changed")) for e in events[1:]], events[0]["data"]

    sent, inventory = run()
    assert sent == [("host.automation", "info", False)] and inventory["exposures"]["ai-automation"] == []
    assert run()[0] == []
    # The job is quiet for weeks, and then someone gives it a model.
    put(home / "job.py", "import anthropic\n")
    sent, inventory = run()
    assert sent == [("host.automation", "info", True), ("host.exposure", "medium", None)]
    assert len(inventory["exposures"]["ai-automation"]) == 1
    sent, inventory = run()
    assert sent == [] and len(inventory["exposures"]["ai-automation"]) == 1
    clock[0] += 86400
    assert [k for k, *_ in run()[0]] == ["host.automation", "host.exposure"]


def test_an_incomplete_list_closes_nothing(home, tmp_path, monkeypatch):
    monkeypatch.setattr(automations, "_systemd", lambda *a: (_ for _ in ()).throw(OSError()))
    inventory = collect(config(home, tmp_path))[0]["data"]
    assert "ai-automation" not in inventory["exposures"]
    assert {"source": "systemd", "why": "OSError"} in inventory["automations"]["not_checked"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_crontabs_that_cannot_be_read_are_reported(home):
    spool = home.parents[1] / "var/spool/cron"
    spool.mkdir(parents=True)
    spool.chmod(0)
    try:
        result = automations.scan([home], home.parents[1])
        assert "users' crontabs" in [n["source"] for n in result.not_checked]
    finally:
        spool.chmod(0o755)


N = 400_000


@pytest.mark.parametrize("name,body", [
    ("a.js", "/*" * N), ("a.js", "import" + " " * N), ("a.js", "from " * (N // 5)),
    ("a.py", "from a import (\n" * (N // 16)), ("a.py", "'" * N), ("a.py", '"""\n' * (N // 4)),
    ("a.py", ", " * (N // 2)), ("a.py", '"/' * (N // 2)),
    ("a.sh", "a" * N), ("a.sh", "\\" * N), ("a.sh", "\n" * N), ("a.sh", " " * N), ("a.sh", ";" * N),
    ("a.sh", "/" * N), ("a.sh", "a=b " * (N // 4)), ("a.sh", "env A=b " * (N // 8)), ("a.sh", "\\\n" * (N // 2)),
    ("a.sh", "python3 x " * (N // 10)), ("a.sh", "cd /\n" * (N // 5)),
])
def test_a_hostile_file_costs_no_more_than_its_size(home, name, body):
    started = time.monotonic()
    signs(home, str(put(home / name, body)))
    # A runaway pattern takes minutes; 10 s leaves room for a slow CI runner.
    assert time.monotonic() - started < 10


def test_a_link_to_a_private_file_sends_no_hash_of_it(home, monkeypatch):
    private = put(home / "key.py", "import anthropic\n", 0o600)
    put(home / "job.py", "import key\n")
    real = os.fstat
    inode = private.stat().st_ino

    def fstat(fd):
        stat = real(fd)
        if stat.st_ino != inode:
            return stat
        other = (home.stat().st_uid + 1) % 2**32  # another owner, also when the tests run as root
        return os.stat_result((stat.st_mode, stat.st_ino, stat.st_dev, 1, other, 0, *stat[6:]))

    monkeypatch.setattr("photophore_host.agentunits.os.fstat", fstat)
    found = signs(home, str(home / "job.py"))
    assert found.files == [str(home / "job.py")] and len(found.hashes) == 1
    assert found.use == "unknown" and found.unread[0]["why"] == "not readable or too large"


# ---- containers

@pytest.fixture
def docker_server(tmp_path):
    servers = []

    def start(containers, inspects=None, oversize=None):
        path = tmp_path / f"docker-{len(servers)}.sock"
        inspects = inspects or {}
        containers_body = json.dumps(containers).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/containers/json"):
                    if oversize == "list":
                        self.send_response(200)
                        self.send_header("Content-Length", str(docker.MAX_DOCKER_BYTES + 1))
                        self.end_headers()
                        return
                    body = containers_body
                elif self.path.startswith("/containers/") and self.path.endswith("/json"):
                    if oversize == "inspect":
                        self.send_response(200)
                        self.send_header("Content-Length", str(docker.MAX_INSPECT_BYTES + 1))
                        self.end_headers()
                        return
                    body = json.dumps(inspects.get(self.path.split("/")[2], {})).encode()
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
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
        servers.append((server, thread))
        return path

    yield start
    for server, thread in servers:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


SECRET_ENV = "sk-super-secret-env-value"
SECRET_LABEL = "private-label-value"
SECRET_ARG = "secret-arg-value"

CONTAINER_LIST = [
    {"Id": "worker01", "Names": ["/worker"], "Image": "python:3.12", "Ports": []},
    {"Id": "api02", "Names": ["/api"], "Image": "python:3.12", "Ports": []},
    {"Id": "plain03", "Names": ["/plain"], "Image": "nginx:latest", "Ports": []},
]

CONTAINER_INSPECT = {
    "worker01": {
        "Name": "/worker",
        "Config": {
            "Image": "python:3.12",
            "Labels": {
                "com.docker.compose.project": "team",
                "ofelia.job-exec.nightly.schedule": "0 6 * * *",
                "org.example.note": SECRET_LABEL,
            },
            "Env": [f"OPENAI_API_KEY={SECRET_ENV}", "PATH=/usr/bin"],
            "Entrypoint": ["/bin/sh", "-c"],
            "Cmd": [f"claude --dangerously-skip-permissions -p x --token {SECRET_ARG}"],
        },
        "Path": "/bin/sh",
        "Args": ["-c", f"claude --dangerously-skip-permissions -p x --token {SECRET_ARG}"],
        "Mounts": [
            {"Source": "/srv/cron/nightly", "Destination": "/etc/crontab"},
            {"Source": "/srv/app/run.sh", "Destination": "/app/run.sh"},
            {"Source": "/srv/data", "Destination": "/data"},
        ],
    },
    "api02": {
        "Name": "/api",
        "Config": {
            "Image": "python:3.12",
            "Labels": {"ofelia.job-exec.report.schedule": "0 3 * * *"},
            "Env": [],
            "Cmd": ["python3", "-c", "import openai"],
        },
        "Mounts": [],
    },
    "plain03": {
        "Name": "/plain",
        "Config": {"Image": "nginx:latest", "Labels": {}, "Env": ["PATH=/usr/bin"], "Cmd": ["nginx", "-g", "daemon off;"]},
        "Mounts": [],
    },
}


def container_config(home, tmp_path, socket_path):
    return Config(sensor_name="host-1", hub_url="", key="", state_dir=tmp_path / "state",
                  docker=True, docker_socket=socket_path, ufw=False, proc_root=tmp_path / "proc",
                  automations=True, agent_homes=(str(home),), systemd_root=home.parents[1])


def test_running_containers_record_signs_and_find_as_host_jobs(home, tmp_path, docker_server):
    socket_path = docker_server(CONTAINER_LIST, CONTAINER_INSPECT)
    result = automations.scan([home], home.parents[1], docker_socket=socket_path)
    by_name = {r["name"]: r for r in result.records if r["trigger"] == "container"}
    assert set(by_name) == {"worker", "api", "plain"}
    assert "containers" in result.checked
    assert {"source": "automation platforms", "why": "n8n and other automation platforms are not read"} in result.not_checked
    assert not any(n["source"] == "containers" for n in result.not_checked)

    worker = by_name["worker"]
    assert worker["image"] == "python:3.12" and worker["compose_project"] == "team"
    assert worker["schedule"] == "0 6 * * *"
    assert "ofelia.job-exec.nightly.schedule" in worker["labels"] and SECRET_LABEL not in worker["labels"]
    assert any("crontab mount: /srv/cron/nightly -> /etc/crontab" in fact for fact in worker["schedule_facts"])
    assert any("script mount: /srv/app/run.sh -> /app/run.sh" in fact for fact in worker["schedule_facts"])
    assert worker["ai_use"] == "agent" and worker["open_permissions"] is True
    assert any(s["sign"] == "agent" and s["name"] == "Claude Code" for s in worker["signs"])
    assert any(s["sign"] == "mentions" and s["name"] == "OPENAI_API_KEY" for s in worker["signs"])
    assert worker["files_read"] == 0 and worker["unread"] == []

    api = by_name["api"]
    assert api["ai_use"] == "calls" and "openai" in api["routes"]
    assert any(s["sign"] == "calls" and s["name"] == "openai" and s["file"] == "docker:api/cmd" for s in api["signs"])
    assert api["schedule"] == "0 3 * * *"

    plain = by_name["plain"]
    assert plain["ai_use"] == "none" and plain["signs"] == [] and plain["schedule_facts"] == []
    for secret in (SECRET_ENV, SECRET_LABEL, SECRET_ARG):
        assert secret not in json.dumps(result.records)

    cfg = container_config(home, tmp_path, socket_path)
    events = collect(cfg)
    autos = {e["data"]["name"]: e for e in events if e["kind"] == "host.automation"}
    assert autos["worker"]["target"].startswith("container/worker/")
    findings = [e for e in events if e["kind"] == "host.exposure" and e["data"].get("code") == "ai-automation"]
    found = {e["target"]: e for e in findings}
    assert found[autos["worker"]["target"]]["severity"] == "high"
    assert found[autos["api"]["target"]]["severity"] == "medium"
    assert autos["plain"]["target"] not in found
    inventory = events[0]["data"]
    assert "containers" in inventory["automations"]["checked"]
    assert autos["worker"]["target"] in inventory["exposures"]["ai-automation"]
    blob = json.dumps(events) + (Path(cfg.state_dir) / "automations.json").read_text()
    for secret in (SECRET_ENV, SECRET_LABEL, SECRET_ARG):
        assert secret not in blob


def test_missing_or_unreadable_docker_socket_is_a_gap(home, tmp_path):
    gap = {"source": "containers", "why": "schedules and code inside containers are not read"}
    plain_file = tmp_path / "not-a-socket"
    plain_file.write_text("not a socket")
    for socket_path in (tmp_path / "missing.sock", plain_file):
        result = automations.scan([home], home.parents[1], docker_socket=socket_path)
        assert gap in result.not_checked and "containers" not in result.checked
        assert not any(r["trigger"] == "container" for r in result.records)
    # A unix socket file with no listener behind it is a gap too.
    import socket
    sock_path = tmp_path / "closed.sock"
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.bind(str(sock_path))
    probe.close()
    assert docker.socket_usable(sock_path)
    result = automations.scan([home], home.parents[1], docker_socket=sock_path)
    assert gap in result.not_checked and "containers" not in result.checked


@pytest.mark.parametrize("which", ["list", "inspect"])
def test_oversized_docker_answer_is_refused(home, tmp_path, docker_server, which):
    socket_path = docker_server(CONTAINER_LIST, CONTAINER_INSPECT, oversize=which)
    if which == "list":
        with pytest.raises(ValueError):
            docker.containers(socket_path)
    else:
        with pytest.raises(ValueError):
            docker.inspect(socket_path, "worker01")
    result = automations.scan([home], home.parents[1], docker_socket=socket_path)
    assert {"source": "containers", "why": "schedules and code inside containers are not read"} in result.not_checked
    assert "containers" not in result.checked
    assert not any(r["trigger"] == "container" for r in result.records)


def test_page_shows_the_container_group(admin_client, home, tmp_path, docker_server):
    from app import db as dbmod, findings
    from app import platform_store as store
    from tests.test_platform_admin import add

    conn = dbmod.get_conn()
    store.register_sensor(conn, "host-1", "host", "", [], 900)
    sensor = store.active_sensor(conn, "host-1")
    socket_path = docker_server(CONTAINER_LIST, CONTAINER_INSPECT)
    cfg = container_config(home, tmp_path, socket_path)
    for event in collect(cfg):
        add(conn, sensor, event["kind"], event["severity"], event["target"], event["summary"], event["data"])
    findings.derive(conn)
    page = admin_client.get("/automations")
    assert page.status_code == 200
    assert "Containers" in page.text and "worker" in page.text and "python:3.12" in page.text
    assert "compose project team" in page.text and "No sign found" in page.text and "nginx:latest" in page.text
    assert "n8n" in page.text
    assert "schedules and code inside containers are not read" not in page.text
    assert "needs an owner" in page.text
    for secret in (SECRET_ENV, SECRET_LABEL, SECRET_ARG):
        assert secret not in page.text
    blob = "".join(str(r["data"]) for r in conn.execute("SELECT data FROM events").fetchall())
    blob += "".join(str(r["title"]) + str(r["target"]) + str(r["resolved_reason"])
                    for r in conn.execute("SELECT title, target, resolved_reason FROM findings").fetchall())
    for table in ("ledger", "outbox", "audit_log"):
        for row in conn.execute(f"SELECT * FROM {table}").fetchall():
            blob += " ".join(str(value) for value in tuple(row))
    for secret in (SECRET_ENV, SECRET_LABEL, SECRET_ARG):
        assert secret not in blob


# ---- the hub

def test_register_page_decision_and_closing(admin_client, home, tmp_path):
    from app import automations as hub
    from app import db as dbmod
    from app import decisions, findings
    from app import platform_store as store
    from tests.test_platform_admin import add

    conn = dbmod.get_conn()
    store.register_sensor(conn, "host-1", "host", "", [], 900)
    sensor = store.active_sensor(conn, "host-1")
    put(home / "job.py", "import anthropic\n")
    unit(home, "<b>job", "/usr/bin/claude --dangerously-skip-permissions -p x")
    unit(home, "plain", "/usr/bin/python3 %h/job.py")
    cfg = config(home, tmp_path)

    def push():
        for e in collect(cfg):
            add(conn, sensor, e["kind"], e["severity"], e["target"], e["summary"], e["data"])
        findings.derive(conn)

    push()
    state = hub.register(conn)
    assert state["counts"] == {"all": 2, "needs": 2, "alone": 2, "unknown": 0, "undecided": 2}
    assert [(j["use"], j["finding"]["severity"]) for j in state["jobs"]] == [("agent", "high"), ("calls", "medium")]
    page = admin_client.get("/automations").text
    assert "permission prompts off" in page and "<b>job" not in page and "needs an owner" in page

    plain = next(j for j in state["jobs"] if j["name"] == "plain")
    decisions.decide(conn, plain["finding"]["id"], "accepted", "Dana owns it, team account", "admin")
    assert "Dana owns it, team account" in admin_client.get("/automations").text

    for path in (home / ".config/systemd/user").glob("*job*"):
        path.unlink()
    push()
    assert [j["name"] for j in hub.register(conn)["jobs"]] == ["plain"]
    row = conn.execute("SELECT state, resolved_reason FROM findings WHERE severity='high'").fetchone()
    assert row["state"] == "resolved" and "no longer finds it" in row["resolved_reason"]


def test_page_survives_hostile_events_and_shows_no_false_calm(admin_client):
    from app import db as dbmod
    from app import platform_store as store
    from tests.test_platform_admin import add

    conn = dbmod.get_conn()
    assert "Empty does not mean that nothing runs" in admin_client.get("/automations").text
    store.register_sensor(conn, "host-1", "host", "", [], 900)
    sensor = store.active_sensor(conn, "host-1")
    for data in ({}, {"id": "x"}, {"id": "y", "ai_use": ["none"], "signs": "no", "routes": {}, "unread": [1],
                                   "trigger": 5, "schedule": None, "files_read": "z"}):
        add(conn, sensor, "host.automation", "info", "t", "s", data)
    add(conn, sensor, "host.inventory", "info", "host-1", "i", {"automations": {"ids": ["y", 3], "not_checked": [7]}})
    page = admin_client.get("/automations")
    assert page.status_code == 200 and "Could not tell" in page.text
