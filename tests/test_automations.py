"""Jobs that start by themselves, and whether their code needs a model."""
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensors" / "host"))

from photophore_host import aisigns, automations  # noqa: E402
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
