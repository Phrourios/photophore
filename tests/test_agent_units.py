"""systemd units: which ones are watched, and how loud a change is."""
import json

import pytest

# The first import puts sensors/host on the path.
from tests.test_agent_paths import _found, _one, _put
from tests.test_agentcfg import _cfg, _home
from tests.test_host_sensor import collectmod
from photophore_host import agentcfg, agentunits

USER = ".config/systemd/user"


def _setup(tmp_path):
    home = _home(tmp_path)
    root = tmp_path / "root"
    return home, root, _cfg(tmp_path, home, agent_units=True, systemd_root=root)


@pytest.mark.parametrize("line,expected", [
    ("ExecStart=%h/.local/bin/claude -p hi", ("Claude Code", "command")),
    ("ExecStart=/usr/bin/env A=b codex exec", ("Codex", "command")),
    ("ExecStart=/bin/sh -c 'cd /x && claude -p hi'", ("Claude Code", "command")),
    ("ExecStart=-/usr/bin/pi --print", ("Pi", "command")),
    ("ExecStart=/usr/bin/run \\\n  --with gemini", ("Gemini CLI", "command")),
    ("ExecStart=/usr/bin/backup /home/pi", ("", "")),
    ("ExecStart=/usr/bin/python3 /opt/claude_router.py", ("", "")),
    ("ExecStart=/usr/bin/x --config /home/u/claude.json", ("", "")),
    ("Description=claude", ("", "")),
])
def test_which_command_starts_an_agent(tmp_path, line, expected):
    assert agentunits.started_agent(f"[Service]\n{line}\n", tmp_path)[:2] == expected


def test_a_script_that_starts_an_agent_counts_but_its_comments_do_not(tmp_path):
    script = _put(tmp_path, "run.sh", "#!/bin/sh\n# claude\necho ok\n")
    unit = f"ExecStart=/bin/bash {script}\n"
    assert agentunits.started_agent(unit, None)[0] == ""
    script.write_text("#!/bin/sh\nexec claude -p hi\n")
    assert agentunits.started_agent(unit, None)[:2] == ("Claude Code", "script")


def test_a_user_unit_reports_and_never_sends_its_arguments(tmp_path):
    home, _, cfg = _setup(tmp_path)
    collectmod.collect(cfg)
    path = _put(home, f"{USER}/a.service",
                "[Service]\nEnvironment=K=topsecret\nExecStart=/usr/bin/tool --token topsecret\n")
    events = collectmod.collect(cfg)
    event = _one(events)
    assert (event["target"], event["severity"], event["data"]["program"]) == (str(path), "medium", "/usr/bin/tool")
    assert "topsecret" not in json.dumps(events)
    first = event["data"]["sha256"]

    _put(home, f"{USER}/a.service.d/x.conf", "[Service]\nExecStartPre=claude\n")
    event = _one(collectmod.collect(cfg))
    assert (event["data"]["unit"], event["data"]["agent"]) == ("a.service", "Claude Code")

    wants = home / USER / "default.target.wants"
    wants.mkdir()
    (wants / "a.service").symlink_to(path)
    assert {(e["data"]["change"], e["severity"]) for e in _found(collectmod.collect(cfg))} == {("enabled", "low")}

    path.unlink()
    event = _one(collectmod.collect(cfg))
    assert (event["severity"], event["data"]["code"]) == ("low", "agent-unit-removed")
    assert event["data"]["previous_sha256"] == first


def test_a_package_update_is_quiet(tmp_path):
    home, root, cfg = _setup(tmp_path)
    collectmod.collect(cfg)
    for index in range(50):
        _put(root, f"usr/lib/systemd/system/p{index}.service", "[Service]\nExecStart=/usr/bin/x\n")
        _put(root, f"etc/systemd/system/e{index}.service", "[Service]\nExecStart=/usr/bin/x\n")
    assert _found(collectmod.collect(cfg)) == []
    unit = _put(root, "usr/lib/systemd/user/agent.service", "[Service]\nExecStart=/usr/bin/goose run\n")
    assert _one(collectmod.collect(cfg))["severity"] == "low"
    unit.unlink()
    assert _found(collectmod.collect(cfg)) == []


def test_an_admin_unit_that_starts_an_agent_is_medium(tmp_path):
    _, root, cfg = _setup(tmp_path)
    collectmod.collect(cfg)
    _put(root, "etc/systemd/system/a.service", "[Service]\nExecStart=/usr/bin/claude\n")
    assert _one(collectmod.collect(cfg))["severity"] == "medium"


def test_transient_units_report_timers_and_agents_only(tmp_path):
    _, root, cfg = _setup(tmp_path)
    collectmod.collect(cfg)
    folder = root / "run/user/1000/systemd/transient"
    _put(folder, "app-browser@1.service", "[Service]\nExecStart=/usr/bin/browser\n")
    timer = _put(folder, "run-u1.timer", "[Timer]\nOnCalendar=hourly\n")
    assert (_one(collectmod.collect(cfg))["target"]) == str(timer)
    timer.unlink()
    assert _found(collectmod.collect(cfg)) == []


def test_masked_units_aliases_and_private_files_are_not_read(tmp_path):
    home, root, _ = _setup(tmp_path)
    real = _put(root, "usr/lib/systemd/system/a.service", "[Service]\nExecStart=claude\n")
    folder = root / "etc/systemd/system"
    folder.mkdir(parents=True)
    (folder / "alias.service").symlink_to(real)
    (folder / "off.service").symlink_to("/dev/null")
    found, _, capped = agentunits.scan([home], root)
    assert list(found) == [str(real)] and not capped


def test_a_host_without_agents_reports_no_units(tmp_path):
    home = tmp_path / "plain"
    _put(home, f"{USER}/a.timer", "[Timer]\n")
    cfg = _cfg(tmp_path, home, agent_units=True, systemd_root=tmp_path / "root")
    collectmod.collect(cfg)
    _put(home, f"{USER}/b.timer", "[Timer]\n")
    events = collectmod.collect(cfg)
    assert _found(events) == [] and events[0]["data"]["agent_units"] == 0


def test_the_cap_is_an_issue_and_not_a_removal(tmp_path, monkeypatch):
    home, _, cfg = _setup(tmp_path)
    for index in range(5):
        _put(home, f"{USER}/u{index}.timer", "[Timer]\n")
    collectmod.collect(cfg)
    monkeypatch.setattr(agentunits, "MAX_UNITS", 3)
    assert _one(collectmod.collect(cfg))["data"]["code"] == "agent-watch-capped"


def test_the_unit_watch_change_is_in_the_sensor_scope(tmp_path, monkeypatch):
    _, _, cfg = _setup(tmp_path)
    current = agentcfg.scope(cfg)
    monkeypatch.setattr(agentcfg, "SCOPE_VERSION", 1)
    assert agentcfg.scope(cfg) != current


def test_an_upgrade_that_watches_more_units_does_not_report_them_as_added(tmp_path):
    home, _, cfg = _setup(tmp_path)
    _put(home, f"{USER}/u.service", "[Service]\nExecStart=/usr/bin/tool\n")
    collectmod.collect(cfg)
    path = cfg.state_dir / agentcfg.STATE_FILE
    state = json.loads(path.read_text())
    state["scope"] = "scope-from-the-old-build"
    state["units"] = {}
    path.write_text(json.dumps(state))
    events = collectmod.collect(cfg)
    assert _found(events) == []
    inventory = next(e for e in events if e["kind"] == "host.inventory")
    assert inventory["data"]["agent_rebaselined"] >= 1
