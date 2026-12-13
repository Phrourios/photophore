"""Wazuh bridge: mapping, filters, dedupe, TTL, outbox and hostile input.

Offline only. No live Wazuh and no hub: every test passes a stub sender and
a fixture alert.
"""

import io
import json
import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "wazuh"))

from photophore_wazuh import __main__ as bridge
from photophore_wazuh import config as cfgmod
from photophore_wazuh import parse, state

KEY_VALUE = "hub-secret-value-123"
MARKER = "TOPSECRET-FULL-LOG-MARKER"


def make_alert(**over):
    alert = {
        "timestamp": "2026-12-12T16:50:00.000+0000",
        "rule": {
            "id": "5710",
            "level": 10,
            "description": "sshd: Attempt to login using a non-existent user",
            "groups": ["syslog", "sshd", "authentication_failed"],
        },
        "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.21"},
        "manager": {"name": "wazuh"},
        "full_log": f"{MARKER} password=do-not-store",
        "data": {"srcip": "203.0.113.9", "command": MARKER},
    }
    for key, value in over.items():
        if key in ("rule", "agent") and isinstance(value, dict):
            alert[key] = {**alert[key], **value}
        else:
            alert[key] = value
    return alert


def write_config(tmp_path, **wazuh):
    tmp_path.mkdir(parents=True, exist_ok=True)
    key = tmp_path / "key"
    key.write_text(KEY_VALUE + "\n", encoding="utf-8")
    key.chmod(0o600)
    state_dir = tmp_path / "state"
    lines = [
        "[sensor]",
        'name = "wazuh-1"',
        'hub_url = "http://127.0.0.1:8421"',
        f'key_file = "{key}"',
        f'state_dir = "{state_dir}"',
        f'max_outbox = {json.dumps(wazuh.pop("max_outbox", 20000))}',
        "",
        "[wazuh]",
    ]
    options = {"min_level": 7, "high_level": 12, **wazuh}
    lines += [f"{name} = {json.dumps(value)}" for name, value in options.items()]
    path = tmp_path / "wazuh.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, state_dir


class Hub:
    """Stub for photophore_sdk.Client.send(sender)."""

    def __init__(self, status=200, fail=False):
        self.status = status
        self.fail = fail
        self.batches = []
        self.headers = []

    def __call__(self, url, body, headers):
        self.headers.append(headers)
        if self.fail:
            raise OSError("connection refused")
        events = json.loads(body)["events"]
        self.batches.append(events)
        return self.status, {"accepted": len(events)}

    @property
    def events(self):
        return [event for batch in self.batches for event in batch]

    def of(self, kind):
        return [event for event in self.events if event["kind"] == kind]


def alert_run(config, hub, alert=None, now=None):
    raw = json.dumps(make_alert() if alert is None else alert).encode()
    return bridge.main(["--config", str(config), "alert"], stdin=io.BytesIO(raw),
                       sender=hub, now=now)


def test_valid_alert_maps_one_finding(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub) == 0
    findings = hub.of("ext.finding")
    assert len(findings) == 1
    event = findings[0]
    assert event["v"] == 1 and event["sensor_id"] == "wazuh-1"
    assert event["target"] == "web-01"
    assert event["severity"] == "medium"
    assert event["summary"].startswith("Wazuh: sshd: Attempt to login")
    assert event["data"]["code"] == "wazuh-5710"
    assert event["data"]["title"] == event["summary"]
    assert "Review Wazuh rule 5710 at level 10" in event["data"]["fix"]
    assert set(event["data"]) == {"code", "title", "fix"}
    assert all("\n" not in value for value in event["data"].values())


def test_level_filter_and_high_severity(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub, make_alert(rule={"id": "1", "level": 6}), now=1) == 0
    assert hub.events == []
    assert alert_run(config, hub, make_alert(rule={"id": "2", "level": 7}), now=2) == 0
    assert hub.of("ext.finding")[0]["severity"] == "medium"
    assert alert_run(config, hub, make_alert(rule={"id": "3", "level": 12}), now=3) == 0
    assert hub.of("ext.finding")[1]["severity"] == "high"


@pytest.mark.parametrize("wazuh,expected", [
    ({"include_groups": ["sshd"]}, True),
    ({"include_groups": ["syscheck"]}, False),
    ({"exclude_groups": ["sshd"]}, False),
    ({"exclude_groups": ["syscheck"]}, True),
    ({"include_agents": ["web-01"]}, True),
    ({"include_agents": ["001"]}, True),
    ({"include_agents": ["other"]}, False),
    ({"exclude_agents": ["web-01"]}, False),
    ({"include_rules": ["5710"]}, True),
    ({"include_rules": ["5711"]}, False),
    ({"exclude_agents": ["001"], "include_groups": ["sshd"]}, False),
])
def test_filters(tmp_path, wazuh, expected):
    config, _ = write_config(tmp_path, **wazuh)
    hub = Hub()
    assert alert_run(config, hub) == 0
    assert bool(hub.of("ext.finding")) is expected


def test_dedupe_then_refresh(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub, now=1000) == 0
    assert alert_run(config, hub, now=1001) == 0
    assert len(hub.of("ext.finding")) == 1
    assert alert_run(config, hub, now=1000 + 3599) == 0
    assert len(hub.of("ext.finding")) == 1
    assert alert_run(config, hub, now=1000 + 3600) == 0
    assert len(hub.of("ext.finding")) == 2
    data = state.load(tmp_path / "state" / "wazuh-state.json")
    row = data["open"]["001|5710"]
    assert row["last_sent"] == 4600 and row["first_seen"] == 1000


def test_ttl_clear_only_when_enabled(tmp_path):
    config, state_dir = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub, now=10) == 0
    data = state.load(state_dir / "wazuh-state.json")
    data["open"]["001|5711"] = {"agent": "001", "agent_name": "web-01", "rule": "5711",
                                "code": "wazuh-5711", "target": "web-01",
                                "first_seen": 0, "last_sent": 0}
    state.save(state_dir / "wazuh-state.json", data)
    assert alert_run(config, hub, now=7200) == 0
    assert hub.of("ext.clear") == []

    ttl_config, ttl_dir = write_config(tmp_path / "ttl", clear_after_h=1)
    ttl_hub = Hub()
    assert alert_run(ttl_config, ttl_hub, now=10) == 0
    data = state.load(ttl_dir / "wazuh-state.json")
    data["open"]["001|5711"] = {"agent": "001", "agent_name": "web-01", "rule": "5711",
                                "code": "wazuh-5711", "target": "web-01",
                                "first_seen": 0, "last_sent": 0}
    state.save(ttl_dir / "wazuh-state.json", data)
    assert alert_run(ttl_config, ttl_hub, now=7200) == 0
    clears = ttl_hub.of("ext.clear")
    assert len(clears) == 1
    assert clears[0]["target"] == "web-01" and clears[0]["data"]["code"] == "wazuh-5711"
    assert "001|5711" not in state.load(ttl_dir / "wazuh-state.json")["open"]
    assert "001|5710" in state.load(ttl_dir / "wazuh-state.json")["open"]


def test_explicit_clear_command(tmp_path, capsys):
    config, state_dir = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub) == 0
    argv = ["--config", str(config), "clear", "--agent", "web-01", "--rule", "5710"]
    assert bridge.main(argv, sender=hub) == 0
    clears = hub.of("ext.clear")
    assert len(clears) == 1 and clears[0]["target"] == "web-01"
    assert "001|5710" not in state.load(state_dir / "wazuh-state.json")["open"]
    assert bridge.main(argv, sender=hub) == 0
    assert len(hub.of("ext.clear")) == 2
    assert "no open state entry" in capsys.readouterr().out


@pytest.mark.parametrize("raw", [
    b"{not json",
    b"[]",
    b'"text"',
    b"\xff\xfe\x00",
    b"[" * 200_000 + b"]" * 200_000,
    b'{"rule": ' + b"9" * (parse.MAX_ALERT_BYTES + 10),
])
def test_malformed_input_is_dropped(tmp_path, capsys, raw):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert bridge.main(["--config", str(config), "alert"], stdin=io.BytesIO(raw),
                       sender=hub, now=1) == 2
    assert hub.events == []
    err = capsys.readouterr().err
    assert err.startswith("photophore-wazuh: bad alert")
    assert err.count("\n") == 1
    assert MARKER not in err and KEY_VALUE not in err


def test_full_log_never_leaves(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert()
    alert["rule"]["description"] = ""
    assert alert_run(config, hub, alert, now=1) == 0
    blob = json.dumps(hub.events)
    assert MARKER not in blob and "password" not in blob
    assert "full_log" not in blob
    assert hub.of("ext.finding")[0]["summary"] == "Wazuh: rule matched"


def test_control_characters_are_stripped(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert(rule={"description": "bad \x1b[31mred\x07\r\nnext"},
                       agent={"name": "web\x00-01\t"})
    assert alert_run(config, hub, alert) == 0
    event = hub.of("ext.finding")[0]
    for text in (event["summary"], event["target"], event["data"]["code"]):
        assert not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def test_field_sizes_are_bounded(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert(rule={"id": "9" * 500, "description": "A" * 10_000},
                       agent={"name": "n" * 5_000})
    assert alert_run(config, hub, alert) == 0
    event = hub.of("ext.finding")[0]
    assert len(event["summary"]) <= 200
    assert len(event["target"]) <= 256
    assert len(event["data"]["code"]) <= 64
    assert event["data"]["code"].startswith("wazuh-9")


def test_manager_alert_gets_a_target(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert(agent={"id": "000", "name": "", "ip": ""})
    assert alert_run(config, hub, alert) == 0
    assert hub.of("ext.finding")[0]["target"] == "wazuh-manager"


def test_key_is_never_printed(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert alert_run(config, hub, now=1) == 0
    assert alert_run(config, hub, make_alert(rule={"id": "5711"}), now=2) == 0
    assert hub.of("ext.finding")
    assert KEY_VALUE not in json.dumps(hub.headers)
    failing = Hub(fail=True)
    assert alert_run(config, failing, make_alert(rule={"id": "5712"}), now=3) == 1
    out, err = capsys.readouterr()
    assert KEY_VALUE not in out + err


def test_missing_or_empty_key_file(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    key = tmp_path / "key"
    key.unlink()
    assert alert_run(config, Hub()) == 2
    err = capsys.readouterr().err
    assert "key_file" in err and str(key) in err and KEY_VALUE not in err
    key.write_text("", encoding="utf-8")
    key.chmod(0o600)
    assert alert_run(config, Hub()) == 2
    assert "is empty" in capsys.readouterr().err


def test_hub_outage_keeps_the_event_then_push_drains(tmp_path):
    config, state_dir = write_config(tmp_path)
    assert alert_run(config, Hub(fail=True), now=1) == 1
    outbox = state_dir / "outbox.jsonl"
    assert outbox.exists() and len(outbox.read_text().splitlines()) == 1
    hub = Hub()
    assert bridge.main(["--config", str(config), "push"], sender=hub) == 0
    assert [event["data"]["code"] for event in hub.of("ext.finding")] == ["wazuh-5710"]
    assert outbox.read_text() == ""


def test_outbox_is_capped(tmp_path):
    config, state_dir = write_config(tmp_path, max_outbox=1)
    hub = Hub(fail=True)
    for index, rule in enumerate(("5710", "5711", "5712")):
        assert alert_run(config, hub, make_alert(rule={"id": rule}), now=index + 1) == 1
    lines = (state_dir / "outbox.jsonl").read_text().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["data"]["code"] == "wazuh-5712"


def test_state_and_outbox_modes(tmp_path):
    config, state_dir = write_config(tmp_path)
    assert alert_run(config, Hub(), now=1) == 0
    assert (state_dir.stat().st_mode & 0o777) == 0o700
    for name in ("wazuh-state.json", "outbox.jsonl", "wazuh.lock"):
        assert ((state_dir / name).stat().st_mode & 0o777) == 0o600


def test_failed_state_write_exits_3(tmp_path, monkeypatch, capsys):
    config, _ = write_config(tmp_path)
    hub = Hub()

    def boom(path, value):
        raise state.StateError("state file is read-only")

    monkeypatch.setattr(bridge.state, "save", boom)
    assert alert_run(config, hub) == 3
    assert hub.events == []
    assert "state error" in capsys.readouterr().err


def test_save_to_read_only_dir_raises_state_error(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores directory permissions")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        with pytest.raises(state.StateError):
            state.save(locked / "state.json", {"version": 1, "open": {}})
    finally:
        locked.chmod(0o700)


def test_corrupt_state_is_quarantined(tmp_path):
    config, state_dir = write_config(tmp_path)
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "wazuh-state.json").write_text("{broken", encoding="utf-8")
    hub = Hub()
    assert alert_run(config, hub, now=1) == 0
    assert len(hub.of("ext.finding")) == 1
    assert (state_dir / "wazuh-state.corrupt").exists()


def test_alert_file_argument(tmp_path):
    config, _ = write_config(tmp_path)
    path = tmp_path / "alert.json"
    path.write_text(json.dumps(make_alert()), encoding="utf-8")
    hub = Hub()
    assert bridge.main(["--config", str(config), "alert", str(path)], sender=hub,
                       now=1) == 0
    assert len(hub.of("ext.finding")) == 1


def test_heartbeat_sends_health(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    assert bridge.main(["--config", str(config), "heartbeat"], sender=hub) == 0
    assert len(hub.of("sensor.health")) == 1


def test_clear_requires_agent_and_rule(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    assert bridge.main(["--config", str(config), "clear"], sender=Hub()) == 2
    assert "clear needs --agent and --rule" in capsys.readouterr().err


def test_usage_error_for_flags_on_alert(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    assert bridge.main(["--config", str(config), "alert", "--agent", "x"], sender=Hub()) == 2
    assert "belong to the clear command" in capsys.readouterr().err


def test_state_write_refuses_a_symlink_target(tmp_path):
    target = tmp_path / "target"
    target.write_text("keep", encoding="utf-8")
    (tmp_path / "state.json.tmp").symlink_to(target)
    with pytest.raises(state.StateError):
        state.save(tmp_path / "state.json", {"version": 1, "open": {}})
    assert target.read_text(encoding="utf-8") == "keep"


def test_outbox_trim_caps_the_read(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "MAX_OUTBOX_BYTES", 400)
    outbox = tmp_path / "outbox.jsonl"
    rows = [json.dumps({"event_id": str(index), "pad": "x" * 50}) for index in range(40)]
    outbox.write_text("\n".join(rows) + "\n", encoding="utf-8")
    state.trim_outbox(outbox, 3)
    kept = outbox.read_text(encoding="utf-8").splitlines()
    assert len(kept) == 3
    assert [json.loads(line)["event_id"] for line in kept] == ["37", "38", "39"]


def test_oversized_state_is_quarantined(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "MAX_STATE_BYTES", 64)
    path = tmp_path / "wazuh-state.json"
    path.write_text(json.dumps({"version": 1, "open": {"k": "x" * 100}}), encoding="utf-8")
    assert state.load(path) == {"version": 1, "open": {}}
    assert (tmp_path / "wazuh-state.corrupt").exists()


def test_bidi_and_zero_width_characters_are_stripped(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert(rule={"description": "safe\u202eevil\u200btext\ufeff"})
    assert alert_run(config, hub, alert) == 0
    title = hub.of("ext.finding")[0]["summary"]
    assert title == "Wazuh: safeeviltext"


def test_clear_sanitises_operator_agent_text(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    argv = ["--config", str(config), "clear", "--agent", "web\x1b[2J-01", "--rule", "5710"]
    assert bridge.main(argv, sender=hub) == 0
    clear_event = hub.of("ext.clear")[0]
    assert clear_event["target"] == "web[2J-01"
    assert "\x1b" not in json.dumps(clear_event)


def test_bad_config_shapes_exit_2(tmp_path, capsys):
    key = tmp_path / "key"
    key.write_text(KEY_VALUE, encoding="utf-8")
    key.chmod(0o600)
    body = "\n".join([
        'wazuh = "not a table"',
        "[sensor]",
        'name = "wazuh-1"',
        'hub_url = "http://127.0.0.1:8421"',
        f'key_file = "{key}"',
        f'state_dir = "{tmp_path / "state"}"',
    ])
    path = tmp_path / "wazuh.toml"
    path.write_text(body + "\n", encoding="utf-8")
    assert bridge.main(["--config", str(path), "push"], sender=Hub()) == 2
    err = capsys.readouterr().err
    assert "[wazuh] must be a table" in err and KEY_VALUE not in err


def test_a_refresh_shorter_than_high_level_is_refused(tmp_path, capsys):
    config, _ = write_config(tmp_path, min_level=12, high_level=7)
    assert bridge.main(["--config", str(config), "push"], sender=Hub()) == 2
    assert "at or above min_level" in capsys.readouterr().err


def test_push_holds_the_state_lock(tmp_path, monkeypatch):
    config, _ = write_config(tmp_path)
    real_lock = state.lock
    depth = {"held": 0}
    guard = threading.Lock()

    @contextmanager
    def spy(path):
        with real_lock(path):
            with guard:
                depth["held"] += 1
            try:
                yield
            finally:
                with guard:
                    depth["held"] -= 1

    monkeypatch.setattr(bridge.state, "lock", spy)

    class SlowHub(Hub):
        def __init__(self):
            super().__init__()
            self.saw = []
            self.active = 0
            self.max_active = 0
            self.guard = threading.Lock()

        def __call__(self, url, body, headers):
            with self.guard:
                self.active += 1
                self.max_active = max(self.max_active, self.active)
                self.saw.append(depth["held"])
            time.sleep(0.05)
            try:
                return super().__call__(url, body, headers)
            finally:
                with self.guard:
                    self.active -= 1

    hub = SlowHub()
    results = []

    def run(index):
        raw = json.dumps(make_alert(rule={"id": str(5000 + index)})).encode()
        results.append(bridge.main(["--config", str(config), "alert"],
                                   stdin=io.BytesIO(raw), sender=hub, now=1000 + index))

    threads = [threading.Thread(target=run, args=(index,)) for index in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results == [0, 0, 0, 0]
    assert len(hub.of("ext.finding")) == 4
    assert hub.max_active == 1
    assert hub.saw == [1, 1, 1, 1]


def test_heartbeat_clears_after_ttl_only_when_enabled(tmp_path):
    config, state_dir = write_config(tmp_path, clear_after_h=1)
    assert alert_run(config, Hub(), now=10) == 0
    data = state.load(state_dir / "wazuh-state.json")
    data["open"]["001|5710"]["last_sent"] = 0
    state.save(state_dir / "wazuh-state.json", data)
    hub = Hub()
    assert bridge.main(["--config", str(config), "heartbeat"], sender=hub, now=7200) == 0
    clears = hub.of("ext.clear")
    assert len(clears) == 1 and clears[0]["data"]["code"] == "wazuh-5710"
    assert state.load(state_dir / "wazuh-state.json")["open"] == {}

    off_config, off_dir = write_config(tmp_path / "off")
    assert alert_run(off_config, Hub(), now=10) == 0
    data = state.load(off_dir / "wazuh-state.json")
    data["open"]["001|5710"]["last_sent"] = 0
    state.save(off_dir / "wazuh-state.json", data)
    off_hub = Hub()
    assert bridge.main(["--config", str(off_config), "heartbeat"],
                       sender=off_hub, now=7200) == 0
    assert off_hub.of("ext.clear") == []
    assert "001|5710" in state.load(off_dir / "wazuh-state.json")["open"]


def test_state_symlink_is_refused(tmp_path, capsys):
    config, state_dir = write_config(tmp_path)
    assert alert_run(config, Hub(), now=1) == 0
    path = state_dir / "wazuh-state.json"
    real = tmp_path / "real-state.json"
    path.rename(real)
    path.symlink_to(real)
    with pytest.raises(state.StateError, match="symlink"):
        state.load(path)
    assert alert_run(config, Hub(), now=2) == 3
    assert "symlink" in capsys.readouterr().err


def test_outbox_symlink_is_refused(tmp_path, capsys):
    config, state_dir = write_config(tmp_path)
    assert alert_run(config, Hub(), now=1) == 0
    outbox = state_dir / "outbox.jsonl"
    real = tmp_path / "real-outbox.jsonl"
    outbox.rename(real)
    outbox.symlink_to(real)
    with pytest.raises(state.StateError, match="symlink"):
        state.trim_outbox(outbox, 10)
    with pytest.raises(state.StateError, match="symlink"):
        state.secure(outbox)
    assert alert_run(config, Hub(), now=2) == 3
    assert "symlink" in capsys.readouterr().err


def test_alert_file_symlink_is_refused(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    real = tmp_path / "alert.json"
    real.write_text(json.dumps(make_alert()), encoding="utf-8")
    link = tmp_path / "alert-link.json"
    link.symlink_to(real)
    hub = Hub()
    assert bridge.main(["--config", str(config), "alert", str(link)], sender=hub) == 2
    assert hub.events == []
    assert "symlink" in capsys.readouterr().err


def test_infinite_rule_level_is_dropped(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    raw = b'{"rule": {"id": "5710", "level": 1e400, "description": "x"}, ' \
          b'"agent": {"id": "001", "name": "web-01"}}'
    hub = Hub()
    assert bridge.main(["--config", str(config), "alert"], stdin=io.BytesIO(raw),
                       sender=hub) == 0
    assert hub.events == []
    assert "Traceback" not in capsys.readouterr().err


def test_key_length_and_mode_are_enforced(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    key = tmp_path / "key"
    key.write_text("k" * 4097, encoding="utf-8")
    key.chmod(0o600)
    assert alert_run(config, Hub()) == 2
    assert "longer than 4096 bytes" in capsys.readouterr().err

    key.write_text(KEY_VALUE, encoding="utf-8")
    key.chmod(0o644)
    assert alert_run(config, Hub()) == 2
    err = capsys.readouterr().err
    assert "mode 0600 or stricter" in err and KEY_VALUE not in err


def test_missing_key_after_load_returns_1(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    cfg = cfgmod.load(config)
    (tmp_path / "key").unlink()
    hub = Hub()
    assert bridge.handle_alert(cfg, json.dumps(make_alert()).encode(), now=1,
                               sender=hub) == 1
    assert hub.events == []
    err = capsys.readouterr().err
    assert "push failed (FileNotFoundError)" in err
    assert "Traceback" not in err and KEY_VALUE not in err


def test_c1_and_line_separator_are_stripped(tmp_path):
    config, _ = write_config(tmp_path)
    hub = Hub()
    alert = make_alert(rule={"description": "one\u0085two\u2028three"})
    assert alert_run(config, hub, alert) == 0
    assert hub.of("ext.finding")[0]["summary"] == "Wazuh: onetwothree"


def test_clear_tolerates_unhashable_state_values(tmp_path):
    config, state_dir = write_config(tmp_path)
    state.ensure_dir(state_dir)
    data = {"version": 1, "open": {"001|5710": {
        "agent": {"bad": 1}, "agent_name": ["x"], "rule": "5710",
        "code": "wazuh-5710", "target": "web-01", "last_sent": 1}}}
    state.save(state_dir / "wazuh-state.json", data)
    hub = Hub()
    argv = ["--config", str(config), "clear", "--agent", "web-01", "--rule", "5710"]
    assert bridge.main(argv, sender=hub) == 0
    assert hub.of("ext.clear")[0]["target"] == "web-01"

    bad = {"version": 1, "open": {"001|5711": {
        "agent": "001", "rule": "5711", "code": "wazuh-5711",
        "target": ["not", "a", "target"], "last_sent": 1}}}
    state.save(state_dir / "wazuh-state.json", bad)
    quiet = Hub()
    argv = ["--config", str(config), "clear", "--agent", "001", "--rule", "5711"]
    assert bridge.main(argv, sender=quiet) == 0
    assert quiet.events == []


def test_open_rows_are_capped(tmp_path, capsys):
    path = tmp_path / "wazuh-state.json"
    rows = {f"001|{index}": {"rule": str(index), "target": f"t{index}",
                             "last_sent": index}
            for index in range(state.MAX_OPEN_ROWS + 3)}
    path.write_text(json.dumps({"version": 1, "open": rows}), encoding="utf-8")
    data = state.load(path)
    assert len(data["open"]) == state.MAX_OPEN_ROWS
    assert "001|0" not in data["open"] and "001|2" not in data["open"]
    assert "001|3" in data["open"]
    assert "dropped 3 old open rows" in capsys.readouterr().err


def test_lock_closes_fd_when_flock_fails(tmp_path, monkeypatch):
    seen = {}

    def boom(fd, operation):
        seen["fd"] = fd
        raise OSError(5, "I/O error")

    monkeypatch.setattr(state.fcntl, "flock", boom)
    with pytest.raises(state.StateError), state.lock(tmp_path / "state"):
        pass
    with pytest.raises(OSError):
        os.fstat(seen["fd"])


def test_symlinked_state_dir_is_refused(tmp_path, capsys):
    config, state_dir = write_config(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    state_dir.symlink_to(target, target_is_directory=True)
    assert alert_run(config, Hub()) == 3
    assert "is a symlink" in capsys.readouterr().err


def test_outbox_trim_keeps_clears_first(tmp_path):
    outbox = tmp_path / "outbox.jsonl"
    events = [
        {"event_id": "1", "kind": "ext.finding", "data": {"code": "a"}},
        {"event_id": "2", "kind": "ext.clear", "data": {"code": "a"}},
        {"event_id": "3", "kind": "ext.finding", "data": {"code": "b"}},
    ]
    outbox.write_text("\n".join(json.dumps(event) for event in events) + "\n",
                      encoding="utf-8")
    state.trim_outbox(outbox, 2)
    kept = [json.loads(line)["kind"] for line in outbox.read_text().splitlines()]
    assert kept == ["ext.clear", "ext.finding"]

    clears = [{"event_id": str(index), "kind": "ext.clear"} for index in range(3)]
    outbox.write_text("\n".join(json.dumps(event) for event in clears) + "\n",
                      encoding="utf-8")
    state.trim_outbox(outbox, 2)
    kept = [json.loads(line)["event_id"] for line in outbox.read_text().splitlines()]
    assert kept == ["1", "2"]


def test_key_symlink_and_fifo_are_refused(tmp_path, capsys):
    config, _ = write_config(tmp_path)
    key = tmp_path / "key"
    real = tmp_path / "real-key"
    key.rename(real)
    key.symlink_to(real)
    assert alert_run(config, Hub()) == 2
    assert "is a symlink" in capsys.readouterr().err

    key.unlink()
    os.mkfifo(key, 0o600)
    assert alert_run(config, Hub()) == 2
    err = capsys.readouterr().err
    assert "not a regular file" in err and KEY_VALUE not in err


def test_key_device_is_refused(tmp_path):
    if not os.path.exists("/dev/null"):
        pytest.skip("no /dev/null")
    with pytest.raises(cfgmod.ConfigError, match="not a regular file"):
        cfgmod._read_key(Path("/dev/null"))


def test_infinite_number_in_config_is_refused(tmp_path, capsys):
    key = tmp_path / "key"
    key.write_text(KEY_VALUE, encoding="utf-8")
    key.chmod(0o600)
    body = "\n".join([
        "[sensor]",
        'name = "wazuh-1"',
        'hub_url = "http://127.0.0.1:8421"',
        f'key_file = "{key}"',
        f'state_dir = "{tmp_path / "state"}"',
        "",
        "[wazuh]",
        "refresh_s = 1e400",
    ])
    path = tmp_path / "wazuh.toml"
    path.write_text(body + "\n", encoding="utf-8")
    assert bridge.main(["--config", str(path), "push"], sender=Hub()) == 2
    assert "refresh_s must be a number" in capsys.readouterr().err


def test_secure_sets_0600_and_refuses_a_symlink(tmp_path):
    outbox = tmp_path / "outbox.jsonl"
    outbox.write_text("", encoding="utf-8")
    outbox.chmod(0o644)
    state.secure(outbox)
    assert (outbox.stat().st_mode & 0o777) == 0o600

    real = tmp_path / "real.jsonl"
    real.write_text("", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    with pytest.raises(state.StateError, match="symlink"):
        state.secure(link)


def test_state_save_drops_rows_to_fit_the_cap(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(state, "MAX_STATE_BYTES", 512)
    path = tmp_path / "wazuh-state.json"
    rows = {f"001|{index}": {"rule": str(index), "target": "t" * 40,
                             "last_sent": index} for index in range(30)}
    state.save(path, {"version": 1, "open": rows})
    assert path.stat().st_size <= 512
    data = state.load(path)
    assert "001|29" in data["open"] and len(data["open"]) < 30
    assert "dropped" in capsys.readouterr().err
    assert not (tmp_path / "wazuh-state.corrupt").exists()


def test_state_save_refuses_when_the_base_document_is_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "MAX_STATE_BYTES", 10)
    path = tmp_path / "wazuh-state.json"
    path.write_text('{"version": 1, "open": {}}', encoding="utf-8")
    with pytest.raises(state.StateError, match="larger than"):
        state.save(path, {"version": 1, "open": {}})
    assert path.read_text(encoding="utf-8") == '{"version": 1, "open": {}}'


@pytest.mark.parametrize("answer", [None, (200, None)])
def test_bad_sender_answer_returns_1(tmp_path, capsys, answer):
    config, _ = write_config(tmp_path)

    def sender(url, body, headers):
        return answer

    hub = Hub()
    assert bridge.main(["--config", str(config), "alert"],
                       stdin=io.BytesIO(json.dumps(make_alert()).encode()),
                       sender=sender, now=1) == 1
    assert hub.events == []
    err = capsys.readouterr().err
    assert "push failed" in err and "Traceback" not in err


def test_push_trims_an_oversized_outbox(tmp_path):
    config, state_dir = write_config(tmp_path, max_outbox=1)
    state.ensure_dir(state_dir)
    outbox = state_dir / "outbox.jsonl"
    events = [{"v": 1, "sensor_id": "wazuh-1", "event_id": str(index), "ts": "t",
               "kind": "ext.finding", "severity": "medium", "target": "t",
               "summary": "s", "data": {"code": f"wazuh-{index}", "title": "s",
                                        "fix": "f"}} for index in range(3)]
    outbox.write_text("\n".join(json.dumps(event) for event in events) + "\n",
                      encoding="utf-8")
    outbox.chmod(0o600)
    assert bridge.main(["--config", str(config), "push"], sender=Hub(fail=True)) == 1
    kept = [json.loads(line) for line in outbox.read_text().splitlines()]
    assert len(kept) == 1 and kept[0]["event_id"] == "2"
