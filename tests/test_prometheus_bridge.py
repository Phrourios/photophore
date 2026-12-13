"""Prometheus bridge: config, client hardening, polling state machine, checks.

Offline only. A loopback fake Prometheus answers; a stub hub records events.
"""
import json
import os
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "prometheus"))

from photophore_prometheus import client as clientmod
from photophore_prometheus import config as cfgmod
from photophore_prometheus import state
from photophore_prometheus.__main__ import main, run_pass, trim_outbox

TARGET = "node@10.0.0.5:9100"


def targets_payload(*rows):
    active = []
    for job, instance, health in rows:
        active.append({"labels": {"job": job, "instance": instance},
                       "health": health, "scrapeUrl": instance})
    return {"status": "success", "data": {"activeTargets": active}}


def vector(*metrics):
    return {"status": "success",
            "data": {"resultType": "vector",
                     "result": [{"metric": m, "value": [1700000000, "1"]} for m in metrics]}}


class Prom:
    """Loopback Prometheus stand-in with per-path canned answers."""

    def __init__(self):
        self.targets = targets_payload()
        self.query_response = vector()
        self.raw = None
        self.status = 200
        self.query_status = None
        self.redirect = False
        self.slow = False
        self.announce = None
        self.no_length = False
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.handle(self)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_port}"

    def handle(self, request):
        self.requests.append({"path": request.path, "headers": dict(request.headers)})
        if self.redirect:
            request.send_response(302)
            request.send_header("Location", "/api/v1/targets")
            request.end_headers()
            return
        if self.announce:
            request.send_response(200)
            request.send_header("Content-Length", str(self.announce))
            request.end_headers()
            return
        if self.slow:
            request.send_response(200)
            request.send_header("Content-Type", "application/json")
            request.send_header("Content-Length", "100000")
            request.end_headers()
            try:
                for _ in range(200):
                    request.wfile.write(b"x" * 1024)
                    request.wfile.flush()
                    time.sleep(0.03)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if self.no_length:
            body = self.raw or b"x" * 200
            request.send_response(200)
            request.send_header("Content-Type", "application/json")
            request.send_header("Connection", "close")
            request.end_headers()
            request.wfile.write(body)
            return
        if self.raw is not None:
            body = self.raw
        elif request.path.startswith("/api/v1/query"):
            body = json.dumps(self.query_response).encode()
        else:
            body = json.dumps(self.targets).encode()
        status = self.status
        if request.path.startswith("/api/v1/query") and self.query_status:
            status = self.query_status
        request.send_response(status)
        request.send_header("Content-Type", "application/json")
        request.send_header("Content-Length", str(len(body)))
        request.end_headers()
        request.wfile.write(body)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Hub:
    """Records what the bridge would send; never touches the network."""

    def __init__(self):
        self.events = []

    def finding(self, target, code, title, fix, severity="medium"):
        event = {"kind": "ext.finding", "target": target, "severity": severity,
                 "summary": title,
                 "data": {"code": code, "title": title, "fix": fix}}
        self.events.append(event)
        return event

    def clear(self, target, code):
        event = {"kind": "ext.clear", "target": target, "data": {"code": code}}
        self.events.append(event)
        return event

    def health(self):
        event = {"kind": "sensor.health", "target": "prometheus-1", "data": {}}
        self.events.append(event)
        return event

    def send(self):
        return {"sent": 0, "pending": 0}


@pytest.fixture()
def server():
    prom = Prom()
    yield prom
    prom.close()


@pytest.fixture(autouse=True)
def known_umask():
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def base_text(tmp_path):
    key = tmp_path / "key"
    key.write_text("hub-key", encoding="utf-8")
    key.chmod(0o600)
    return f"""
[sensor]
name = "prometheus-1"
hub_url = "http://127.0.0.1:8421"
key_file = "{key}"
state_dir = "{tmp_path / 'state'}"
interval_s = 300
max_outbox = 100

[prometheus]
base_url = "http://127.0.0.1:9090"
timeout_s = 5.0
min_failures = 3
stale_after_s = 60
"""


def load_config(tmp_path, text):
    path = tmp_path / "prometheus.toml"
    path.write_text(text, encoding="utf-8")
    return cfgmod.load(path)


def make_config(tmp_path, server, **prom):
    text = base_text(tmp_path).replace("http://127.0.0.1:9090", server.url)
    defaults = {"min_failures": "min_failures = 3",
                "stale_after_s": "stale_after_s = 60",
                "timeout_s": "timeout_s = 5.0"}
    for field, value in prom.items():
        text = text.replace(defaults[field], f"{field} = {value}")
    return load_config(tmp_path, text)


def make_check(text, **entry):
    lines = ["", "[[check]]"]
    lines += [f"{key} = {json.dumps(value)}" for key, value in entry.items()]
    return text + "\n".join(lines) + "\n"


def findings(hub):
    return [e for e in hub.events if e["kind"] == "ext.finding"]


def clears(hub):
    return [e for e in hub.events if e["kind"] == "ext.clear"]


def poll(cfg, hub, now):
    return run_pass(cfg, hub, prom=clientmod.PrometheusClient(cfg), now=now,
                    log=lambda *args: None)


# ------------------------------------------------------------------ config

def test_config_reads_checks_and_hides_secrets(tmp_path):
    token = tmp_path / "token"
    token.write_text("s3cr3t-token\n", encoding="utf-8")
    token.chmod(0o600)
    text = base_text(tmp_path) + f'token_file = "{token}"\n'
    text = make_check(text, name="load-high", query="node_load1 > 8",
                      title="Load is high", fix="Lower the load.", severity="medium")
    cfg = load_config(tmp_path, text)
    assert cfg.token == "s3cr3t-token"
    assert [c.name for c in cfg.checks] == ["load-high"]
    assert "s3cr3t-token" not in repr(cfg)
    assert "hub-key" not in repr(cfg)


@pytest.mark.parametrize("message", [
    "prometheus.base_url must be an http or https URL",
    "prometheus.base_url must not carry credentials",
    "sensor.interval_s must be 30 to 86400 seconds",
    "prometheus.min_failures must be 1 to 100",
    "prometheus.timeout_s must be 1 to 60 seconds",
])
def test_config_rejects_bad_values(tmp_path, message):
    text = base_text(tmp_path)
    if message.endswith("URL"):
        text = text.replace("http://127.0.0.1:9090", "ftp://127.0.0.1:9090")
    elif message.endswith("credentials"):
        text = text.replace("http://127.0.0.1:9090", "http://u:p@127.0.0.1:9090")
    elif message.endswith("seconds") and "timeout" in message:
        text = text.replace("timeout_s = 5.0", "timeout_s = 0.5")
    elif "interval" in message:
        text = text.replace("interval_s = 300", "interval_s = 5")
    elif "min_failures" in message:
        text = text.replace("min_failures = 3", "min_failures = 0")
    with pytest.raises(ValueError, match=message):
        load_config(tmp_path, text)


def test_config_rejects_relative_state_dir(tmp_path):
    text = base_text(tmp_path).replace(f"{tmp_path / 'state'}", "relative/state")
    with pytest.raises(ValueError, match="sensor.state_dir must be an absolute path"):
        load_config(tmp_path, text)


def test_config_rejects_a_missing_token_file(tmp_path):
    missing = tmp_path / "nosuch-token"
    text = base_text(tmp_path) + f'token_file = "{missing}"\n'
    with pytest.raises(ValueError, match=f"prometheus.token_file {missing} cannot be read"):
        load_config(tmp_path, text)


def test_config_rejects_bad_and_duplicate_checks(tmp_path):
    text = make_check(base_text(tmp_path), name="Bad Name", query="up",
                      title="Bad", fix="Bad.")
    with pytest.raises(ValueError, match=r"\[\[check\]\]\.name"):
        load_config(tmp_path, text)

    text = base_text(tmp_path)
    for _ in range(2):
        text = make_check(text, name="same", query="up", title="Same", fix="Fix it.")
    with pytest.raises(ValueError, match="check names must be unique"):
        load_config(tmp_path, text)

    text = make_check(base_text(tmp_path), name="x", query="up", title="X",
                      fix="Fix it.", severity="urgent")
    with pytest.raises(ValueError, match="severity for x must be one of info, low, medium, high"):
        load_config(tmp_path, text)


# ------------------------------------------------------------ target health

def test_one_missed_scrape_does_not_alert(tmp_path, server):
    cfg = make_config(tmp_path, server)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    hub = Hub()
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    result = poll(cfg, hub, now=1300.0)
    assert result["findings"] == 0
    assert findings(hub) == []


def test_three_missed_scrapes_open_one_finding(tmp_path, server):
    cfg = make_config(tmp_path, server)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    for step in (1, 2):
        poll(cfg, hub, now=1000.0 + 300 * step)
    assert findings(hub) == []
    poll(cfg, hub, now=1900.0)
    poll(cfg, hub, now=2200.0)
    assert findings(hub) == [{
        "kind": "ext.finding", "target": TARGET, "severity": "high",
        "summary": f"Scrape target {TARGET} is down",
        "data": {"code": "prom-target-down",
                 "title": f"Scrape target {TARGET} is down",
                 "fix": "Check the exporter at this instance and the scrape "
                        "configuration for this job. The target did not answer a scrape."},
    }]


def test_recovery_sends_one_clear(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1600.0)
    poll(cfg, hub, now=1900.0)
    assert clears(hub) == [{"kind": "ext.clear", "target": TARGET,
                            "data": {"code": "prom-target-down"}}]


def test_unknown_does_not_clear_a_down_finding(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "unknown"))
    poll(cfg, hub, now=1600.0)
    poll(cfg, hub, now=1900.0)
    assert clears(hub) == []
    assert len(findings(hub)) == 1
    assert state.load(cfg.state_dir / state.STATE_NAME)["targets"][TARGET]["alerting"] is True
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=2200.0)
    assert [event["data"]["code"] for event in clears(hub)] == ["prom-target-down"]


def test_a_target_that_leaves_the_list_clears_after_stale_after(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1, stale_after_s=600)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)
    server.targets = targets_payload()
    poll(cfg, hub, now=1600.0)
    assert clears(hub) == []
    poll(cfg, hub, now=1901.0)
    assert [event["target"] for event in clears(hub)] == [TARGET]
    assert TARGET not in state.load(cfg.state_dir / state.STATE_NAME)["targets"]


def test_target_labels_are_bounded_and_control_characters_removed(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    job = "j" * 400 + "\x00x"
    server.targets = targets_payload((job, "i" * 400, "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload((job, "i" * 400, "down"))
    poll(cfg, hub, now=1300.0)
    event = findings(hub)[0]
    assert event["target"].startswith("j" * 120 + "@" + "i" * 120 + "-")
    assert len(event["target"]) <= 256
    assert "\x00" not in event["target"]
    assert "\x00" not in event["data"]["title"]



def test_long_labels_that_differ_at_the_end_do_not_collide(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    job_a = "j" * 400 + "A"
    job_b = "j" * 400 + "B"
    server.targets = targets_payload((job_a, "same-instance", "up"),
                                     (job_b, "same-instance", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload((job_a, "same-instance", "down"),
                                     (job_b, "same-instance", "down"))
    poll(cfg, hub, now=1300.0)
    keys = [event["target"] for event in findings(hub)]
    assert len(keys) == 2
    assert len(set(keys)) == 2


def test_labels_that_sanitize_alike_do_not_collide(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    server.targets = targets_payload(("a\u202eb", "x", "up"), ("ab", "x", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("a\u202eb", "x", "down"), ("ab", "x", "down"))
    poll(cfg, hub, now=1300.0)
    keys = [event["target"] for event in findings(hub)]
    assert len(keys) == 2
    assert len(set(keys)) == 2
    assert "ab@x" in keys
    assert any(key.startswith("ab@x-") for key in keys)


def test_format_characters_are_removed_from_labels(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    server.targets = targets_payload(("job", "node\u202edrowssap\ud800x", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("job", "node\u202edrowssap\ud800x", "down"))
    poll(cfg, hub, now=1300.0)
    target = findings(hub)[0]["target"]
    assert target.startswith("job@nodedrowssapx-")
    assert "\u202e" not in target
    assert "\ud800" not in target


def test_a_capped_list_does_not_clear_unseen_targets(tmp_path, server, monkeypatch):
    cfg = make_config(tmp_path, server, min_failures=1, stale_after_s=60)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)
    assert len(findings(hub)) == 1

    monkeypatch.setattr(clientmod, "MAX_TARGETS", 1)
    server.targets = targets_payload(("aaa", "1", "up"), ("node", "10.0.0.5:9100", "down"))
    result = poll(cfg, hub, now=5000.0)
    assert result["truncated_targets"] is True
    assert clears(hub) == []
    saved = state.load(cfg.state_dir / state.STATE_NAME)
    assert saved["targets"][TARGET]["alerting"] is True


def test_a_slow_body_is_cut_at_the_deadline(tmp_path, server):
    cfg = make_config(tmp_path, server, timeout_s=1.0)
    server.slow = True
    started = time.monotonic()
    result = poll(cfg, Hub(), now=1000.0)
    elapsed = time.monotonic() - started
    assert result["source_down"] is True
    assert "took longer than 1s" in result["source"]
    assert elapsed < 2.0


def test_an_announced_oversized_body_is_refused_before_reading(tmp_path, server):
    cfg = make_config(tmp_path, server)
    server.announce = 10_000_000
    result = poll(cfg, Hub(), now=1000.0)
    assert "announced 10000000 bytes" in result["source"]


def test_environment_proxies_are_ignored(tmp_path, server, monkeypatch):
    cfg = make_config(tmp_path, server)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    result = poll(cfg, Hub(), now=1000.0)
    assert result["source_down"] is False
    assert result["targets"] == 1
    assert len(server.requests) == 1


def test_the_target_list_is_capped(tmp_path, server, monkeypatch):
    monkeypatch.setattr(clientmod, "MAX_TARGETS", 2)
    cfg = make_config(tmp_path, server)
    server.targets = targets_payload(("a", "1", "up"), ("b", "2", "up"), ("c", "3", "up"))
    result = poll(cfg, Hub(), now=1000.0)
    assert result["targets"] == 2
    assert result["truncated_targets"] is True


# ------------------------------------------------------------ source health

def test_source_outage_opens_one_finding_and_clears_on_recovery(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=1)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)

    server.status = 500
    poll(cfg, hub, now=1600.0)
    poll(cfg, hub, now=1900.0)
    assert [event["data"]["code"] for event in findings(hub)] == [
        "prom-target-down", "prometheus-unreachable"]
    assert findings(hub)[1]["target"] == server.url
    assert findings(hub)[1]["severity"] == "high"
    assert clears(hub) == []

    server.status = 200
    poll(cfg, hub, now=2200.0)
    assert clears(hub) == [{"kind": "ext.clear", "target": server.url,
                            "data": {"code": "prometheus-unreachable"}}]
    assert state.load(cfg.state_dir / state.STATE_NAME)["targets"][TARGET]["alerting"] is True


def test_a_long_base_url_gets_a_bounded_source_target(tmp_path, server):
    text = base_text(tmp_path).replace("http://127.0.0.1:9090",
                                       server.url + "/" + "a" * 400)
    cfg = load_config(tmp_path, text)
    hub = Hub()
    server.status = 500
    poll(cfg, hub, now=1000.0)
    event = findings(hub)[0]
    assert event["data"]["code"] == "prometheus-unreachable"
    assert len(event["target"]) == 200
    assert event["summary"] == f"Prometheus at {event['target']} is unreachable"
    assert len(event["summary"]) <= 512
    server.status = 200
    server.targets = targets_payload()
    poll(cfg, hub, now=1300.0)
    assert clears(hub)[0]["target"] == event["target"]


def test_malformed_json_is_a_source_outage(tmp_path, server):
    cfg = make_config(tmp_path, server)
    server.raw = b'{"status": "success", "data": '
    hub = Hub()
    result = poll(cfg, hub, now=1000.0)
    assert result["source_down"] is True
    assert "did not return JSON" in result["source"]
    assert [event["data"]["code"] for event in findings(hub)] == ["prometheus-unreachable"]


def test_oversized_response_is_refused(tmp_path, server, monkeypatch):
    monkeypatch.setattr(clientmod, "MAX_BODY", 64)
    cfg = make_config(tmp_path, server)
    server.no_length = True
    server.raw = b"x" * 200
    result = poll(cfg, Hub(), now=1000.0)
    assert result["source_down"] is True
    assert "answered more than 64 bytes" in result["source"]


def test_a_redirect_is_not_followed(tmp_path, server):
    cfg = make_config(tmp_path, server)
    server.redirect = True
    result = poll(cfg, Hub(), now=1000.0)
    assert result["source_down"] is True
    assert "redirect refused" in result["source"]
    assert len(server.requests) == 1


# ------------------------------------------------------------------- token

def test_bearer_token_is_sent_as_a_header_and_never_printed(tmp_path, server, capsys):
    token = tmp_path / "token"
    token.write_text("tok-value-123", encoding="utf-8")
    token.chmod(0o600)
    text = base_text(tmp_path).replace("http://127.0.0.1:9090", server.url)
    text += f'token_file = "{token}"\n'
    cfg = load_config(tmp_path, text)
    hub = Hub()
    poll(cfg, hub, now=1000.0)
    assert server.requests[-1]["headers"]["Authorization"] == "Bearer tok-value-123"

    server.status = 500
    result = poll(cfg, hub, now=1300.0)
    saved = (cfg.state_dir / state.STATE_NAME).read_text(encoding="utf-8")
    assert "tok-value-123" not in result["source"]
    assert "tok-value-123" not in saved
    assert "tok-value-123" not in repr(cfg)
    main(["--config", str(tmp_path / "prometheus.toml"), "run"])
    printed = capsys.readouterr()
    assert "tok-value-123" not in printed.out + printed.err


# ---------------------------------------------------------- optional checks

CHECK = {"name": "load-high", "query": "node_load1 > 8", "title": "Load is high",
         "fix": "Lower the load on this host.", "severity": "medium"}


def check_config(tmp_path, server, **values):
    text = base_text(tmp_path).replace("http://127.0.0.1:9090", server.url)
    return load_config(tmp_path, make_check(text, **{**CHECK, **values}))


def test_a_check_opens_one_finding_per_result_identity(tmp_path, server):
    cfg = check_config(tmp_path, server)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    server.query_response = vector({"instance": "a"}, {"instance": "b"})
    server.query_response["data"]["result"] += [
        "junk", {"metric": None, "value": [0, "1"]}]
    hub = Hub()
    poll(cfg, hub, now=1000.0)
    codes = [event["data"]["code"] for event in findings(hub)]
    assert len(codes) == 2
    assert len(set(codes)) == 2
    assert all(code.startswith("prom-check-load-high-") for code in codes)
    assert all(event["target"] == server.url for event in findings(hub))
    assert all(event["data"]["title"] == "Load is high" for event in findings(hub))

    poll(cfg, hub, now=1300.0)
    assert len(findings(hub)) == 2

    server.query_response = vector({"instance": "a"})
    poll(cfg, hub, now=1600.0)
    assert len(clears(hub)) == 1
    b_code = "prom-check-load-high-" + clientmod.check_identity({"instance": "b"})
    assert clears(hub)[0]["data"]["code"] == b_code


def test_check_results_are_capped_at_one_hundred(tmp_path, server):
    cfg = check_config(tmp_path, server)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    server.query_response = vector(*[{"instance": f"host-{n}"} for n in range(120)])
    hub = Hub()
    result = poll(cfg, hub, now=1000.0)
    assert len(findings(hub)) == 100
    assert result["findings"] == 100
    poll(cfg, hub, now=1300.0)
    assert len(findings(hub)) == 100
    assert clears(hub) == []


def test_a_check_query_error_is_reported_and_keeps_open_findings(tmp_path, server):
    cfg = check_config(tmp_path, server)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    server.query_response = vector({"instance": "a"})
    hub = Hub()
    poll(cfg, hub, now=1000.0)
    assert len(findings(hub)) == 1
    server.query_status = 400
    result = poll(cfg, hub, now=1300.0)
    assert result["errors"] == ["check load-high: /query answered HTTP 400"]
    assert clears(hub) == []


# -------------------------------------------------------- state and failures

def test_failure_counters_survive_a_restart(tmp_path, server):
    cfg = make_config(tmp_path, server, min_failures=2)
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "up"))
    poll(cfg, hub, now=1000.0)
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    poll(cfg, hub, now=1300.0)
    assert findings(hub) == []

    restarted = cfgmod.load(tmp_path / "prometheus.toml")
    poll(restarted, hub, now=1600.0)
    saved = state.load(restarted.state_dir / state.STATE_NAME)
    assert saved["targets"][TARGET]["failures"] == 2
    assert saved["targets"][TARGET]["alerting"] is True
    assert len(findings(hub)) == 1


def test_corrupt_state_loads_to_a_safe_baseline(tmp_path, server):
    cfg = make_config(tmp_path, server)
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    (cfg.state_dir / state.STATE_NAME).write_text(
        '{"baseline": true, "targets": {"x": "not-a-row", "y": {"last_seen": NaN}},'
        ' "checks": {"bad name": 3}}', encoding="utf-8")
    loaded = state.load(cfg.state_dir / state.STATE_NAME)
    assert loaded["targets"] == {"y": {"failures": 0, "alerting": False,
                                       "last_seen": 0.0, "health": "unknown"}}
    assert loaded["checks"] == {}
    hub = Hub()
    server.targets = targets_payload(("node", "10.0.0.5:9100", "down"))
    result = poll(cfg, hub, now=1000.0)
    assert result["baseline"] is False
    assert findings(hub) == []


def test_state_rejects_infinite_and_huge_numbers(tmp_path):
    path = tmp_path / "prometheus-state.json"
    path.write_text(json.dumps({"targets": {"a": {"failures": float("inf"),
                                                 "last_seen": 10 ** 400}}}),
                    encoding="utf-8")
    saved = state.load(path)["targets"]["a"]
    assert saved["failures"] == 0
    assert saved["last_seen"] == 0.0


def test_a_fifo_state_file_is_ignored(tmp_path):
    path = tmp_path / "prometheus-state.json"
    os.mkfifo(path, 0o600)
    assert state.load(path) == state.initial()


def test_a_symlinked_state_file_is_ignored(tmp_path):
    real = tmp_path / "real.json"
    real.write_text('{"baseline": true}', encoding="utf-8")
    link = tmp_path / "prometheus-state.json"
    link.symlink_to(real)
    assert state.load(link) == state.initial()


def test_an_oversized_state_file_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "MAX_STATE_BYTES", 32)
    path = tmp_path / "prometheus-state.json"
    path.write_text('{"baseline": true, "targets": {}}' + " " * 40, encoding="utf-8")
    assert state.load(path) == state.initial()


def test_a_failed_state_write_is_loud(tmp_path, server):
    blocked = tmp_path / "state-file"
    blocked.write_text("not a directory", encoding="utf-8")
    with pytest.raises(OSError):
        state.save(blocked / state.STATE_NAME, state.initial())

    text = base_text(tmp_path).replace(f"{tmp_path / 'state'}", str(blocked))
    text = text.replace("http://127.0.0.1:9090", server.url)
    path = tmp_path / "blocked.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(OSError):
        poll(cfgmod.load(path), Hub(), now=1000.0)


def test_main_makes_the_state_directory_owner_only(tmp_path, server):
    path = tmp_path / "prometheus.toml"
    path.write_text(base_text(tmp_path).replace("http://127.0.0.1:9090", server.url),
                    encoding="utf-8")
    assert main(["--config", str(path), "run"]) == 0
    state_dir = tmp_path / "state"
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    outbox = state_dir / state.OUTBOX_NAME
    assert stat.S_IMODE(outbox.stat().st_mode) == 0o600

    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o755)
    path.write_text(base_text(tmp_path)
                    .replace(f"{tmp_path / 'state'}", str(loose))
                    .replace("http://127.0.0.1:9090", server.url), encoding="utf-8")
    assert main(["--config", str(path), "run"]) == 0
    assert stat.S_IMODE(loose.stat().st_mode) == 0o700


def test_key_symlinks_are_refused(tmp_path):
    text = base_text(tmp_path)
    real = tmp_path / "real-key"
    (tmp_path / "key").rename(real)
    real.chmod(0o600)
    (tmp_path / "key").symlink_to(real)
    with pytest.raises(ValueError, match="sensor.key_file .* cannot be read"):
        load_config(tmp_path, text)


def test_a_fifo_secret_is_refused(tmp_path):
    text = base_text(tmp_path)
    key = tmp_path / "key"
    key.unlink()
    os.mkfifo(key, 0o600)
    with pytest.raises(ValueError, match="sensor.key_file .* is not a regular file"):
        load_config(tmp_path, text)


def test_token_symlinks_are_refused(tmp_path):
    token = tmp_path / "token"
    token.write_text("tok", encoding="utf-8")
    token.chmod(0o600)
    real = tmp_path / "real-token"
    token.rename(real)
    token.symlink_to(real)
    with pytest.raises(ValueError, match="prometheus.token_file .* cannot be read"):
        load_config(tmp_path, base_text(tmp_path) + f'token_file = "{token}"\n')


def test_main_reports_a_failed_write_with_exit_one(tmp_path, server, capsys):
    blocked = tmp_path / "state-file"
    blocked.write_text("not a directory", encoding="utf-8")
    key = tmp_path / "key"
    key.write_text("hub-key", encoding="utf-8")
    key.chmod(0o600)
    path = tmp_path / "prometheus.toml"
    path.write_text(base_text(tmp_path)
                    .replace(f"{tmp_path / 'state'}", str(blocked))
                    .replace("http://127.0.0.1:9090", server.url), encoding="utf-8")
    assert main(["--config", str(path), "run"]) == 1
    assert "photophore-prometheus:" in capsys.readouterr().err


def test_secret_files_must_not_be_group_or_world_readable(tmp_path):
    text = base_text(tmp_path)
    (tmp_path / "key").chmod(0o644)
    with pytest.raises(ValueError, match="must not be readable by group or others"):
        load_config(tmp_path, text)

    token = tmp_path / "token"
    token.write_text("tok", encoding="utf-8")
    token.chmod(0o640)
    with pytest.raises(ValueError, match="prometheus.token_file .* must not be "
                                         "readable by group or others"):
        load_config(tmp_path, base_text(tmp_path) + f'token_file = "{token}"\n')


def test_secret_files_are_size_capped(tmp_path):
    text = base_text(tmp_path)
    (tmp_path / "key").write_bytes(b"k" * 9000)
    (tmp_path / "key").chmod(0o600)
    with pytest.raises(ValueError, match="is larger than 8192 bytes"):
        load_config(tmp_path, text)

    token = tmp_path / "token"
    token.write_bytes(b"t" * 5000)
    token.chmod(0o600)
    with pytest.raises(ValueError, match="is larger than 4096 bytes"):
        load_config(tmp_path, base_text(tmp_path) + f'token_file = "{token}"\n')


def test_a_token_over_plain_http_is_refused_off_loopback(tmp_path):
    token = tmp_path / "token"
    token.write_text("tok", encoding="utf-8")
    token.chmod(0o600)
    text = base_text(tmp_path).replace("http://127.0.0.1:9090", "http://192.168.1.10:9090")
    with pytest.raises(ValueError, match="must be https when token_file is set"):
        load_config(tmp_path, text + f'token_file = "{token}"\n')


def test_config_rejects_a_long_base_url(tmp_path):
    text = base_text(tmp_path).replace("http://127.0.0.1:9090",
                                       "http://h/" + "a" * 600)
    with pytest.raises(ValueError, match="must be at most 512 characters"):
        load_config(tmp_path, text)


def test_trim_outbox_keeps_a_clear_event(tmp_path):
    outbox = tmp_path / "outbox.jsonl"
    events = [
        {"event_id": "a", "kind": "ext.finding"},
        {"event_id": "b", "kind": "ext.clear"},
        {"event_id": "c", "kind": "ext.finding"},
        {"event_id": "d", "kind": "ext.finding"},
        {"event_id": "e", "kind": "ext.finding"},
    ]
    outbox.write_text("".join(json.dumps(event) + "\n" for event in events),
                      encoding="utf-8")
    assert trim_outbox(outbox, 3) == 2
    kept = [json.loads(line)["event_id"] for line in outbox.read_text().splitlines()]
    assert kept == ["b", "d", "e"]


def test_trim_outbox_keeps_the_newest_events(tmp_path):
    outbox = tmp_path / "outbox.jsonl"
    outbox.write_text("".join(f'{{"event_id": "{n}"}}\n' for n in range(5)),
                      encoding="utf-8")
    assert trim_outbox(outbox, 3) == 2
    assert [json.loads(line)["event_id"] for line in outbox.read_text().splitlines()] == [
        "2", "3", "4"]
