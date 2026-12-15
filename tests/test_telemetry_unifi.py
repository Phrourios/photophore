"""UniFi sensor: config, parsers, adapter, outbox and signed push. Offline only."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "unifi"))

from photophore_unifi import config as cfgmod  # noqa: E402
from photophore_unifi import parse  # noqa: E402
from photophore_unifi.client import APIError, NetworkAPI  # noqa: E402
from photophore_unifi.outbox import Outbox, push  # noqa: E402

FIXTURES = ROOT / "sensors" / "unifi" / "fixtures"
ENVELOPE = {"v", "sensor_id", "event_id", "ts", "kind", "severity", "target", "summary", "data"}


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def make_config(tmp_path, **unifi):
    key_file = tmp_path / "key"
    key_file.write_text("hub-key-value", encoding="utf-8")
    key_file.chmod(0o600)
    api_file = tmp_path / "api-key"
    api_file.write_text("device-key-value", encoding="utf-8")
    api_file.chmod(0o600)
    lines = [
        "[sensor]",
        'name = "unifi-1"',
        'hub_url = "http://127.0.0.1:8421/"',
        f'key_file = "{key_file}"',
        f'state_dir = "{tmp_path / "state"}"',
        "",
        "[unifi]",
        f'base_url = "{unifi.pop("base_url", "https://192.168.1.1/")}"',
        f'api_key_file = "{api_file}"',
    ]
    lines += [f"{key} = {json.dumps(value)}" for key, value in unifi.items()]
    path = tmp_path / "unifi.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cfgmod.load(path)


class Response:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def read(self):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_config_loads_both_keys_and_trims_urls(tmp_path):
    cfg = make_config(tmp_path)
    assert cfg.sensor_name == "unifi-1"
    assert cfg.hub_url == "http://127.0.0.1:8421"
    assert cfg.base_url == "https://192.168.1.1"
    assert cfg.key == "hub-key-value"
    assert cfg.api_key == "device-key-value"
    assert cfg.state_dir.is_absolute()
    assert cfg.top_n == 20 and cfg.interval_s == 900


def test_key_files_must_be_owner_only(tmp_path):
    cfg = make_config(tmp_path)  # both key files are 0600, so this loads
    assert cfg.key == "hub-key-value" and cfg.api_key == "device-key-value"
    toml = tmp_path / "unifi.toml"
    (tmp_path / "key").chmod(0o644)
    with pytest.raises(ValueError, match="must not be readable by group or others"):
        cfgmod.load(toml)
    (tmp_path / "key").chmod(0o600)
    (tmp_path / "api-key").chmod(0o644)
    with pytest.raises(ValueError, match="must not be readable by group or others"):
        cfgmod.load(toml)


@pytest.mark.parametrize("overrides", [
    {"base_url": "ftp://console"},
    {"base_url": "https://user:pass@console"},
    {"interval_s": 5},
    {"top_n": 500},
    {"timeout_s": 0},
])
def test_config_refuses_unsafe_values(tmp_path, overrides):
    with pytest.raises(ValueError):
        make_config(tmp_path, **overrides)


def test_config_requires_an_api_key_file(tmp_path):
    key_file = tmp_path / "key"
    key_file.write_text("hub-key-value", encoding="utf-8")
    key_file.chmod(0o600)
    path = tmp_path / "unifi.toml"
    path.write_text(
        f'[sensor]\nname="unifi-1"\nhub_url="http://127.0.0.1:8421"\n'
        f'key_file="{key_file}"\nstate_dir="{tmp_path / "state"}"\n'
        '[unifi]\nbase_url="https://192.168.1.1"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="api_key_file"):
        cfgmod.load(path)


class StubOpener:
    def __init__(self):
        self.requests = []

    def __call__(self, request, **kwargs):
        self.requests.append(request)
        path = request.full_url.split("/integration/v1", 1)[1].split("?", 1)[0]
        if path == "/sites":
            return Response(fixture("sites.json"))
        if path.endswith("/devices"):
            return Response(fixture("devices.json"))
        if path.endswith("/clients"):
            return Response(fixture("clients.json"))
        raise AssertionError(f"unexpected URL {path}")


def test_adapter_reads_the_local_network_api_without_leaking_the_key(tmp_path):
    cfg = make_config(tmp_path)
    opener = StubOpener()
    api = NetworkAPI(cfg, opener=opener)
    assert api.site_id() == "site-1"
    assert len(api.devices("site-1")) == 2
    assert len(api.clients("site-1")) == 2
    paths = [request.full_url.split("/integration/v1", 1)[1] for request in opener.requests]
    assert paths[0].startswith("/sites?offset=0&limit=200")
    assert paths[1].startswith("/sites/site-1/devices")
    for request in opener.requests:
        headers = {key.lower(): value for key, value in request.header_items()}
        assert headers["x-api-key"] == "device-key-value"
        assert "authorization" not in headers


def test_adapter_reports_an_http_error_without_the_body(tmp_path):
    cfg = make_config(tmp_path)

    def opener(request, **kwargs):
        raise __import__("urllib.error", fromlist=["HTTPError"]).HTTPError(
            request.full_url, 403, "forbidden", {}, None)

    with pytest.raises(APIError, match="HTTP 403"):
        NetworkAPI(cfg, opener=opener).sites()


def test_device_events_are_change_driven_and_removals_emit_net_device():
    devices = fixture("devices.json")["data"]
    events, state = parse.device_events("unifi-1", devices, {})
    assert len(events) == 2
    assert all(event["kind"] == "net.device" for event in events)
    assert set(events[0]) == ENVELOPE
    changed = [dict(device) for device in devices]
    changed[0]["firmwareVersion"] = "4.2.9"
    events, state = parse.device_events("unifi-1", changed, state)
    assert len(events) == 1 and events[0]["target"] == "UDM Pro"
    events, _ = parse.device_events("unifi-1", changed[:1], state)
    assert len(events) == 1
    assert events[0]["data"]["dim"]["state"] == "gone"
    assert events[0]["target"] == "Switch"


def test_client_events_keep_the_hostname_out_of_summary_and_target():
    events, state = parse.client_events("unifi-1", fixture("clients.json")["data"], {})
    assert len(events) == 2
    hostile = [event for event in events if event["target"] == "192.168.1.21"][0]
    assert "<script>" not in hostile["summary"]
    assert hostile["data"]["raw_hostname"] == "<script>alert(1)</script>"
    assert set(hostile) == ENVELOPE
    again, _ = parse.client_events("unifi-1", fixture("clients.json")["data"], state)
    assert again == []


def test_health_events_are_bounded_samples():
    events = parse.health_events("unifi-1", fixture("health.json"))
    assert len(events) == 1
    data = events[0]["data"]
    assert events[0]["kind"] == "net.health"
    assert events[0]["target"] == "UDM Pro"
    assert data["latency_ms"] == 12.4 and data["loss_pct"] == 0.2
    assert "raw_" not in json.dumps(data)


def test_flows_fold_per_client_and_classify_ai_egress():
    flows = fixture("flows.json")["data"]
    events = parse.flow_events("unifi-1", flows, top_n=20)
    flow = [event for event in events if event["kind"] == "net.flow.rollup"]
    openai = [event for event in flow
              if event["data"]["dim"]["dest"] == "api.openai.com"][0]
    assert openai["target"] == "192.168.1.20"
    assert openai["data"]["count"] == 3
    assert openai["data"]["bytes_in"] == 13500
    assert openai["data"]["first_seen"] == "2026-12-12T14:36:40Z"
    ai = [event["data"]["dim"]["dest"] for event in events if event["kind"] == "ai.egress"]
    assert ai == ["api.openai.com", "api.anthropic.com"]
    assert "example.org" not in ai


def test_flows_cap_destinations_with_one_other_row_per_client():
    rows = [{"client": "192.168.1.20", "dest": f"dest{i}", "bytes_in": (i + 1) * 10}
            for i in range(5)]
    events = parse.flow_events("unifi-1", rows, top_n=2)
    assert [event["data"]["dim"]["bucket"] for event in events] == ["top", "top", "other"]
    other = events[-1]
    assert other["data"]["dim"]["dest"] == "other"
    assert other["data"]["bytes_in"] == 10 + 20 + 30
    assert other["data"]["count"] == 3


def test_threat_events_put_signature_text_in_dim_only():
    events = parse.threat_events("unifi-1", fixture("threats.json"))
    assert len(events) == 1
    event = events[0]
    assert event["kind"] == "net.alert" and event["severity"] == "low"
    assert event["target"] == "192.168.1.50"
    assert event["data"]["dim"]["signature"] == "ET MALWARE Possible C2"
    assert "ET MALWARE" not in event["summary"]


def test_unknown_kinds_are_refused():
    with pytest.raises(ValueError, match="not an unifi kind"):
        parse.build("unifi-1", "scan.run", "x", "x", {})


class FakeAPI:
    def site_id(self):
        return "site-1"

    def devices(self, site_id):
        return fixture("devices.json")["data"]

    def clients(self, site_id):
        return fixture("clients.json")["data"]


def test_collect_queues_events_and_saves_state(tmp_path):
    from photophore_unifi.__main__ import collect

    cfg = make_config(tmp_path)
    outbox = Outbox(cfg.state_dir)
    result = collect(cfg, outbox, api=FakeAPI())
    assert result["kinds"] == {"net.device": 2, "net.client": 2, "sensor.health": 1}
    assert outbox.size() == 5
    assert (cfg.state_dir / "unifi-state.json").exists()
    again = collect(cfg, outbox, api=FakeAPI())
    assert again["kinds"] == {"sensor.health": 1}
    raw = (cfg.state_dir / "unifi-sensor.db").read_bytes()
    assert b"device-key-value" not in raw
    assert b"hub-key-value" not in raw


def test_outbox_push_signs_with_the_sdk(tmp_path):
    from photophore_sdk import signing

    cfg = make_config(tmp_path)
    outbox = Outbox(cfg.state_dir)
    outbox.enqueue(parse.build("unifi-1", "sensor.health", "unifi-1", "sensor health", {}))
    seen = {}

    def sender(url, body, headers):
        seen.update(url=url, body=body, headers=headers)
        assert signing.sign(cfg.key, int(headers["X-Photophore-Ts"]),
                            headers["X-Photophore-Nonce"], body) == headers["X-Photophore-Sig"]
        return 200, {"accepted": 1, "duplicates": 0, "rejected": []}

    assert push(cfg, outbox, sender=sender) == 1
    assert seen["url"] == "http://127.0.0.1:8421/ingest/v1/events"
    assert seen["headers"]["X-Photophore-Sensor"] == "unifi-1"
    assert outbox.size() == 0


def test_collect_sends_port_forwards_from_the_export(tmp_path):
    from photophore_unifi.__main__ import collect

    make_config(tmp_path)
    path = tmp_path / "unifi.toml"
    path.write_text(path.read_text(encoding="utf-8")
                    + f'\n[exports]\nport_forwards_file = "{FIXTURES / "portforward.json"}"\n', encoding="utf-8")
    cfg = cfgmod.load(path)
    outbox = Outbox(cfg.state_dir)
    assert collect(cfg, outbox, api=FakeAPI())["kinds"]["net.portforward"] == 2
    # Unchanged forwards are not sent again until the daily refresh.
    assert "net.portforward" not in collect(cfg, outbox, api=FakeAPI())["kinds"]
