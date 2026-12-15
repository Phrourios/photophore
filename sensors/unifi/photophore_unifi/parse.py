"""Pure parsers from UniFi data to Photophore telemetry events.

No network and no clock: callers pass payloads and a timestamp, so every
function is deterministic and testable offline. Events use the frozen
nine-key envelope and the `unifi` kind gate from the SDK contract.

Device-controlled text (a client hostname, an alert signature) goes in a
`raw_*` field or a bounded `dim` value, never in `summary`.
"""
import json
import sys
import uuid
from pathlib import Path

try:
    from photophore_sdk import contract, now_iso
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import contract, now_iso

SENSOR_KIND = "unifi"
ALLOWED_KINDS = frozenset(contract.TELEMETRY_KINDS_BY_SENSOR[SENSOR_KIND])
WINDOW_S = 3600
MAX_TARGET = 256
MAX_SUMMARY = 512
MAX_RAW = 4096
_CN = dict.fromkeys(range(0x20))

# Curated external AI endpoints. A destination matches when it equals the
# suffix or ends with "." + suffix. Bounded on purpose: no dynamic feed.
AI_DESTINATIONS = (
    "openai.com", "api.anthropic.com", "anthropic.com",
    "generativelanguage.googleapis.com", "huggingface.co",
    "api-inference.huggingface.co", "api.groq.com",
    "mistral.ai", "api.mistral.ai", "api.cohere.ai",
    "api.together.xyz", "openrouter.ai", "api.x.ai",
    "api.perplexity.ai",
)


def _text(value, limit: int) -> str:
    return str(value if value is not None else "").translate(_CN).strip()[:limit]


def _raw(value) -> str:
    return _text(value, MAX_RAW)


def build(sensor: str, kind: str, target: str, summary: str, data: dict,
          severity: str = "info") -> dict:
    """One envelope event. Raises ValueError for a kind this sensor cannot send."""
    if kind not in ALLOWED_KINDS:
        raise ValueError(f"{kind} is not an unifi kind")
    return {
        "v": 1,
        "sensor_id": sensor,
        "event_id": str(uuid.uuid4()),
        "ts": now_iso(),
        "kind": kind,
        "severity": severity,
        "target": _text(target, MAX_TARGET),
        "summary": _text(summary, MAX_SUMMARY),
        "data": data,
    }


def _signature(device: dict) -> str:
    return "|".join(_text(device.get(field), 64) for field in
                    ("name", "model", "state", "firmwareVersion", "ipAddress"))


def _client_signature(client: dict) -> str:
    return "|".join(_text(client.get(field), 64) for field in
                    ("name", "ipAddress", "mac", "type", "uplinkDeviceId"))


def device_events(sensor: str, devices: list, previous: dict) -> tuple[list[dict], dict]:
    """net.device on first sight or change; state 'gone' on a clean removal."""
    events, state = [], {}
    for device in devices:
        if not isinstance(device, dict):
            continue
        key = _text(device.get("id") or device.get("mac"), 128)
        if not key:
            continue
        target = _text(device.get("name") or device.get("mac") or key, MAX_TARGET)
        sig = _signature(device)
        state[key] = {"sig": sig, "target": target, "mac": _text(device.get("mac"), 64)}
        if previous.get(key, {}).get("sig") == sig:
            continue
        events.append(build(sensor, "net.device", target, "device seen", {
            "schema": "photophore.net.device/1",
            "window": {"seconds": WINDOW_S},
            "dim": {
                "id": key, "state": _text(device.get("state"), 64),
                "model": _text(device.get("model"), 128),
                "firmware": _text(device.get("firmwareVersion"), 128),
                "mac": _text(device.get("mac"), 64),
            },
            "provenance": {"source": "unifi-network-api", "method": "devices"},
        }))
    for key, prev in previous.items():
        if key in state or not isinstance(prev, dict):
            continue
        events.append(build(sensor, "net.device", prev.get("target", key), "device gone", {
            "schema": "photophore.net.device/1",
            "window": {"seconds": WINDOW_S},
            "dim": {"id": key, "state": "gone", "mac": prev.get("mac", "")},
            "provenance": {"source": "unifi-network-api", "method": "devices"},
        }))
    return events, state


def client_events(sensor: str, clients: list, previous: dict) -> tuple[list[dict], dict]:
    """net.client on first sight or change. Hostname is raw text only."""
    events, state = [], {}
    for client in clients:
        if not isinstance(client, dict):
            continue
        key = _text(client.get("id") or client.get("mac") or client.get("ipAddress"), 128)
        if not key:
            continue
        target = _text(client.get("ipAddress") or client.get("mac") or key, MAX_TARGET)
        sig = _client_signature(client)
        state[key] = {"sig": sig, "target": target}
        if previous.get(key, {}).get("sig") == sig:
            continue
        data = {
            "schema": "photophore.net.client/1",
            "window": {"seconds": WINDOW_S},
            "dim": {
                "vendor": _text(client.get("vendor"), 128),
                "ap": _text(client.get("uplinkDeviceId"), 128),
                "signal": _text(client.get("signal"), 32),
                "type": _text(client.get("type"), 32),
            },
            "raw_hostname": _raw(client.get("name")),
            "provenance": {"source": "unifi-network-api", "method": "clients"},
        }
        events.append(build(sensor, "net.client", target, "client seen", data))
    for key, prev in previous.items():
        if key in state or not isinstance(prev, dict):
            continue
        events.append(build(sensor, "net.client", prev.get("target", key), "client gone", {
            "schema": "photophore.net.client/1",
            "window": {"seconds": WINDOW_S},
            "dim": {"state": "gone"},
            "provenance": {"source": "unifi-network-api", "method": "clients"},
        }))
    return events, state


def health_events(sensor: str, payload, ts: str | None = None) -> list[dict]:
    """net.health from a local health export. Accepts one object or a list."""
    items = payload if isinstance(payload, list) else [payload]
    events = []
    for item in items:
        if not isinstance(item, dict):
            continue
        wan = item.get("wan") if isinstance(item.get("wan"), dict) else item
        device = _text(item.get("device") or "wan", MAX_TARGET)
        data = {
            "schema": "photophore.net.health/1",
            "window": {"seconds": WINDOW_S},
            "dim": {"scope": "wan"},
            "count": 1,
            "provenance": {"source": "unifi-export", "method": "health"},
        }
        for key in ("latency_ms", "loss_pct", "uptime_pct"):
            try:
                data[key] = round(float(wan[key]), 3)
            except (KeyError, TypeError, ValueError):
                continue
        event = build(sensor, "net.health", device, "wan health", data)
        if ts:
            event["ts"] = ts
        events.append(event)
    return events


def is_ai_destination(dest: str) -> bool:
    name = _text(dest, MAX_TARGET).lower().rstrip(".")
    return bool(name) and any(name == suffix or name.endswith("." + suffix)
                              for suffix in AI_DESTINATIONS)


def flow_events(sensor: str, rows: list, top_n: int = 20) -> list[dict]:
    """net.flow.rollup and ai.egress from a normalised flow export.

    Rows are grouped by (client, dest) for the window, capped to `top_n` per
    client, with the rest summed into one `other` row. The hub applies the
    same cap again, so a noisy client cannot grow either store.
    """
    grouped: dict[tuple, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        client = _text(row.get("client"), MAX_TARGET)
        dest = _text(row.get("dest"), MAX_TARGET)
        if not client:
            continue
        key = (client, dest)
        acc = grouped.setdefault(key, {"client": client, "dest": dest, "count": 0,
                                       "bytes_in": 0, "bytes_out": 0,
                                       "first_seen": None, "last_seen": None})
        acc["count"] += max(0, int(row.get("count", 1) or 1))
        acc["bytes_in"] += max(0, int(row.get("bytes_in", 0) or 0))
        acc["bytes_out"] += max(0, int(row.get("bytes_out", 0) or 0))
        for field, keep in (("first_seen", min), ("last_seen", max)):
            value = _text(row.get(field), 40) or None
            if value and (acc[field] is None or keep(acc[field], value) != acc[field]):
                acc[field] = value
    by_client: dict[str, list] = {}
    for row in grouped.values():
        by_client.setdefault(row["client"], []).append(row)
    events = []
    for client, group in sorted(by_client.items()):
        group.sort(key=lambda r: (r["bytes_in"] + r["bytes_out"], r["count"]), reverse=True)
        kept, rest = group[:max(1, int(top_n))], group[max(1, int(top_n)):]
        if rest:
            kept.append({
                "client": client, "dest": "other", "bucket": "other",
                "count": sum(r["count"] for r in rest),
                "bytes_in": sum(r["bytes_in"] for r in rest),
                "bytes_out": sum(r["bytes_out"] for r in rest),
                "first_seen": min((r["first_seen"] for r in rest if r["first_seen"]), default=None),
                "last_seen": max((r["last_seen"] for r in rest if r["last_seen"]), default=None),
            })
        for row in kept:
            bucket = row.get("bucket", "top")
            for kind in ("net.flow.rollup",) + (("ai.egress",) if is_ai_destination(row["dest"]) else ()):
                data = {
                    "schema": f"photophore.{kind}/1",
                    "window": {"seconds": WINDOW_S},
                    "dim": {"client": client, "dest": row["dest"], "bucket": bucket},
                    "count": row["count"],
                    "bytes_in": row["bytes_in"],
                    "bytes_out": row["bytes_out"],
                    "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"],
                    "provenance": {"source": "unifi-export", "method": "flows"},
                }
                events.append(build(sensor, kind, client, "top destination", data))
    return events


def threat_events(sensor: str, payload) -> list[dict]:
    """net.alert from a local threat export. Signature text stays in dim."""
    rows = payload.get("data") if isinstance(payload, dict) else payload
    events = []
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        src = _text(row.get("src") or "unifi", MAX_TARGET)
        events.append(build(sensor, "net.alert", src, "device alert", {
            "schema": "photophore.net.alert/1",
            "window": {"seconds": WINDOW_S},
            "dim": {
                "action": _text(row.get("action"), 64),
                "signature": _text(row.get("signature"), 128),
                "category": _text(row.get("category"), 64),
                "src": src,
                "dest": _text(row.get("dest"), MAX_TARGET),
            },
            "provenance": {"source": "unifi-export", "method": "threats"},
        }, severity="low"))
    return events


PORTFORWARD_REFRESH_S = 72000  # re-send unchanged forwards after 20 hours: hub retention can be 1 day
_PROTOCOLS = {"tcp": "tcp", "udp": "udp", "tcp_udp": "tcp_udp", "tcp/udp": "tcp_udp", "both": "tcp_udp",
              "any": "tcp_udp", "all": "tcp_udp"}


def _forward(row: dict) -> dict | None:
    """One forward in the hub's shape, from a classic API row or a plain row.

    Classic `rest/portforward` rows carry `dst_port` (WAN), `fwd` (LAN address),
    `fwd_port`, `proto` and `enabled`; plain rows carry `wan_port`, `lan_ip`,
    `lan_port`, `proto` and `enabled`. None when the row names no LAN target.
    """
    lan_ip = _text(row.get("lan_ip") or row.get("fwd"), 64)
    lan_port = _text(row.get("lan_port") or row.get("fwd_port"), 16)
    wan_port = _text(row.get("wan_port") or row.get("dst_port"), 32)
    if not lan_ip or not lan_port.isdigit() or not 0 < int(lan_port) < 65536:
        return None  # a port range forward is not mapped to one service yet
    proto = _PROTOCOLS.get(_text(row.get("proto") or "tcp_udp", 16).lower())
    if proto is None:
        return None
    enabled = row.get("enabled", True)
    return {"lan_ip": lan_ip, "lan_port": int(lan_port), "wan_port": wan_port, "proto": proto,
            "enabled": enabled is not False and str(enabled).lower() != "false",
            "name": _text(row.get("name"), 120)}


def portforward_events(sensor: str, payload, previous: dict, now: float) -> tuple[list[dict], dict]:
    """net.portforward on first sight, on change, once every PORTFORWARD_REFRESH_S,
    and with state 'gone' when a forward disappears from the export.

    `payload` is a list of rows or {"data": [...]} (the classic API answer).
    `now` is a Unix time, passed in so the function stays pure.
    """
    rows = payload.get("data", []) if isinstance(payload, dict) else payload
    events, state = [], {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        fwd = _forward(row)
        if fwd is None:
            continue
        target = f"wan:{fwd['proto']}/{fwd['wan_port'] or fwd['lan_port']}->{fwd['lan_ip']}:{fwd['lan_port']}"
        sig = json.dumps(fwd, sort_keys=True)
        prev = previous.get(target, {}) if isinstance(previous.get(target), dict) else {}
        sent = prev.get("sent") if prev.get("sig") == sig else None
        if isinstance(sent, (int, float)) and now - sent < PORTFORWARD_REFRESH_S:
            state[target] = {"sig": sig, "sent": sent, "dim": fwd}
            continue
        state[target] = {"sig": sig, "sent": now, "dim": fwd}
        events.append(build(sensor, "net.portforward", target,
                            "port forward" if fwd["enabled"] else "port forward (disabled)", {
                                "schema": contract.PORTFORWARD_SCHEMA,
                                "dim": fwd,
                                "provenance": {"source": "unifi-export", "method": "portforward"},
                            }))
    for target, prev in previous.items():
        if target in state or not isinstance(prev, dict):
            continue
        dim = dict(prev.get("dim") or {})
        dim["state"] = "gone"
        events.append(build(sensor, "net.portforward", target, "port forward gone", {
            "schema": contract.PORTFORWARD_SCHEMA,
            "dim": dim,
            "provenance": {"source": "unifi-export", "method": "portforward"},
        }))
    return events, state
