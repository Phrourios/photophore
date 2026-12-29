"""Versioned connector contract shared by the SDK and its tests.

These values match the hub's ingest app. A connector can copy the SDK
without importing the hub, so the two sides need an explicit, tested
contract. A breaking change gets a new number; additive changes do not.
"""
import re

EVENTS_VERSION = 1
INGEST_VERSION = 1
MANIFEST_VERSION = 1

# An out-of-process connector registers as an `ext` sensor and may send only
# these kinds. The hub gate is in app/platform_store.py.
EXT_EVENTS = ("ext.finding", "ext.clear", "sensor.health")

# First-party integrations run inside the hub and may send these kinds.
INTEGRATION_EVENTS = ("integ.sync", "vuln.match", "vuln.clear", "vuln.validated", "asset.unlisted",
                      "asset.down", "hv.inventory", "hv.version", "hv.posture", "hv.change", "hv.auth", "hv.task",
                      "git.workflow", "git.repo", "git.commit", "git.bot")

# Telemetry lane (additive). Out-of-process first-class sensors send
# pre-aggregated rollups and change-driven inventory. The hub gate is
# TELEMETRY_EVENT_KINDS / KINDS_BY_SENSOR in app/platform_store.py.
TELEMETRY_EVENTS = (
    "net.flow.rollup", "net.dns.rollup", "web.category.rollup", "net.health",
    "net.device", "net.client", "net.alert", "ai.egress",
)
TELEMETRY_KINDS_BY_SENSOR = {
    "unifi": ("net.flow.rollup", "net.health", "net.device", "net.client",
              "net.alert", "ai.egress", "sensor.health", "net.portforward"),
    "opnsense": ("net.flow.rollup", "net.dns.rollup", "web.category.rollup",
                 "net.health", "net.device", "net.alert", "ai.egress", "sensor.health",
                 "net.portforward"),
    "dnswatch": ("net.dns.rollup", "web.category.rollup", "sensor.health"),
}
TELEMETRY_SENSORS = tuple(TELEMETRY_KINDS_BY_SENSOR)

# Fleet lane (additive, 2026-12-14). A node joins with a one-time token
# (POST /ingest/v1/join) and, once approved, sends heartbeats. The hub gate
# is FLEET_EVENT_KINDS / KINDS_BY_SENSOR["node"] in app/platform_store.py.
FLEET_EVENTS = ("node.heartbeat",)
FLEET_KINDS_BY_SENSOR = {"node": ("node.heartbeat", "sensor.health")}

# Exposure lane (additive, 2026-12-15). A gateway sensor (unifi, opnsense)
# reports each WAN port forward as state, on change and once a day. The hub
# gate is EXPOSURE_EVENT_KINDS in app/platform_store.py.
EXPOSURE_EVENTS = ("net.portforward",)
PORTFORWARD_SCHEMA = "photophore.net.portforward/1"

# AI activity lane (additive, 2026-12-21). An optional sensor on a model host
# reports who called a local model and what a load displaced. The hub gate is
# AI_ACTIVITY_EVENT_KINDS / KINDS_BY_SENSOR in app/platform_store.py.
AI_ACTIVITY_EVENTS = ("ai.request", "ai.model_event", "ai.request.rollup")
AI_ACTIVITY_KINDS_BY_SENSOR = {"ai-activity": AI_ACTIVITY_EVENTS + ("sensor.health",)}

# Model integrity lane (additive, 2026-12-29). The core host sensor sends
# hashes and header metadata only. The hub gate is MODEL_EVENT_KINDS and
# KINDS_BY_SENSOR["host"] in app/platform_store.py.
MODEL_EVENTS = ("model.artifact",)
MODEL_KINDS_BY_SENSOR = {"host": MODEL_EVENTS}

# Limits copied from app/platform_store.py. Tests assert parity.
MAX_BODY_BYTES = 1024 * 1024
MAX_BATCH = 500
MAX_TARGET = 256
MAX_SUMMARY = 512
MAX_DATA_BYTES = 64 * 1024
MAX_RAW_FIELD = 4096

OUT_OF_PROCESS_API = "ingest.v1"
IN_PROCESS_API = "integration.v1"

_VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_RANGE_TOKEN_RE = re.compile(r"^(>=|<=|>|<|==)\s*(\d+\.\d+\.\d+)$")


def parse_version(value: str) -> tuple[int, int, int] | None:
    """Return a semantic version as a tuple, or None when malformed."""
    if not isinstance(value, str):
        return None
    match = _VERSION_RE.fullmatch(value)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def valid_range(value: str) -> bool:
    """Return True for a simple range such as ``>=0.1.0 <0.4.0``."""
    if not isinstance(value, str) or not value.strip():
        return False
    tokens = value.split()
    if not tokens:
        return False
    for token in tokens:
        match = _RANGE_TOKEN_RE.fullmatch(token)
        if not match or parse_version(match.group(2)) is None:
            return False
    return True


def satisfies(version: str, spec: str) -> bool:
    """Return True when ``version`` is inside the simple range ``spec``."""
    current = parse_version(version)
    if current is None or not valid_range(spec):
        return False
    for token in spec.split():
        match = _RANGE_TOKEN_RE.fullmatch(token)
        if not match:
            return False
        operator, wanted_text = match.groups()
        wanted = parse_version(wanted_text)
        if operator == ">=" and not current >= wanted:
            return False
        if operator == "<=" and not current <= wanted:
            return False
        if operator == ">" and not current > wanted:
            return False
        if operator == "<" and not current < wanted:
            return False
        if operator == "==" and current != wanted:
            return False
    return True
