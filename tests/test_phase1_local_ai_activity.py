"""Phase 1 draft tests for local AI activity fixtures and schema.

Fixtures and schema live under tests/fixtures/phase1/local-ai-activity/.
This test uses only the standard library and pytest. It checks the fixture
shape and privacy rules without importing or changing app code.
"""
import copy
import json
import re
import uuid
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "phase1" / "local-ai-activity"
EVENT_KEYS = {"v", "sensor_id", "event_id", "ts", "kind", "severity", "target", "summary", "data"}
EVENT_KINDS = ("ai.request", "ai.model_event", "ai.request.rollup")
DATA_DEFS = {
    "ai.request": "request_data",
    "ai.model_event": "model_event_data",
    "ai.request.rollup": "rollup_data",
}
ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
ROLLUP_DIM_KEYS = {"service_id", "origin_key", "operation", "model", "status_class", "bucket"}
ROLLUP_FORBIDDEN_KEYS = {
    "src_port", "source_port", "pid", "session_id", "trace_id", "query", "client_port",
}


def load_json(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


class SchemaError(Exception):
    pass


def _resolve(ref, root):
    if not ref.startswith("#/"):
        raise SchemaError(f"unsupported ref {ref}")
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def validate_schema(value, schema, root, path="$"):
    """Minimal draft 2020-12 validator for the keywords this draft uses."""
    if "$ref" in schema:
        return validate_schema(value, _resolve(schema["$ref"], root), root, path)
    if "anyOf" in schema:
        errors = []
        for sub in schema["anyOf"]:
            try:
                validate_schema(value, sub, root, path)
                return
            except SchemaError as exc:
                errors.append(str(exc))
        raise SchemaError(f"{path}: does not match any allowed type ({errors[0]})")
    if "const" in schema and value != schema["const"]:
        raise SchemaError(f"{path}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        raise SchemaError(f"{path}: not in allowed values {schema['enum']}")
    if "type" in schema:
        expected = schema["type"]
        ok = {
            "object": isinstance(value, dict),
            "array": isinstance(value, list),
            "string": isinstance(value, str),
            "boolean": isinstance(value, bool),
            "null": value is None,
            "integer": isinstance(value, int) and not isinstance(value, bool),
        }.get(expected)
        if ok is None:
            raise SchemaError(f"unsupported type {expected}")
        if not ok:
            raise SchemaError(f"{path}: expected {expected}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise SchemaError(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise SchemaError(f"{path}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            raise SchemaError(f"{path}: does not match pattern {schema['pattern']}")
    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise SchemaError(f"{path}: below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise SchemaError(f"{path}: above maximum {schema['maximum']}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise SchemaError(f"{path}: more than {schema['maxItems']} items")
        if "items" in schema:
            for index, item in enumerate(value):
                validate_schema(item, schema["items"], root, f"{path}[{index}]")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                raise SchemaError(f"{path}: missing required property: {key}")
        props = schema.get("properties", {})
        for key, item in value.items():
            if key in props:
                validate_schema(item, props[key], root, f"{path}.{key}")
            elif schema.get("additionalProperties") is False:
                raise SchemaError(f"{path}: unexpected property: {key}")


def find_forbidden_keys(value, forbidden, path="$"):
    hits = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key in forbidden:
                hits.append((f"{path}.{key}", key))
            hits.extend(find_forbidden_keys(item, forbidden, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(find_forbidden_keys(item, forbidden, f"{path}[{index}]"))
    return hits


def validate_envelope(event):
    assert set(event) == EVENT_KEYS, f"envelope keys differ: {sorted(event)}"
    assert event["v"] == 1
    assert isinstance(event["sensor_id"], str) and event["sensor_id"]
    uuid.UUID(str(event["event_id"]))
    assert ISO_UTC_RE.match(event["ts"]), event["ts"]
    assert event["kind"] in EVENT_KINDS
    assert event["severity"] == "info"
    for field, limit in (("target", 256), ("summary", 512)):
        value = event[field]
        assert isinstance(value, str) and 0 < len(value) <= limit
        assert not CTRL_RE.search(value)
    assert isinstance(event["data"], dict)
    encoded = canonical(event["data"])
    assert len(encoded.encode()) <= 64 * 1024
    return encoded


def validate_event_data(event, schema):
    def_name = DATA_DEFS[event["kind"]]
    validate_schema(event["data"], schema["$defs"][def_name], schema, "$.data")
    forbidden = schema["x-forbiddenKeys"]
    hits = find_forbidden_keys(event["data"], forbidden)
    assert not hits, f"forbidden content fields: {hits}"
    return def_name


def apply_ops(event, ops):
    result = copy.deepcopy(event)
    for op in ops:
        parts = op["path"].split(".")
        node = result
        for part in parts[:-1]:
            node = node[part]
        last = parts[-1]
        if op["op"] == "set":
            node[last] = copy.deepcopy(op["value"])
        elif op["op"] == "delete":
            del node[last]
        else:
            raise AssertionError(f"unknown op {op['op']}")
    return result


@pytest.fixture(scope="module")
def schema():
    return load_json("schema.json")


@pytest.fixture(scope="module")
def timeline():
    return load_json("timeline.json")


def events_by_name(timeline):
    return {entry["name"]: entry["event"] for entry in timeline["events"]}


def test_schema_draft_has_definitions(schema):
    assert schema["$schema"].startswith("https://json-schema.org/draft/2020-12/schema")
    for name in DATA_DEFS.values():
        assert name in schema["$defs"]
    assert "prompt" in schema["x-forbiddenKeys"]
    assert "body" in schema["x-forbiddenKeys"]


def test_seeded_timeline_accepts_all_three_kinds(schema, timeline):
    seen = set()
    for entry in timeline["events"]:
        event = entry["event"]
        validate_envelope(event)
        def_name = validate_event_data(event, schema)
        seen.add(event["kind"])
        assert def_name == DATA_DEFS[event["kind"]]
    assert seen == set(EVENT_KINDS)


def test_origin_examples_validate_and_cap_size(schema):
    origins = load_json("origins.json")["origins"]
    assert {"strong_process", "probable_two_candidates", "remote_caller", "unattributed"} <= set(origins)
    for name, origin in origins.items():
        validate_schema(origin, schema["$defs"]["origin"], schema, f"$.origins.{name}")
        assert len(canonical(origin).encode()) <= 8 * 1024, name
        assert 0 <= origin["candidate_count"] <= 16


def test_rejects_missing_origin_confidence(schema, timeline):
    events = events_by_name(timeline)
    negatives = [c for c in load_json("negative.json")["cases"] if c["expect_field"] == "confidence"]
    assert len(negatives) == 2
    for case in negatives:
        broken = apply_ops(events[case["base"]], case["ops"])
        with pytest.raises(SchemaError) as exc:
            validate_event_data(broken, schema)
        assert case["expect_field"] in str(exc.value), (case["name"], str(exc.value))


def test_rejects_forbidden_content_fields(schema, timeline):
    events = events_by_name(timeline)
    cases = [c for c in load_json("negative.json")["cases"] if c.get("forbidden")]
    assert {c["expect_field"] for c in cases} >= {
        "prompt", "body", "arguments", "messages", "tool_result", "content",
    }
    forbidden = schema["x-forbiddenKeys"]
    for case in cases:
        broken = apply_ops(events[case["base"]], case["ops"])
        hits = find_forbidden_keys(broken["data"], forbidden)
        assert any(key == case["expect_field"] for _, key in hits), case["name"]
        with pytest.raises(SchemaError):
            validate_event_data(broken, schema)


def test_origin_correlation_window_and_dimensions_pass(schema, timeline):
    events = events_by_name(timeline)
    request = events["request.sample"]
    origin = request["data"]["origin"]
    assert origin["confidence"] == "strong"
    assert origin["key"].startswith("hmac-sha256:")
    assert origin["process"]["parent_chain"] and len(origin["process"]["parent_chain"]) <= 8
    assert origin["automation"]["class"] == "scheduled"

    correlation = request["data"]["correlation"]
    queued = events["model.queued"]
    started = events["model.load_started"]
    assert correlation["id"] == queued["data"]["trigger"]["correlation_id"]
    assert correlation["id"] == started["data"]["trigger"]["correlation_id"]
    assert correlation["caused_model_event"] == queued["event_id"]
    assert queued["data"]["trigger"]["request_event_id"] == request["event_id"]
    assert started["data"]["previous"]["model"] == "active-model"
    previous = started["data"]["previous"]
    assert previous["origin_key"].startswith("hmac-sha256:")
    assert previous["origin_key"] != origin["key"]
    assert previous["origin"]["key"] == previous["origin_key"]
    assert previous["origin"]["not_checked"] == ["previous_origin_truncated"]

    control = events["request.control.load"]
    assert control["data"]["correlation"]["id"] == events["model.swap_started"]["data"]["trigger"]["correlation_id"]
    assert control["data"]["correlation"]["id"] == events["model.swap_complete"]["data"]["trigger"]["correlation_id"]
    assert events["model.swap_started"]["data"]["op"] == "swap_started"
    assert events["model.swap_complete"]["data"]["op"] == "swap_complete"

    unattributed = events["model.unattributed_load"]["data"]
    assert unattributed["origin"]["confidence"] == "unattributed"
    assert unattributed["origin"]["kind"] == "unknown"
    assert unattributed["trigger"]["kind"] == "unknown"

    for name in ("rollup.top", "rollup.other"):
        data = events[name]["data"]
        assert set(data["dim"]) == ROLLUP_DIM_KEYS
        assert 60 <= data["window"]["seconds"] <= 86400
        assert data["window"]["seconds"] == 3600
        assert data["dim"]["service_id"] == "llama-swap-1"
        assert re.match(r"^[1-5]xx$", data["dim"]["status_class"])
        assert data["first_seen"] <= data["last_seen"]
    assert events["rollup.top"]["data"]["dim"]["origin_key"] == origin["key"]
    assert events["rollup.other"]["data"]["dim"]["bucket"] == "other"
    assert events["rollup.other"]["data"]["dim"]["origin_key"] == "other"


def test_rollups_carry_no_high_cardinality_fields(schema, timeline):
    events = events_by_name(timeline)
    rollups = [e for e in timeline["events"] if e["event"]["kind"] == "ai.request.rollup"]
    assert rollups
    for entry in rollups:
        data = entry["event"]["data"]
        hits = find_forbidden_keys(data, ROLLUP_FORBIDDEN_KEYS)
        assert not hits, (entry["name"], hits)
        text = canonical(data)
        assert "?" not in text, entry["name"]
        assert "src_port" not in text and "session-2f6a" not in text
    # Each forbidden rollup dimension is rejected through its own negative case.
    rollup_cases = [c for c in load_json("negative.json")["cases"] if c["base"].startswith("rollup.")]
    assert {c["expect_field"] for c in rollup_cases} == {"src_port", "pid", "session_id", "query"}
    for case in rollup_cases:
        broken = apply_ops(events[case["base"]], case["ops"])
        with pytest.raises(SchemaError):
            validate_event_data(broken, schema)
        assert find_forbidden_keys(broken["data"], ROLLUP_FORBIDDEN_KEYS)
    # Every rollup always fails schema validation if a forbidden dimension is added.
    base_rollup = events["rollup.top"]
    for key in ("src_port", "pid", "session_id", "query"):
        mutated = copy.deepcopy(base_rollup)
        mutated["data"]["dim"][key] = 1
        with pytest.raises(SchemaError):
            validate_event_data(mutated, schema)


def test_repeated_runs_are_deterministic(schema, timeline):
    def run_once():
        loaded_schema = load_json("schema.json")
        loaded_timeline = load_json("timeline.json")
        negatives = load_json("negative.json")
        outcomes = []
        digests = [canonical(loaded_timeline)]
        for entry in loaded_timeline["events"]:
            validate_envelope(entry["event"])
            validate_event_data(entry["event"], loaded_schema)
            outcomes.append(("ok", entry["name"]))
        events = events_by_name(loaded_timeline)
        for case in negatives["cases"]:
            broken = apply_ops(events[case["base"]], case["ops"])
            try:
                validate_event_data(broken, loaded_schema)
                outcomes.append(("accepted", case["name"]))
            except SchemaError as exc:
                outcomes.append(("rejected", case["name"], str(exc)))
        return digests, outcomes

    first = run_once()
    second = run_once()
    assert first == second
    assert all(item[0] == "rejected" for item in first[1] if item[0] != "ok")
    assert all(item[0] == "ok" for item in first[1][: len(timeline["events"])])
