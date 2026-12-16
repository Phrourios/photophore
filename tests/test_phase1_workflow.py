"""Phase 1 preparation item 1: seeded workflow fixture and schema draft.

Fixtures only. No event kind or validator here changes app behaviour.
"""
import copy
import json
from pathlib import Path

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "phase1"
WORKFLOW_PATH = FIXTURE_DIR / "workflow.json"
SCHEMA_PATH = FIXTURE_DIR / "workflow.schema.json"


def load_fixture():
    return json.loads(WORKFLOW_PATH.read_text(encoding="utf-8"))


def load_schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _walk_keys(value):
    """Yield every mapping key in a JSON value."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _walk_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_keys(child)


def validate_event(event, schema):
    """Return a list of errors. An empty list means the event is valid.

    Fails closed: a missing envelope key, kind, required field or nested
    required field is an error, and any forbidden field anywhere is an error.
    """
    errors = []
    if not isinstance(event, dict):
        return ["event is not an object"]
    envelope = set(schema["envelope_keys"])
    keys = set(event)
    if keys != envelope:
        missing = sorted(envelope - keys)
        extra = sorted(keys - envelope)
        if missing:
            errors.append("missing envelope keys: " + ",".join(missing))
        if extra:
            errors.append("unknown envelope keys: " + ",".join(extra))
    kind = event.get("kind")
    kinds = schema["kinds"]
    if kind not in kinds:
        errors.append("unknown kind: " + str(kind))
        return errors
    if event.get("v") != 1:
        errors.append("v must be 1")
    data = event.get("data")
    if not isinstance(data, dict):
        errors.append("data is not an object")
        return errors
    spec = kinds[kind]
    for field in spec.get("required", []):
        if field not in data:
            errors.append(f"{kind} missing required field: {field}")
    for field, allowed in spec.get("enums", {}).items():
        if field in data and data[field] not in allowed:
            errors.append(f"{kind} field {field} has invalid value: {data[field]}")
    for parent, fields in spec.get("nested_required", {}).items():
        if parent not in data:
            continue
        nested = data[parent]
        if not isinstance(nested, dict):
            errors.append(f"{kind} field {parent} is not an object")
            continue
        for field in fields:
            if field not in nested:
                errors.append(f"{kind} {parent} missing required field: {field}")
    forbidden = set(schema["forbidden_fields"])
    found = sorted({k for k in _walk_keys(event) if k in forbidden})
    if found:
        errors.append("forbidden fields present: " + ",".join(found))
    return errors


def canonical(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"))


def validate_workflow(fixture, schema):
    errors = []
    workflow = fixture.get("workflow")
    if not isinstance(workflow, dict):
        return ["workflow is not an object"]
    if workflow.get("steps") != schema["workflow_steps"]:
        errors.append("workflow steps differ from schema")
    selection = workflow.get("model_selection")
    if not isinstance(selection, dict):
        return errors + ["model_selection is not an object"]
    for field in schema["selection_required"]:
        if field not in selection:
            errors.append(f"model_selection missing required field: {field}")
        elif not isinstance(selection[field], str) or not selection[field]:
            errors.append(f"model_selection field {field} is empty")
    forbidden = set(schema["forbidden_fields"])
    found = sorted({k for k in _walk_keys(workflow) if k in forbidden})
    if found:
        errors.append("forbidden fields present: " + ",".join(found))
    return errors


def test_fixture_validates_against_schema():
    fixture = load_fixture()
    schema = load_schema()
    events = fixture["events"]
    assert events, "fixture has no events"
    assert validate_workflow(fixture, schema) == []
    for event in events:
        assert validate_event(event, schema) == [], event.get("kind")


def test_ordered_chain_covers_phase1_steps():
    fixture = load_fixture()
    schema = load_schema()
    workflow = fixture["workflow"]
    events = fixture["events"]
    assert workflow["steps"] == schema["workflow_steps"]
    assert [e["kind"] for e in events] == schema["chain"]
    assert schema["chain"] == [
        "agent.session",
        "agent.mcp_server",
        "agent.tool_call",
    ]
    timestamps = [e["ts"] for e in events]
    assert timestamps == sorted(timestamps)

    selection = workflow["model_selection"]
    for field in schema["selection_required"]:
        assert field in selection, field
    session, server, call = events
    assert selection["agent_id"] == session["data"]["agent_id"]
    assert selection["session_id"] == session["data"]["session_id"]
    assert selection["session_id"] == call["data"]["session_id"]
    assert selection["model_id"] == session["data"]["model_id"]
    assert session["data"]["model_id"] == call["data"]["model_id"]
    assert selection["model_digest"] == session["data"]["model_digest"]
    assert call["data"]["authorization_result"] == "allowed"
    assert call["data"]["network_identity"]["domain"] == "api.fixture.example.test"
    assert call["data"]["network_identity"]["port"] == 443
    assert server["data"]["server_name"] == call["data"]["tool_server"]


def test_schema_requires_critical_fields():
    schema = load_schema()
    critical = {
        "agent.session": ["agent_id", "session_id", "model_id", "model_digest"],
        "agent.tool_call": [
            "session_id", "call_id", "tool_name", "authorization_result",
            "execution_result", "network_identity",
        ],
        "agent.mcp_server": ["server_name", "definition_hash", "tools_list_hash"],
    }
    for kind, fields in critical.items():
        required = set(schema["kinds"][kind]["required"])
        assert set(fields) <= required, kind
    assert set(["agent_id", "session_id", "model_id", "model_digest",
                "selection_source", "selected_at"]) <= set(schema["selection_required"])
    for vessel in ("prompt", "arguments", "result", "content", "credential"):
        assert vessel in schema["forbidden_fields"]


def test_validator_fails_closed_on_missing_required_field():
    fixture = load_fixture()
    schema = load_schema()
    for index, event in enumerate(fixture["events"]):
        kind = event["kind"]
        for field in schema["kinds"][kind]["required"]:
            broken = copy.deepcopy(fixture)
            del broken["events"][index]["data"][field]
            errors = validate_event(broken["events"][index], schema)
            assert errors, f"{kind} accepted without {field}"
            assert any(field in err for err in errors), (kind, field, errors)
    # Nested required field fails closed too.
    broken = copy.deepcopy(fixture)
    del broken["events"][2]["data"]["network_identity"]["domain"]
    errors = validate_event(broken["events"][2], schema)
    assert errors and any("domain" in err for err in errors)
    # Missing envelope key fails closed.
    broken = copy.deepcopy(fixture)
    del broken["events"][0]["event_id"]
    assert validate_event(broken["events"][0], schema)
    # Missing model selection field fails closed too.
    for field in schema["selection_required"]:
        broken = copy.deepcopy(fixture)
        del broken["workflow"]["model_selection"][field]
        errors = validate_workflow(broken, schema)
        assert errors and any(field in err for err in errors), field


def test_prompt_argument_and_result_fields_are_rejected():
    fixture = load_fixture()
    schema = load_schema()
    rejected = [
        ("prompt", "synthetic prompt text"),
        ("arguments", {"path": "/tmp/fixture"}),
        ("result", "synthetic tool result"),
        ("tool_arguments", ["x"]),
        ("file_content", "synthetic file"),
        ("credential", "synthetic-token"),
    ]
    for field, value in rejected:
        assert field in schema["forbidden_fields"]
        event = copy.deepcopy(fixture["events"][2])
        event["data"][field] = value
        errors = validate_event(event, schema)
        assert errors and any(field in err for err in errors), field
        # Nested placement is rejected as well.
        event = copy.deepcopy(fixture["events"][2])
        event["data"]["process_identity"][field] = value
        errors = validate_event(event, schema)
        assert errors and any(field in err for err in errors), field
    # The fixture itself carries no forbidden field.
    for event in fixture["events"]:
        assert validate_event(event, schema) == []


def test_fixture_is_privacy_safe_synthetic_data():
    fixture = load_fixture()
    text = WORKFLOW_PATH.read_text(encoding="utf-8").lower()
    for marker in ("/home/", "/root/", "10.0.0.", "192.168.", "172.16."):
        assert marker not in text
    assert all(e["target"].startswith(("workstation-fixture-", "fixture-")) for e in fixture["events"])


def test_repeated_runs_are_deterministic():
    fixture = load_fixture()
    schema = load_schema()
    runs = []
    for _ in range(3):
        loaded = load_fixture()
        events = loaded["events"]
        runs.append({
            "canonical": [canonical(e) for e in events],
            "workflow": canonical(loaded["workflow"]),
            "workflow_errors": validate_workflow(loaded, load_schema()),
            "errors": [validate_event(e, load_schema()) for e in events],
            "kinds": [e["kind"] for e in events],
        })
    assert runs[0] == runs[1] == runs[2]
    assert runs[0]["workflow_errors"] == []
    assert runs[0]["errors"] == [[], [], []]
    assert canonical({"b": 1, "a": 2}) == canonical({"a": 2, "b": 1})
    assert schema == load_schema()
