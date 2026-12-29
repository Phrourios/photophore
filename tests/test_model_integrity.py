# ruff: noqa: S101  # pytest test assertions are the checks
"""Model integrity: approvals, signed baseline, distinct findings and the model page."""
import hashlib
from datetime import datetime, timezone

import pytest

from app import audit, decisions, db as dbmod, findings, learning, model_integrity
from app import platform_store as store
from tests.conftest import csrf_of
from tests.helpers import make_user
from tests.test_platform_admin import add

NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture()
def hub(admin_client, monkeypatch):
    monkeypatch.setattr(learning, "_CLOCK", lambda: NOW.timestamp())
    conn = dbmod.get_conn()
    store.register_sensor(conn, "host-1", "host", "", [], 900)
    return conn, store.active_sensor(conn, "host-1")


def push(conn, sensor, path="", sha="", *, template="", config="", quant="Q4_K_M",
         tensors=4, adapters=None, error="", model_id="model-a", fmt="gguf", severity="info"):
    data = {
        "format": fmt, "path": path, "sha256": sha, "size": 1234,
        "model_id": model_id, "quant": quant, "tensor_count": tensors,
        "chat_template_sha256": template, "config_sha256": config,
        "adapter_hashes": adapters or [], "error": error,
    }
    add(conn, sensor, "model.artifact", severity, path, f"{fmt} model {path}", data)


def model_rows(conn):
    return [dict(r) for r in conn.execute(
        "SELECT id, target, severity, title, state, key FROM findings WHERE kind='model.artifact' ORDER BY id")]


def test_approve_signs_baseline_audits_and_lists_the_model(admin_client, hub):
    conn, sensor = hub
    path = "/models/model-a.gguf"
    sha = _sha("model-a-v1")
    template = _sha("template-v1")
    push(conn, sensor, path, sha, template=template, config=_sha("config-v1"))
    findings.derive(conn)
    assert model_rows(conn) == []  # unapproved is info while learning
    row = model_integrity.approve(conn, "host-1", path, "model-a", "admin", "127.0.0.1")
    saved = conn.execute("SELECT * FROM model_approvals WHERE host='host-1' AND path=?", (path,)).fetchone()
    assert saved["approved_sha256"] == sha and saved["approved_template_sha256"] == template
    assert saved["approved_by"] == "admin" and len(saved["approval_sha256"]) == 64
    assert row["approval_sha256"] == saved["approval_sha256"]
    assert model_integrity.approval_for(conn, "host-1", path) is not None
    audits = [dict(a) for a in conn.execute(
        "SELECT * FROM audit_log WHERE action='model.approved' ORDER BY id")]
    assert len(audits) == 1 and audits[0]["actor"] == "admin" and audits[0]["target"] == f"host-1 {path}"
    assert audit.verify(conn) is None
    page = admin_client.get("/models").text
    assert path in page and "approved" in page and sha[:16] in page
    assert "Approve current hashes" not in page


def test_one_byte_change_after_approval_opens_one_model_changed(admin_client, hub):
    conn, sensor = hub
    path = "/models/model-a.gguf"
    v1 = _sha("model-a-v1")
    push(conn, sensor, path, v1, template=_sha("t1"), config=_sha("c1"))
    model_integrity.approve(conn, "host-1", path, "model-a", "admin")
    push(conn, sensor, path, _sha("model-a-v2"), template=_sha("t1"), config=_sha("c1"))
    findings.derive(conn)
    rows = model_rows(conn)
    assert len(rows) == 1 and rows[0]["severity"] == "high" and rows[0]["state"] == "open"
    assert rows[0]["title"].startswith("Model artifact changed:")
    finding = conn.execute("SELECT * FROM findings WHERE id=?", (rows[0]["id"],)).fetchone()
    assert finding["kind"] == "model.artifact"
    # Re-approving the current hashes closes the finding.
    model_integrity.approve(conn, "host-1", path, "model-a", "admin")
    row = conn.execute("SELECT state, resolved_reason FROM findings WHERE id=?", (rows[0]["id"],)).fetchone()
    assert row["state"] == "resolved" and "approved baseline" in row["resolved_reason"]
    assert audit.verify(conn) is None


def test_four_seeded_cases_open_four_distinct_codes_and_suppressing_one_keeps_three(admin_client, hub):
    conn, sensor = hub
    base_sha = _sha("base")
    base_template = _sha("template-base")
    base_config = _sha("config-base")
    base_adapter = _sha("adapter-base")
    cases = {
        "/models/file.gguf": ("model.changed", dict(sha=_sha("base-changed"), template=base_template,
                                                    config=base_config, quant="Q4_K_M", tensors=4)),
        "/models/template.gguf": ("model.template-changed", dict(sha=base_sha, template=_sha("template-new"),
                                                                 config=base_config, quant="Q4_K_M", tensors=4)),
        "/models/adapter.safetensors": ("model.adapter-unapproved", dict(sha=base_sha, template=base_template,
                                                                         config=base_config, quant="Q4_K_M",
                                                                         tensors=4,
                                                                         adapters=[_sha("adapter-new")])),
        "/models/quant.gguf": ("model.quant-changed", dict(sha=base_sha, template=base_template,
                                                           config=base_config, quant="Q5_K_M", tensors=4)),
    }
    for path in cases:
        push(conn, sensor, path, base_sha, template=base_template, config=base_config,
             adapters=[base_adapter] if path.endswith(".safetensors") else None)
        model_integrity.approve(conn, "host-1", path, "model-a", "admin")
    for path, (_code, change) in cases.items():
        push(conn, sensor, path, change["sha"], template=change["template"], config=change["config"],
             quant=change["quant"], tensors=change["tensors"], adapters=change.get("adapters"))
    findings.derive(conn)
    rows = model_rows(conn)
    assert len(rows) == 4
    codes = {}
    for row in rows:
        target_path = row["target"].split(" ", 1)[1]
        codes[target_path] = row["title"]
    assert set(codes) == set(cases)
    for path, (code, _change) in cases.items():
        prefix = {
            "model.changed": "Model artifact changed:",
            "model.template-changed": "Model chat template changed:",
            "model.adapter-unapproved": "Unapproved model adapter:",
            "model.quant-changed": "Model quant changed:",
        }[code]
        assert codes[path].startswith(prefix), (path, codes[path])
    first = next(r for r in rows if r["target"].endswith("/models/file.gguf"))
    decisions.decide(conn, first["id"], "accepted", "expected file change", "admin")
    after = model_rows(conn)
    suppressed = [r for r in after if r["state"] == "suppressed"]
    opened = [r for r in after if r["state"] == "open"]
    assert len(suppressed) == 1 and len(opened) == 3
    assert {r["id"] for r in suppressed} == {first["id"]}


def test_page_approve_and_unapprove_routes_require_csrf_and_admin(admin_client, hub):
    conn, sensor = hub
    path = "/models/route.gguf"
    sha = _sha("route-v1")
    push(conn, sensor, path, sha)
    findings.derive(conn)
    csrf = csrf_of(admin_client)
    r = admin_client.post("/models/approve", data={
        "csrf": csrf, "host": "host-1", "path": path, "model_id": "model-a", "action": "approve"})
    assert r.status_code in (200, 303)
    row = conn.execute("SELECT * FROM model_approvals WHERE host='host-1' AND path=?", (path,)).fetchone()
    assert row is not None and row["approved_sha256"] == sha
    r = admin_client.post("/models/approve", data={
        "csrf": "bad", "host": "host-1", "path": path, "model_id": "model-a", "action": "unapprove"})
    assert r.status_code == 403
    r = admin_client.post("/models/approve", data={
        "csrf": csrf, "host": "host-1", "path": path, "model_id": "model-a", "action": "unapprove"})
    assert r.status_code in (200, 303)
    assert conn.execute("SELECT COUNT(*) FROM model_approvals WHERE host='host-1' AND path=?",
                        (path,)).fetchone()[0] == 0

    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    admin_client.post("/login", data={"username": "member", "password": "member password 1"})
    assert admin_client.get("/models").status_code == 404
    assert admin_client.post("/models/approve", data={
        "csrf": "x", "host": "host-1", "path": path}).status_code == 404


def test_invalid_hmac_is_not_an_approval_and_malformed_files_cannot_be_approved(admin_client, hub):
    conn, sensor = hub
    path = "/models/signed.gguf"
    push(conn, sensor, path, _sha("v1"))
    model_integrity.approve(conn, "host-1", path, "model-a", "admin")
    assert model_integrity.approval_for(conn, "host-1", path) is not None
    conn.execute("UPDATE model_approvals SET approved_sha256=? WHERE host='host-1' AND path=?",
                 (_sha("tampered"), path))
    conn.commit()
    assert model_integrity.approval_for(conn, "host-1", path) is None
    bad = "/models/bad.gguf"
    push(conn, sensor, bad, error="bad magic", severity="medium")
    with pytest.raises(ValueError, match="could not be read"):
        model_integrity.approve(conn, "host-1", bad, "model-a", "admin")


def test_compare_marks_unapproved_in_production_and_keeps_specific_change_distinct():
    approval = {"approved_sha256": _sha("v1"), "approved_template_sha256": _sha("t1"),
                "approved_config_sha256": _sha("c1"), "approved_quant": "Q4_K_M",
                "approved_tensor_count": 4, "adapters": [_sha("a1")]}
    base = {"format": "gguf", "path": "/m.gguf", "sha256": _sha("v1"),
            "chat_template_sha256": _sha("t1"), "config_sha256": _sha("c1"),
            "quant": "Q4_K_M", "tensor_count": 4, "adapter_hashes": [_sha("a1")], "error": ""}
    art = {"host": "host-1", "path": "/m.gguf", "data": base}
    assert model_integrity._artifacts_compare(art, None, False) == {}
    assert set(model_integrity._artifacts_compare(art, None, True)) == {"model.changed"}
    changed = dict(base, sha256=_sha("v2"), chat_template_sha256=_sha("t2"))
    assert set(model_integrity._artifacts_compare({"host": "host-1", "path": "/m.gguf", "data": changed},
                                                  approval, True)) == {"model.template-changed"}
    assert set(model_integrity._artifacts_compare({"host": "host-1", "path": "/m.gguf", "data": base},
                                                  approval, True)) == set()
