"""Model artifact approvals and integrity findings.

The host sensor reports `model.artifact` events with header metadata and
hashes only. This module keeps the approved baseline for each host and path
and compares later artifacts with it. The approved row is signed with an HMAC
derived from the hub's server secret; an invalid signature is treated as no
approval, never as a valid baseline.

No template text, tensor bytes, prompts, credentials or file contents are
stored here. Only hashes, short metadata fields and the approver name.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone

from . import audit, learning
from . import platform_store as store

KIND = "model.artifact"
CODES = ("model.changed", "model.template-changed", "model.config-changed",
         "model.quant-changed", "model.adapter-unapproved")
SEVERITY = {
    "model.changed": "high",
    "model.template-changed": "high",
    "model.config-changed": "medium",
    "model.quant-changed": "medium",
    "model.adapter-unapproved": "high",
}
FIXES = {
    "model.changed": "Compare the new hash with a trusted source. If the change is expected, approve the new artifact; if not, remove the file and restore the approved copy.",
    "model.template-changed": "A changed chat template changes what the model does. Review the template change, then approve the new artifact or restore the approved one.",
    "model.config-changed": "Review the changed model config. Approve it if the change is expected; otherwise restore the approved config.",
    "model.quant-changed": "Confirm the quant and tensor count match what you intended. Re-download or re-convert the model if they do not, then approve.",
    "model.adapter-unapproved": "Review the adapter or merge. Approve the artifact if the adapter is expected; otherwise remove the adapter and restore the approved copy.",
}
MAX_ARTIFACTS = 5000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _json(raw) -> dict:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value, limit: int = 256) -> str:
    return _CTRL_RE.sub("", str(value or "")).strip()[:limit]


def _hash_list(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted({str(v) for v in value if isinstance(v, str) and _HEX64.fullmatch(v)})[:32]


def latest_artifacts(conn) -> list[dict]:
    """The newest model.artifact event for each host sensor and path."""
    rows = conn.execute(
        "SELECT e.id, e.ts, e.target, e.data, e.sensor_pk, s.name AS sensor_name "
        "FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.kind=? AND e.site_id=? AND e.id IN ("
        "  SELECT MAX(e2.id) FROM events e2 WHERE e2.kind=? AND e2.site_id=? "
        "  GROUP BY e2.sensor_pk, COALESCE(json_extract(e2.data,'$.path'), e2.target)) "
        "ORDER BY s.name, COALESCE(json_extract(e.data,'$.path'), e.target) LIMIT ?",
        (KIND, store.SITE_ID, KIND, store.SITE_ID, MAX_ARTIFACTS),
    ).fetchall()
    out = []
    for row in rows:
        data = _json(row["data"])
        path = _text(data.get("path") or row["target"] or "", 256)
        host = _text(row["sensor_name"] or "", 128)
        if not path or not host:
            continue
        out.append({
            "event_id": int(row["id"]), "ts": row["ts"], "sensor_pk": row["sensor_pk"],
            "host": host, "path": path, "data": data,
            "model_id": _text(data.get("model_id") or "", 128),
            "target": target_for(host, path),
        })
    return out


def target_for(host: str, path: str) -> str:
    return f"{host} {path}"[:store.MAX_TARGET]


def _signature_payload(row: dict) -> str:
    fields = {
        "site_id": int(row["site_id"]), "host": row["host"], "path": row["path"],
        "model_id": row["model_id"], "approved_sha256": row["approved_sha256"],
        "approved_template_sha256": row["approved_template_sha256"],
        "approved_config_sha256": row["approved_config_sha256"],
        "approved_quant": row["approved_quant"],
        "approved_tensor_count": int(row["approved_tensor_count"]),
        "approved_adapters": row["approved_adapters"],
        "approved_by": row["approved_by"], "approved_at": row["approved_at"],
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def _sign(conn, row: dict) -> str:
    from .auth import server_secret

    key = server_secret(conn).encode("utf-8")
    return hmac.new(key, ("model_approval\x1f" + _signature_payload(row)).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def approval_for(conn, host: str, path: str) -> dict | None:
    """The signed approval row for one host and path, valid only with its HMAC."""
    row = conn.execute(
        "SELECT * FROM model_approvals WHERE site_id=? AND host=? AND path=? "
        "ORDER BY approved_at DESC, rowid DESC LIMIT 1",
        (store.SITE_ID, host[:128], path[:256]),
    ).fetchone()
    if row is None:
        return None
    item = dict(row)
    if not hmac.compare_digest(str(item.get("approval_sha256") or ""), _sign(conn, item)):
        return None
    item["adapters"] = _hash_list(_json(item.get("approved_adapters")))
    return item


def approval_for_artifact(conn, artifact: dict) -> dict | None:
    return approval_for(conn, artifact["host"], artifact["path"])


def approve(conn, host: str, path: str, model_id: str, actor: str, ip: str | None = None) -> dict:
    """Approve the current artifact event for host and path."""
    artifact = None
    for item in latest_artifacts(conn):
        if item["host"] == host and item["path"] == path and (
                not model_id or item["model_id"] == model_id):
            artifact = item
            break
    if artifact is None:
        raise ValueError("no model artifact event for this host and path")
    data = artifact["data"]
    if data.get("error") or not _HEX64.fullmatch(str(data.get("sha256") or "")):
        raise ValueError("cannot approve an artifact that could not be read cleanly")
    now = store.now_iso()
    row = {
        "site_id": store.SITE_ID, "host": artifact["host"], "path": artifact["path"],
        "model_id": artifact["model_id"], "approved_sha256": data["sha256"],
        "approved_template_sha256": _text(data.get("chat_template_sha256") or "", 64),
        "approved_config_sha256": _text(data.get("config_sha256") or "", 64),
        "approved_quant": _text(data.get("quant") or "", 64),
        "approved_tensor_count": int(data.get("tensor_count") or 0),
        "approved_adapters": json.dumps(_hash_list(data.get("adapter_hashes"))),
        "approved_by": _text(actor, 64), "approved_at": now,
        "approval_sha256": "",
    }
    row["approval_sha256"] = _sign(conn, row)
    conn.execute("DELETE FROM model_approvals WHERE site_id=? AND host=? AND path=?",
                 (store.SITE_ID, row["host"], row["path"]))
    conn.execute(
        "INSERT INTO model_approvals (site_id, host, path, model_id, approved_sha256, "
        "approved_template_sha256, approved_config_sha256, approved_quant, approved_tensor_count, "
        "approved_adapters, approved_by, approved_at, approval_sha256) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (row["site_id"], row["host"], row["path"], row["model_id"], row["approved_sha256"],
         row["approved_template_sha256"], row["approved_config_sha256"], row["approved_quant"],
         row["approved_tensor_count"], row["approved_adapters"], row["approved_by"],
         row["approved_at"], row["approval_sha256"]),
    )
    audit.record(conn, actor[:64], "model.approved", target_for(row["host"], row["path"]),
                 {"model_id": row["model_id"], "sha256": row["approved_sha256"],
                  "quant": row["approved_quant"], "adapters": len(_hash_list(row["approved_adapters"]))},
                 ip)
    _sync_after_write(conn)
    return row


def unapprove(conn, host: str, path: str, actor: str, ip: str | None = None) -> int:
    cur = conn.execute("DELETE FROM model_approvals WHERE site_id=? AND host=? AND path=?",
                       (store.SITE_ID, host[:128], path[:256]))
    removed = int(cur.rowcount or 0)
    if removed:
        audit.record(conn, actor[:64], "model.unapproved", target_for(host, path),
                     {"removed": removed}, ip)
    _sync_after_write(conn)
    return removed


def _sync_after_write(conn) -> None:
    from . import findings

    findings.derive(conn)


def _artifacts_compare(artifact: dict, approval: dict | None, production: bool) -> dict[str, tuple[str, str]]:
    """{code: (severity, title)} for one artifact against its approval."""
    data = artifact["data"]
    path = artifact["path"]
    label = f"{artifact['host']} {path}"[:200]
    if approval is None:
        if not production:
            return {}
        if data.get("error"):
            return {"model.changed": ("high", f"Model artifact cannot be read: {label}")}
        return {"model.changed": ("high", f"Unapproved model artifact: {label}")}
    codes: list[str] = []
    error = str(data.get("error") or "")
    sha = str(data.get("sha256") or "")
    if error:
        return {"model.changed": ("high", f"Model artifact cannot be read: {label} ({error[:80]})")}
    template = str(data.get("chat_template_sha256") or "")
    config = str(data.get("config_sha256") or "")
    quant = str(data.get("quant") or "")
    tensor_count = int(data.get("tensor_count") or 0)
    current_adapters = set(_hash_list(data.get("adapter_hashes")))
    approved_adapters = set(approval.get("adapters") or [])
    if template != str(approval.get("approved_template_sha256") or ""):
        codes.append("model.template-changed")
    if config != str(approval.get("approved_config_sha256") or ""):
        codes.append("model.config-changed")
    if (quant != str(approval.get("approved_quant") or "")
            and (quant or str(approval.get("approved_quant") or ""))) \
            or tensor_count != int(approval.get("approved_tensor_count") or 0):
        codes.append("model.quant-changed")
    if current_adapters - approved_adapters:
        codes.append("model.adapter-unapproved")
    if not codes and sha != str(approval.get("approved_sha256") or ""):
        codes.append("model.changed")
    out: dict[str, tuple[str, str]] = {}
    for code in codes:
        if code == "model.changed":
            title = f"Model artifact changed: {label} (sha256 {sha[:12]})"
        elif code == "model.template-changed":
            title = f"Model chat template changed: {label}"
        elif code == "model.config-changed":
            title = f"Model config changed: {label}"
        elif code == "model.quant-changed":
            title = f"Model quant changed: {label} ({approval.get('approved_quant') or 'none'} to {quant or 'none'})"
        else:
            title = f"Unapproved model adapter: {label}"
        out[code] = (SEVERITY[code], title[:200])
    return out


def sync_findings(conn, notify: bool = True, emit: bool = True) -> bool:
    """Open, refresh and close model integrity findings from current artifacts.

    Runs from findings.derive and after an approval change. Findings that no
    longer differ from the current approval close by themselves.
    """
    from . import findings

    state = learning.state(conn)
    production = state["mode"] == learning.MODE_PRODUCTION
    artifacts = latest_artifacts(conn)
    existing = {row["key"]: dict(row) for row in conn.execute(
        "SELECT * FROM findings WHERE kind=?", (KIND,))}
    now = learning._iso(learning._now())
    wrote = False
    for artifact in artifacts:
        approval = approval_for_artifact(conn, artifact)
        desired = _artifacts_compare(artifact, approval, production)
        target = artifact["target"]
        keys = set()
        for code, (severity, title) in desired.items():
            key = findings.key_for(KIND, target, code)
            keys.add(key)
            if findings.upsert_state_finding(
                    conn, KIND, target, code, severity, title, FIXES[code], now,
                    notify=notify, emit=emit):
                wrote = True
        for key, row in existing.items():
            if row["target"] != target or row["state"] != findings.STATE_OPEN or key in keys:
                continue
            if approval is not None or not production:
                reason = ("The artifact matches its approved baseline again."
                          if approval is not None else "The artifact has no finding in learning mode.")
                if findings.resolve_state_finding(conn, key, now, reason, emit=emit):
                    wrote = True
    return wrote


def artifact_rows(conn) -> list[dict]:
    """Latest artifacts with approval state and current findings for the page."""
    findings_by_target: dict[str, list[dict]] = {}
    for row in conn.execute(
            "SELECT id, kind, severity, target, title, state FROM findings "
            "WHERE kind=? ORDER BY severity DESC, id DESC", (KIND,)):
        findings_by_target.setdefault(row["target"], []).append(dict(row))
    out = []
    for artifact in latest_artifacts(conn):
        approval = approval_for_artifact(conn, artifact)
        data = artifact["data"]
        out.append({
            **artifact,
            "approval": approval,
            "approved": approval is not None,
            "format": _text(data.get("format") or "", 32),
            "quant": _text(data.get("quant") or "", 64),
            "sha256": _text(data.get("sha256") or "", 64),
            "error": _text(data.get("error") or "", 160),
            "size": int(data.get("size") or 0),
            "adapters": len(_hash_list(data.get("adapter_hashes"))),
            "findings": findings_by_target.get(artifact["target"], []),
        })
    return out
