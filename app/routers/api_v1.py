"""Small versioned API under /api/v1 for scripts, authenticated by API token.

A bearer token is accepted here only. A session cookie is never enough, and
a token carries no session rights: it cannot load an HTML admin page or
call a session-only POST. Each route names the scope it needs. Every
failed attempt is audited and rate limited per client address.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .. import alerts as alerts_mod
from .. import api_tokens as tokens_mod
from .. import audit as audit_mod
from .. import cases as cases_mod
from .. import findings as findings_mod
from .. import fleet as fleet_mod
from .. import platform_store as store
from ..auth import client_ip

router = APIRouter(prefix="/api/v1")


def _fail(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _auth(request: Request, scope: str):
    """Return (token_row, None) or (None, error response)."""
    from .. import db as dbmod

    conn = dbmod.get_conn()
    ip = client_ip(request)
    try:
        row = tokens_mod.authenticate(conn, request.headers.get("authorization", ""), ip, scope)
    except tokens_mod.TokenError as exc:
        return None, _fail(exc.status, exc.message)
    return row, None


@router.get("/findings")
def api_findings(request: Request, state: str = "open", severity: str = ""):
    row, deny = _auth(request, "read:findings")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    if state == "all":
        state = ""
    items = findings_mod.list_findings(conn, severity=severity, state=state)
    return JSONResponse({"findings": [
        {k: f.get(k) for k in ("id", "key", "kind", "severity", "state", "target", "title",
                               "fix", "first_seen", "last_seen")}
        for f in items[:500]
    ]})


@router.get("/events")
def api_events(request: Request, kind: str = "", limit: int = 100):
    row, deny = _auth(request, "read:events")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    limit = max(1, min(int(limit), 500))
    rows = store.list_events(conn, kind=kind, limit=limit)
    return JSONResponse({"events": [dict(r) for r in rows]})


@router.get("/cases")
def api_cases(request: Request, state: str = ""):
    row, deny = _auth(request, "read:cases")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    return JSONResponse({"cases": cases_mod.list_cases(conn, state)})


@router.get("/cases/{case_id}")
def api_case_detail(request: Request, case_id: int):
    row, deny = _auth(request, "read:cases")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    case = cases_mod.get_case(conn, case_id)
    if case is None:
        return _fail(404, "case not found")
    return JSONResponse({"case": case, "notes": cases_mod.list_notes(conn, case_id)})


@router.post("/cases")
async def api_case_create(request: Request):
    row, deny = _auth(request, "write:cases")
    if deny:
        return deny
    from .. import db as dbmod

    try:
        body = await request.json()
    except (ValueError, json.JSONDecodeError):
        return _fail(400, "invalid JSON body")
    if not isinstance(body, dict):
        return _fail(400, "invalid JSON body")
    conn = dbmod.get_conn()
    try:
        case = cases_mod.create_case(conn, body.get("title") or "", row["username"], ip=client_ip(request))
    except ValueError as exc:
        return _fail(400, str(exc))
    return JSONResponse({"case": case}, status_code=201)


@router.get("/fleet")
def api_fleet(request: Request):
    row, deny = _auth(request, "read:fleet")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    members = fleet_mod.members(conn)
    return JSONResponse({
        "summary": fleet_mod.summary(members),
        "members": [
            {k: m.get(k) for k in ("id", "name", "group", "role", "state", "last_seen")}
            for m in members
        ],
    })


@router.get("/audit")
def api_audit(request: Request, limit: int = 100):
    row, deny = _auth(request, "read:audit")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    limit = max(1, min(int(limit), 500))
    rows = audit_mod.list_recent(conn, limit=limit)
    return JSONResponse({
        "intact": audit_mod.verify(conn) is None,
        "rows": [
            {k: r[k] for k in ("id", "ts", "actor", "action", "target", "ip")}
            for r in rows
        ],
    })


@router.post("/alerts/{alert_id}/ack")
def api_alert_ack(request: Request, alert_id: int):
    row, deny = _auth(request, "write:alerts-ack")
    if deny:
        return deny
    from .. import db as dbmod

    conn = dbmod.get_conn()
    alert = conn.execute("SELECT id FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if alert is None:
        return _fail(404, "alert not found")
    alerts_mod.mark_read(conn, alert_id)
    audit_mod.record(conn, row["username"], "alert.acknowledged", f"alert:{alert_id}",
                     {"via": "api_token", "token_prefix": row["prefix"]}, client_ip(request))
    return JSONResponse({"ok": True})
