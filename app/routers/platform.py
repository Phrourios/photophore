"""Platform pages: sensors, events and the scan ledger. Admin only.

Platform data belongs to the household. A signed-out visitor goes to the
login page; a signed-in non-admin gets a 404, so the pages do not show that
they exist. Keys and the metrics token are shown once, on the response to
the POST that made them, and never again.
"""
import json

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import platform_store as store
from ..auth import Auth, check_csrf
from ..main import TEMPLATES

router = APIRouter()


def _admin(request: Request):
    """Return (auth, None) for an admin, else (None, response to send)."""
    auth = Auth(request)
    if auth.session is None:
        return None, RedirectResponse("/login", status_code=303)
    if not auth.is_admin:
        return None, Response(status_code=404)
    return auth, None


def _sensors_page(request, auth, status: int = 200, **extra):
    ctx = {
        "auth": auth, "csrf": auth.csrf(),
        "sensors": [dict(s, sources=json.loads(s["allowed_sources"])) for s in store.list_sensors(auth.conn)],
        "kinds": store.SENSOR_KINDS,
        "metrics_enabled": store.metrics_enabled(auth.conn),
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "sensors.html", ctx, status_code=status)


@router.get("/sensors", response_class=HTMLResponse)
def sensors_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _sensors_page(request, auth)


@router.post("/sensors", response_class=HTMLResponse)
def sensors_register(
    request: Request,
    csrf: str = Form(""),
    name: str = Form(""),
    kind: str = Form(""),
    label: str = Form(""),
    sources: str = Form("127.0.0.1"),
    interval_s: int = Form(900),
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    form = {"name": name, "kind": kind, "label": label, "sources": sources, "interval_s": interval_s}
    try:
        key = store.register_sensor(auth.conn, name.strip(), kind, label.strip(),
                                    store.parse_sources(sources), interval_s)
    except ValueError as exc:
        return _sensors_page(request, auth, error=str(exc), form=form, status=400)
    return _sensors_page(request, auth, new_key={"name": name.strip(), "key": key})


@router.post("/sensors/{sensor_pk}/revoke")
def sensors_revoke(request: Request, sensor_pk: int, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    store.revoke_sensor(auth.conn, sensor_pk)
    return RedirectResponse("/sensors", status_code=303)


@router.post("/sensors/metrics-token", response_class=HTMLResponse)
def sensors_metrics_token(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    token = store.new_metrics_token(auth.conn)
    return _sensors_page(request, auth, new_metrics_token=token)


@router.get("/events", response_class=HTMLResponse)
def events_page(request: Request, kind: str = "", severity: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    rows = []
    for r in store.list_events(auth.conn, kind, severity):
        row = dict(r)
        row["data_pretty"] = json.dumps(json.loads(r["data"]), indent=2, sort_keys=True)
        rows.append(row)
    return TEMPLATES.TemplateResponse(request, "events.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": rows,
        "kinds": store.EVENT_KINDS, "severities": store.SEVERITIES,
        "kind": kind if kind in store.EVENT_KINDS else "",
        "severity": severity if severity in store.SEVERITIES else "",
    })


def _findings_page(request, auth, status: int = 200, **extra):
    ctx = {
        "auth": auth, "csrf": auth.csrf(),
        "findings": store.open_findings(auth.conn),
        "retention_days": store.retention_days(auth.conn),
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "findings.html", ctx, status_code=status)


@router.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    store.maybe_prune(auth.conn)
    return _findings_page(request, auth)


@router.post("/findings/ack")
def finding_acknowledge(request: Request, event_pk: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        store.acknowledge_finding(auth.conn, event_pk, auth.username)
    except ValueError:
        return Response(status_code=404)
    return RedirectResponse("/findings", status_code=303)


@router.post("/findings/retention", response_class=HTMLResponse)
def finding_retention(request: Request, days: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        store.set_retention_days(auth.conn, days)
    except ValueError as exc:
        return _findings_page(request, auth, error=str(exc), status=400)
    return RedirectResponse("/findings", status_code=303)


@router.get("/scan-ledger", response_class=HTMLResponse)
def scan_ledger_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return TEMPLATES.TemplateResponse(request, "scan_ledger.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": store.list_scan_ledger(auth.conn),
    })
