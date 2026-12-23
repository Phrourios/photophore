"""Platform pages: sensors, events and the scan ledger. Admin only.

Platform data belongs to the household. A signed-out visitor goes to the
login page; a signed-in non-admin gets a 404, so the pages do not show that
they exist. Keys and the metrics token are shown once, on the response to
the POST that made them, and never again.
"""
import json

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import alerts as alerts_mod
from .. import audit as audit_mod
from .. import config, console_views, decisions, engagements
from .. import findings as findings_mod
from .. import platform_store as store
from .. import recheck
from .. import ui as ui_mod
from ..auth import Auth, check_csrf, client_ip
from ..main import TEMPLATES

router = APIRouter()
# Every kind that can be in the event table, also the ones the hub and the
# integrations write, so the page can filter for a hypervisor or advisory event.
KINDS = tuple(sorted(store.EVENT_KINDS + store.INTEGRATION_EVENT_KINDS + store.HUB_EVENT_KINDS))


def _admin(request: Request):
    """Return (auth, None) for an admin, else (None, response to send)."""
    auth = Auth(request)
    if auth.session is None:
        return None, RedirectResponse("/login", status_code=303)
    if not auth.is_admin:
        return None, Response(status_code=404)
    return auth, None


def _finding_key(conn, finding_pk: int) -> str:
    row = conn.execute("SELECT key FROM findings WHERE id=?", (finding_pk,)).fetchone()
    return row["key"] if row else str(finding_pk)


def _sensors_page(request, auth, status: int = 200, **extra):
    up = {s["name"] for s in store.sensor_status(auth.conn) if s["up"]}
    ctx = {
        "auth": auth, "csrf": auth.csrf(),
        "sensors": [dict(s, sources=json.loads(s["allowed_sources"]), up=s["name"] in up)
                    for s in store.list_sensors(auth.conn)],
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
    audit_mod.record(auth.conn, auth.username, "sensor.created", name.strip(),
                     {"kind": kind}, client_ip(request))
    return _sensors_page(request, auth, new_key={"name": name.strip(), "key": key})


@router.post("/sensors/{sensor_pk}/revoke")
def sensors_revoke(request: Request, sensor_pk: int, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    row = auth.conn.execute("SELECT name FROM sensors WHERE id=?", (sensor_pk,)).fetchone()
    store.revoke_sensor(auth.conn, sensor_pk)
    audit_mod.record(auth.conn, auth.username, "sensor.key_revoked",
                     row["name"] if row else str(sensor_pk), None, client_ip(request))
    return RedirectResponse("/sensors", status_code=303)


@router.post("/sensors/{sensor_pk}/rotate", response_class=HTMLResponse)
def sensors_rotate(request: Request, sensor_pk: int, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        key = store.rotate_sensor_key(auth.conn, sensor_pk)
    except ValueError:
        return Response(status_code=404)
    sensor = store.get_sensor(auth.conn, sensor_pk)
    audit_mod.record(auth.conn, auth.username, "sensor.key_rotated",
                     sensor["name"] if sensor else str(sensor_pk),
                     {"overlap_hours": store.ROTATE_OVERLAP_SECONDS // 3600}, client_ip(request))
    return _sensors_page(request, auth, new_key={
        "name": sensor["name"] if sensor else str(sensor_pk),
        "key": key,
        "rotated": True,
    }, overlap_hours=store.ROTATE_OVERLAP_SECONDS // 3600)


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
def events_page(request: Request, kind: str = "", severity: str = "", target: str = "", page: int = 1):
    auth, deny = _admin(request)
    if deny:
        return deny
    want = target.strip()[:256]
    kind = kind if kind in KINDS else ""
    severity = severity if severity in store.SEVERITIES else ""
    found, pages = console_views.events_page(auth.conn, kind, severity, want, page)
    rows = []
    for r in found:
        row = dict(r)
        row["data_pretty"] = json.dumps(json.loads(r["data"]), indent=2, sort_keys=True)
        rows.append(row)
    return TEMPLATES.TemplateResponse(request, "events.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": rows,
        "kinds": KINDS, "severities": store.SEVERITIES,
        "kind": kind, "severity": severity, "target": want, "pages": pages,
    })


def _findings_page(request, auth, status: int = 200, severity: str = "",
                   state: str = findings_mod.STATE_OPEN, kind: str = "", q: str = "", page: int = 1,
                   **extra):
    sev = severity if severity in findings_mod.SEVERITIES else ""
    st = state if state in findings_mod.STATES else findings_mod.STATE_OPEN
    kinds = console_views.finding_kinds(auth.conn, st)
    kind = kind if kind in kinds else ""
    query = q.strip()[:200]
    found = findings_mod.list_findings(auth.conn, sev, st, kind=kind, q=query)
    pages = console_views.pager(len(found), page)
    counts = console_views.severity_counts(auth.conn, st)
    ctx = {
        "auth": auth, "csrf": auth.csrf(),
        "items": ui_mod.finding_targets(auth.conn, found[pages["offset"]:pages["offset"] + pages["size"]]),
        "pages": pages, "kind": kind, "kinds": kinds, "q": query, "counts": counts,
        "state_counts": console_views.state_counts(auth.conn),
        "closed_7d": recheck.closed_since(auth.conn), "capped": len(found) >= 500,
        "retention_days": store.retention_days(auth.conn),
        "severities": findings_mod.SEVERITIES, "states": findings_mod.STATES,
        "severity": sev, "state": st,
        "rules_stale": findings_mod.rules_stale(auth.conn),
    }
    engagements.annotate(auth.conn, ctx["items"])
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "findings.html", ctx, status_code=status)


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, state: str = "", severity: str = "",
                delivery: str = "", q: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    findings_mod.derive(auth.conn)
    sev = severity if severity in ("medium", "high") else ""
    deliv = delivery if delivery in ("live", "learning") else ""
    query = q.strip()[:200]
    alerts = alerts_mod.list_alerts(auth.conn, state=state, severity=sev,
                                    delivery=deliv, q=query)
    ui_mod.finding_targets(auth.conn, alerts)
    ctx = {
        "auth": auth,
        "csrf": auth.csrf(),
        "alerts": alerts,
        "state": state,
        "severity": sev,
        "delivery": deliv,
        "q": query,
        "unread": alerts_mod.unread_count(auth.conn),
        "failed": alerts_mod.failed_count(auth.conn),
        "webhook": bool(config.ALERT_WEBHOOK),
        "channel_status": alerts_mod.channel_status(auth.conn),
    }
    return TEMPLATES.TemplateResponse(request, "alerts.html", ctx)


@router.post("/alerts/channels/test")
def alerts_channel_test(request: Request, csrf: str = Form(""), channel: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    name = channel.strip()[:48]
    if name:
        alerts_mod.send_test(auth.conn, auth.user_id, name)
    return RedirectResponse("/alerts", status_code=303)


@router.post("/alerts/retry")
def alerts_retry(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    alerts_mod.retry_failed(auth.conn)
    return RedirectResponse("/alerts", status_code=303)


@router.post("/alerts/read")
def alerts_read(request: Request, alert_pk: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    alerts_mod.mark_read(auth.conn, alert_pk)
    return RedirectResponse("/alerts", status_code=303)


@router.post("/alerts/read-all")
def alerts_read_all(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    alerts_mod.mark_all_read(auth.conn)
    return RedirectResponse("/alerts", status_code=303)


@router.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, severity: str = "", state: str = findings_mod.STATE_OPEN,
                  kind: str = "", q: str = "", page: int = 1):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not findings_mod.rules_stale(auth.conn):
        store.maybe_prune(auth.conn)
    findings_mod.derive(auth.conn)
    return _findings_page(request, auth, severity=severity, state=state, kind=kind, q=q, page=page)


@router.get("/findings/{finding_pk}", response_class=HTMLResponse)
def finding_page(request: Request, finding_pk: int):
    auth, deny = _admin(request)
    if deny:
        return deny
    findings_mod.derive(auth.conn)
    return _finding_response(request, auth, finding_pk)


def _finding_response(request, auth, finding_pk: int, status: int = 200, **extra):
    detail = console_views.finding_detail(auth.conn, finding_pk)
    if detail is None:
        return Response(status_code=404)
    ui_mod.finding_targets(auth.conn, [detail["finding"]])
    return TEMPLATES.TemplateResponse(request, "finding_detail.html", {
        "auth": auth, "csrf": auth.csrf(), "f": detail["finding"], **detail, **extra,
    }, status_code=status)


@router.post("/findings/rebuild")
def findings_rebuild(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    findings_mod.rebuild(auth.conn)
    return RedirectResponse("/findings", status_code=303)


@router.post("/findings/suppress")
def findings_suppress(request: Request, finding_pk: int = Form(...), reason: str = Form(""),
                      csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        decisions.decide(auth.conn, finding_pk, decisions.ACCEPTED, reason, auth.username,
                         ip=client_ip(request))
    except LookupError:
        return Response(status_code=404)
    except ValueError as exc:
        return _finding_response(request, auth, finding_pk, status=400, error=str(exc))
    return RedirectResponse("/findings?state=suppressed", status_code=303)


@router.post("/findings/resolve")
def findings_resolve(request: Request, finding_pk: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        findings_mod.set_state(auth.conn, finding_pk, findings_mod.STATE_RESOLVED)
    except ValueError:
        return Response(status_code=404)
    decisions.forget(auth.conn, _finding_key(auth.conn, finding_pk))
    audit_mod.record(auth.conn, auth.username, "finding.resolved",
                     _finding_key(auth.conn, finding_pk), None, client_ip(request))
    return RedirectResponse("/findings", status_code=303)


@router.post("/findings/reopen")
def findings_reopen(request: Request, finding_pk: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        findings_mod.set_state(auth.conn, finding_pk, findings_mod.STATE_OPEN)
    except ValueError:
        return Response(status_code=404)
    decisions.release(auth.conn, _finding_key(auth.conn, finding_pk), auth.username)
    audit_mod.record(auth.conn, auth.username, "finding.reopened",
                     _finding_key(auth.conn, finding_pk), None, client_ip(request))
    return RedirectResponse("/findings", status_code=303)


@router.post("/findings/unsuppress")
def findings_unsuppress(request: Request, finding_pk: int = Form(...), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        findings_mod.unsuppress(auth.conn, finding_pk)
    except ValueError:
        return Response(status_code=404)
    decisions.release(auth.conn, _finding_key(auth.conn, finding_pk), auth.username)
    audit_mod.record(auth.conn, auth.username, "finding.unsuppressed",
                     _finding_key(auth.conn, finding_pk), None, client_ip(request))
    return RedirectResponse("/findings?state=open", status_code=303)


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
    audit_mod.record(auth.conn, auth.username, "retention.changed",
                     store.RETENTION_SETTING, {"days": days}, client_ip(request))
    return RedirectResponse("/findings", status_code=303)


@router.get("/scan-ledger", response_class=HTMLResponse)
def scan_ledger_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return TEMPLATES.TemplateResponse(request, "scan_ledger.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": store.list_scan_ledger(auth.conn),
    })


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    rows = []
    for r in audit_mod.list_recent(auth.conn, 200):
        row = dict(r)
        try:
            row["detail_pretty"] = json.dumps(json.loads(r["detail"]), indent=2, sort_keys=True)
        except ValueError:
            row["detail_pretty"] = r["detail"]
        rows.append(row)
    return TEMPLATES.TemplateResponse(request, "audit.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": rows,
        "broken": audit_mod.verify(auth.conn),
        "count": audit_mod.count(auth.conn),
        "last_hash": audit_mod.last_hash(auth.conn),
    })
