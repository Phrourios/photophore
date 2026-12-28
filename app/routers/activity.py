"""AI activity page. Admin only, read only, and the automations pages.

Automation ownership and the CSV report are admin only with the same session,
CSRF and audit rules as the other pages.
"""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import activity as activity_mod
from .. import automations as automations_mod
from .. import platform_store as store
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()


@router.get("/activity", response_class=HTMLResponse)
def activity_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    store.maybe_prune(auth.conn)
    return TEMPLATES.TemplateResponse(request, "activity.html", {
        "auth": auth, "csrf": auth.csrf(), "sensors": activity_mod.sensors(auth.conn),
        "changes": activity_mod.changes(auth.conn), "callers": activity_mod.callers(auth.conn),
        "days": activity_mod.CALLER_DAYS,
    })


def _automations_page(request: Request, auth, status: int = 200, **extra):
    store.maybe_prune(auth.conn)
    ctx = {
        "auth": auth, "csrf": auth.csrf(), **automations_mod.register(auth.conn), "uses": automations_mod.USES,
        "cloud": automations_mod.cloud_callers(auth.conn), "network": automations_mod.network_hosts(auth.conn),
        "days": automations_mod.SEEN_DAYS,
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "automations.html", ctx, status_code=status)


@router.get("/automations", response_class=HTMLResponse)
def automations_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _automations_page(request, auth)


@router.post("/automations/ownership")
def automations_ownership(request: Request, target: str = Form(""), owner: str = Form(""),
                          review_at: str = Form(""), budget: str = Form(""),
                          action: str = Form(""), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    if action == "clear":
        owner = review_at = budget = ""
    try:
        automations_mod.set_ownership(auth.conn, target, owner, review_at, budget,
                                      auth.username, client_ip(request))
    except ValueError as exc:
        return _automations_page(request, auth, status=400, error=str(exc))
    return RedirectResponse("/automations", status_code=303)


@router.get("/automations/report.csv")
def automations_report(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    state = automations_mod.register(auth.conn)
    return Response(automations_mod.report_csv(state), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="automations-report.csv"'})
