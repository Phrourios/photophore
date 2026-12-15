"""Fleet page: members, join tokens, approvals. Admin only.

Two views of the same data. Basic shows health and what needs a person;
advanced adds the full member table and the token list. The choice lives in
a cookie, so it follows the browser, not the account.
"""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import audit as audit_mod
from .. import fleet as fleet_mod
from .. import platform_store as store
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()

VIEW_COOKIE = "pp_fleet_view"
VIEWS = ("basic", "advanced")


def _view(request: Request, asked: str) -> str:
    if asked in VIEWS:
        return asked
    saved = request.cookies.get(VIEW_COOKIE, "")
    return saved if saved in VIEWS else "basic"


def _page(request, auth, view: str, status: int = 200, **extra):
    items = fleet_mod.members(auth.conn)
    ctx = {
        "auth": auth, "csrf": auth.csrf(), "view": view,
        "members": items, "summary": fleet_mod.summary(items),
        "attention": fleet_mod.attention(items),
        "tokens": fleet_mod.tokens(auth.conn) if view == "advanced" else [],
        "artifacts": fleet_mod.artifacts(auth.conn) if view == "advanced" else [],
        "roles": store.NODE_ROLES, "max_hours": store.JOIN_TOKEN_MAX_HOURS,
        "ingest_port": 8421,
    }
    ctx.update(extra)
    resp = TEMPLATES.TemplateResponse(request, "fleet.html", ctx, status_code=status)
    resp.set_cookie(VIEW_COOKIE, view, max_age=365 * 86400, samesite="lax", httponly=True,
                    secure=request.url.scheme == "https")
    return resp


@router.get("/fleet", response_class=HTMLResponse)
def fleet_page(request: Request, view: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    store.maybe_prune(auth.conn)
    return _page(request, auth, _view(request, view))


@router.post("/fleet/tokens", response_class=HTMLResponse)
def fleet_token(
    request: Request,
    csrf: str = Form(""),
    role: str = Form("code"),
    team: str = Form(""),
    label: str = Form(""),
    sources: str = Form(""),
    hours: int = Form(24),
    view: str = Form(""),
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    form = {"role": role, "team": team, "label": label, "sources": sources, "hours": hours}
    try:
        token = store.create_join_token(auth.conn, role, team, label, store.parse_sources(sources),
                                        hours, created_by=auth.username)
    except ValueError as exc:
        return _page(request, auth, _view(request, view), error=str(exc), form=form, status=400)
    audit_mod.record(auth.conn, auth.username, "fleet.token_created", role,
                     {"team": team.strip(), "hours": hours}, client_ip(request))
    return _page(request, auth, _view(request, view),
                 new_token={"token": token, "role": role, "hours": hours})


def _node_action(request: Request, sensor_pk: int, csrf: str, action: str):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    sensor = store.get_sensor(auth.conn, sensor_pk)
    if sensor is None or store.node_status(auth.conn, sensor_pk) is None:
        return Response(status_code=404)
    if action == "approve":
        if not store.approve_node(auth.conn, sensor_pk, auth.username):
            return Response(status_code=409)
        audit_mod.record(auth.conn, auth.username, "fleet.node_approved", sensor["name"], None, client_ip(request))
    else:
        store.revoke_node(auth.conn, sensor_pk)
        audit_mod.record(auth.conn, auth.username, "fleet.node_revoked", sensor["name"], None, client_ip(request))
    return RedirectResponse("/fleet", status_code=303)


@router.post("/fleet/nodes/{sensor_pk}/approve")
def fleet_approve(request: Request, sensor_pk: int, csrf: str = Form("")):
    return _node_action(request, sensor_pk, csrf, "approve")


@router.post("/fleet/nodes/{sensor_pk}/revoke")
def fleet_revoke(request: Request, sensor_pk: int, csrf: str = Form("")):
    return _node_action(request, sensor_pk, csrf, "revoke")


@router.post("/fleet/tokens/{token_pk}/revoke")
def fleet_token_revoke(request: Request, token_pk: int, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    store.revoke_join_token(auth.conn, token_pk)
    audit_mod.record(auth.conn, auth.username, "fleet.token_revoked", str(token_pk), None, client_ip(request))
    return RedirectResponse("/fleet?view=advanced", status_code=303)
