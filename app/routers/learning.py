"""Learning page: status, baseline review, start production and settings.

Admin only, like the other platform pages. Two views of the same page; the
choice lives in a cookie. Basic shows one status line and the Start
production button. Advanced shows the class counts and the review table.
"""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import learning as learning_mod
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()

VIEW_COOKIE = "pp_learning_view"
VIEWS = ("basic", "advanced")


def _view(request: Request, asked: str) -> str:
    if asked in VIEWS:
        return asked
    saved = request.cookies.get(VIEW_COOKIE, "")
    return saved if saved in VIEWS else "basic"


def _page(request, auth, view: str, status: int = 200, **extra):
    ctx = {"auth": auth, "csrf": auth.csrf(), "view": view}
    ctx.update(learning_mod.review(auth.conn))
    ctx.update(extra)
    resp = TEMPLATES.TemplateResponse(request, "learning.html", ctx, status_code=status)
    resp.set_cookie(VIEW_COOKIE, view, max_age=365 * 86400, samesite="lax",
                    httponly=True, secure=request.url.scheme == "https")
    return resp


@router.get("/learning", response_class=HTMLResponse)
def learning_page(request: Request, view: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _page(request, auth, _view(request, view))


@router.post("/learning/extend")
def learning_extend(request: Request, csrf: str = Form(""), days: int = Form(7)):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        learning_mod.extend(auth.conn, days, auth.username, ip=client_ip(request))
    except ValueError as exc:
        return _page(request, auth, _view(request, ""), error=str(exc), status=400)
    return RedirectResponse("/learning", status_code=303)


@router.post("/learning/end-early")
def learning_end_early(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        learning_mod.end_early(auth.conn, auth.username, ip=client_ip(request))
    except ValueError as exc:
        return _page(request, auth, _view(request, ""), error=str(exc), status=400)
    return RedirectResponse("/learning?view=advanced", status_code=303)


@router.post("/learning/start-production")
def learning_start_production(request: Request, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        learning_mod.start_production(auth.conn, auth.username, ip=client_ip(request))
    except ValueError as exc:
        return _page(request, auth, _view(request, ""), error=str(exc), status=400)
    return RedirectResponse("/learning?view=advanced", status_code=303)


@router.post("/learning/relearn")
def learning_relearn(request: Request, csrf: str = Form(""), confirm: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    if confirm != "yes":
        return _page(request, auth, _view(request, ""), status=400,
                     error="Confirm that you want to go back to learning.")
    learning_mod.relearn(auth.conn, auth.username, ip=client_ip(request))
    return RedirectResponse("/learning", status_code=303)


@router.post("/learning/decision")
def learning_decision(request: Request, csrf: str = Form(""), key: str = Form(""),
                      action: str = Form(""), reason: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        learning_mod.decide(auth.conn, key, action, reason, auth.username,
                            ip=client_ip(request))
    except ValueError as exc:
        return _page(request, auth, "advanced", error=str(exc), status=400)
    return RedirectResponse("/learning?view=advanced", status_code=303)
