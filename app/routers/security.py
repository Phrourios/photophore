"""Security page: admin two-step login (TOTP) and API tokens. Admin only.

Two views of the same page, chosen in a cookie like Fleet and Learning.
Basic shows the two-step login status and one link to turn it on. Advanced
shows the enrolment form, the require_2fa setting and the API token page.
"""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import api_tokens as tokens_mod
from .. import audit as audit_mod
from .. import db as dbmod
from .. import mfa
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()

VIEW_COOKIE = "pp_security_view"
VIEWS = ("basic", "advanced")


def _view(request: Request, asked: str) -> str:
    if asked in VIEWS:
        return asked
    saved = request.cookies.get(VIEW_COOKIE, "")
    return saved if saved in VIEWS else "basic"


def _page(request, auth, view: str, status: int = 200, **extra):
    enrolled = mfa.has_confirmed_totp(auth.conn, auth.user_id)
    ctx = {
        "auth": auth, "csrf": auth.csrf(), "view": view,
        "enrolled": enrolled,
        "codes_left": mfa.recover_codes_left(auth.conn, auth.user_id),
        "require_2fa": dbmod.setting(auth.conn, mfa.REQUIRE_2FA_SETTING) == "1",
        "scopes": tokens_mod.SCOPES,
        "tokens": tokens_mod.list_tokens(auth.conn) if view == "advanced" else [],
        "default_days": tokens_mod.DEFAULT_DAYS,
        "max_days": tokens_mod.MAX_DAYS,
    }
    ctx.update(extra)
    resp = TEMPLATES.TemplateResponse(request, "security.html", ctx, status_code=status)
    resp.set_cookie(VIEW_COOKIE, view, max_age=365 * 86400, samesite="lax",
                    httponly=True, secure=request.url.scheme == "https")
    return resp


@router.get("/security", response_class=HTMLResponse)
def security_page(request: Request, view: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _page(request, auth, _view(request, view))


# --- two-step login -------------------------------------------------------

@router.post("/security/2fa/start", response_class=HTMLResponse)
def totp_start(request: Request, csrf: str = Form(""), view: str = Form("advanced")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        secret, uri = mfa.start_enrollment(auth.conn, auth.user_id, auth.username)
    except ValueError as exc:
        return _page(request, auth, "advanced", error=str(exc), status=400)
    return _page(request, auth, "advanced", pending={"secret": secret, "uri": uri})


@router.post("/security/2fa/confirm", response_class=HTMLResponse)
def totp_confirm(request: Request, csrf: str = Form(""), code: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    codes = mfa.confirm_enrollment(auth.conn, auth.user_id, code)
    if codes is None:
        return _page(request, auth, "advanced", status=400,
                     error="That code did not match. Check the clock on the device and try again.")
    audit_mod.record(auth.conn, auth.username, "auth.2fa_enrolled", auth.username,
                     None, client_ip(request))
    return _page(request, auth, "advanced", new_recovery_codes=codes)


@router.post("/security/2fa/require")
def totp_require(request: Request, csrf: str = Form(""), enabled: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    on = enabled == "1"
    dbmod.set_setting(auth.conn, mfa.REQUIRE_2FA_SETTING, "1" if on else "0")
    audit_mod.record(auth.conn, auth.username, "auth.require_2fa_changed", auth.username,
                     {"enabled": on}, client_ip(request))
    return RedirectResponse("/security?view=advanced", status_code=303)


# --- API tokens -----------------------------------------------------------

@router.post("/security/tokens", response_class=HTMLResponse)
def token_create(
    request: Request,
    csrf: str = Form(""),
    name: str = Form(""),
    scopes: list[str] = Form([]),
    days: int = Form(tokens_mod.DEFAULT_DAYS),
    sources: str = Form(""),
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    form = {"name": name, "scopes": scopes, "days": days, "sources": sources}
    try:
        created = tokens_mod.create_token(auth.conn, auth.user_id, name, scopes, days, sources)
    except ValueError as exc:
        return _page(request, auth, "advanced", error=str(exc), form=form, status=400)
    audit_mod.record(auth.conn, auth.username, "api_token.created", created["prefix"],
                     {"name": created["name"], "scopes": created["scopes"],
                      "expires_at": created["expires_at"], "sources": created["sources"]},
                     client_ip(request))
    return _page(request, auth, "advanced", new_token=created)


@router.post("/security/tokens/{token_id}/revoke")
def token_revoke(request: Request, token_id: int, csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    row = auth.conn.execute("SELECT prefix FROM api_tokens WHERE id=?", (token_id,)).fetchone()
    if not tokens_mod.revoke_token(auth.conn, token_id):
        return Response(status_code=404)
    audit_mod.record(auth.conn, auth.username, "api_token.revoked",
                     row["prefix"] if row else str(token_id), None, client_ip(request))
    return RedirectResponse("/security?view=advanced", status_code=303)
