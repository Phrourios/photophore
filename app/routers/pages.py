"""Pages: setup, login, register, logout, dashboard."""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import config, db as dbmod
from .. import platform_store as store
from .. import findings as findings_mod
from ..auth import (Auth, change_password, check_csrf, create_session, create_user,
                    csrf_ok, delete_session, valid_username)
from ..main import TEMPLATES

router = APIRouter()


def _first_run(conn) -> bool:
    return dbmod.setting(conn, "first_run_done") != "1"


@router.get("/", response_class=HTMLResponse)
def index(request: Request):
    auth = Auth(request)
    if _first_run(auth.conn):
        return RedirectResponse("/setup", status_code=303)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request):
    auth = Auth(request)
    if not _first_run(auth.conn):
        return RedirectResponse("/login", status_code=303)
    return TEMPLATES.TemplateResponse(request, "setup.html", {"csrf": ""})


@router.post("/setup", response_class=HTMLResponse)
def setup_post(request: Request, username: str = Form(...), password: str = Form(...), confirm: str = Form(...)):
    auth = Auth(request)
    if not _first_run(auth.conn):
        return RedirectResponse("/login", status_code=303)
    error = None
    if not valid_username(username):
        error = "Username must be 3-32 chars: a-z, 0-9, dot, underscore, dash."
    elif len(password) < config.MIN_PASSWORD_LEN:
        error = f"Password must be at least {config.MIN_PASSWORD_LEN} characters."
    elif password != confirm:
        error = "Passwords do not match."
    if error:
        return TEMPLATES.TemplateResponse(request, "setup.html", {"csrf": "", "error": error, "username": username})

    create_user(auth.conn, username, password, is_admin=1)
    dbmod.set_setting(auth.conn, "first_run_done", "1")
    # log the new admin straight in
    token = create_session(auth.conn, auth.conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"], request.headers.get("user-agent", ""))
    resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie(config.SESSION_COOKIE, token, httponly=True, samesite="lax", max_age=config.SESSION_DAYS * 86400)
    return resp


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    auth = Auth(request)
    if _first_run(auth.conn):
        return RedirectResponse("/setup", status_code=303)
    if auth.session is not None:
        return RedirectResponse("/dashboard", status_code=303)
    return TEMPLATES.TemplateResponse(request, "login.html", {})


@router.post("/login", response_class=HTMLResponse)
def login_post(request: Request, username: str = Form(...), password: str = Form(...)):
    from ..auth import authenticate

    auth = Auth(request)
    if _first_run(auth.conn):
        return RedirectResponse("/setup", status_code=303)
    user = authenticate(auth.conn, username, password)
    if user is None:
        return TEMPLATES.TemplateResponse(request, "login.html", {"error": "Wrong username or password.", "username": username})
    token = create_session(auth.conn, user["id"], request.headers.get("user-agent", ""))
    resp = RedirectResponse("/dashboard", status_code=303)
    resp.set_cookie(config.SESSION_COOKIE, token, httponly=True, samesite="lax", max_age=config.SESSION_DAYS * 86400)
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return HTMLResponse("CSRF check failed.", status_code=403)
    delete_session(auth.conn, request.cookies.get(config.SESSION_COOKIE, ""))
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(config.SESSION_COOKIE)
    return resp


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    auth = Auth(request)
    if _first_run(auth.conn):
        return RedirectResponse("/setup", status_code=303)
    if dbmod.setting(auth.conn, "allow_register") != "1":
        return HTMLResponse("Registration is disabled on this instance.", status_code=403)
    return TEMPLATES.TemplateResponse(request, "register.html", {"csrf": auth.csrf()})


@router.post("/register", response_class=HTMLResponse)
def register_post(request: Request, username: str = Form(...), password: str = Form(...), confirm: str = Form(...)):
    auth = Auth(request)
    if dbmod.setting(auth.conn, "allow_register") != "1":
        return HTMLResponse("Registration is disabled on this instance.", status_code=403)
    error = None
    if not valid_username(username):
        error = "Username must be 3-32 chars: a-z, 0-9, dot, underscore, dash."
    elif len(password) < config.MIN_PASSWORD_LEN:
        error = f"Password must be at least {config.MIN_PASSWORD_LEN} characters."
    elif password != confirm:
        error = "Passwords do not match."
    elif auth.conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        error = "That username is taken."
    if error:
        return TEMPLATES.TemplateResponse(request, "register.html", {"csrf": auth.csrf(), "error": error, "username": username})
    create_user(auth.conn, username, password, is_admin=0)
    return RedirectResponse("/login", status_code=303)


@router.post("/api/account/password")
async def change_password_route(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    body = await request.json()
    ok, err = change_password(
        auth.conn, auth.user_id, body.get("current") or "", body.get("new") or ""
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=400)
    return JSONResponse({"ok": True})


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    conn = auth.conn
    latest_audit = conn.execute(
        "SELECT id, ts, score FROM audits WHERE user_id=? ORDER BY id DESC LIMIT 1", (auth.user_id,)
    ).fetchone()
    counts = {
        "drops": conn.execute("SELECT COUNT(*) c FROM drops WHERE user_id=?", (auth.user_id,)).fetchone()["c"],
        "optouts_todo": conn.execute("SELECT COUNT(*) c FROM optouts WHERE user_id=? AND status='todo'", (auth.user_id,)).fetchone()["c"],
        "watch_targets": conn.execute("SELECT COUNT(*) c FROM watch_targets WHERE user_id=?", (auth.user_id,)).fetchone()["c"],
        "ledger_rows": conn.execute("SELECT COUNT(*) c FROM ledger WHERE user_id=?", (auth.user_id,)).fetchone()["c"],
    }
    overview = findings = None
    finding_sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    if auth.is_admin:
        store.maybe_prune(conn)  # at most once per hour, see platform_store
        overview = store.overview(conn)
        findings_mod.derive(conn)
        findings = findings_mod.list_findings(conn, state=findings_mod.STATE_OPEN)
        for f in findings:
            finding_sev[f["severity"]] = finding_sev.get(f["severity"], 0) + 1
    return TEMPLATES.TemplateResponse(
        request,
        "dashboard.html",
        {
            "auth": auth,
            "csrf": auth.csrf(),
            "latest_audit": latest_audit,
            "counts": counts,
            "overview": overview,
            "findings": findings,
            "finding_sev": finding_sev,
            "egress_hosts": config.EGRESS_ALLOWLIST,
            "browser_egress": config.BROWSER_EGRESS,
        },
    )