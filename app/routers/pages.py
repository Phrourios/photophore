"""Pages: setup, login, register, logout, dashboard."""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .. import config, console_views, db as dbmod, decisions
from .. import audit as audit_mod
from .. import mfa
from .. import platform_store as store
from .. import findings as findings_mod
from .. import ui as ui_mod
from ..auth import (Auth, authenticate, change_password, check_csrf, clear_login_failures,
                    clear_session_cookie, clear_setup_token, client_ip, create_session,
                    create_user, csrf_ok, delete_session, locked_usernames, login_locked,
                    record_login_failure, request_session_token, set_session_cookie,
                    unlock_username, valid_username, verify_setup_token)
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
def setup_post(request: Request, username: str = Form(...), password: str = Form(...),
               confirm: str = Form(...), token: str = Form("")):
    auth = Auth(request)
    if not _first_run(auth.conn):
        return RedirectResponse("/login", status_code=303)
    error = None
    if not verify_setup_token(auth.conn, token):
        error = "Setup token is wrong. It is printed once in the server log at startup."
    elif not valid_username(username):
        error = "Username must be 3-32 chars: a-z, 0-9, dot, underscore, dash."
    elif len(password) < config.MIN_PASSWORD_LEN:
        error = f"Password must be at least {config.MIN_PASSWORD_LEN} characters."
    elif password != confirm:
        error = "Passwords do not match."
    if error:
        return TEMPLATES.TemplateResponse(
            request, "setup.html", {"csrf": "", "error": error, "username": username}
        )

    create_user(auth.conn, username, password, is_admin=1)
    dbmod.set_setting(auth.conn, "first_run_done", "1")
    clear_setup_token(auth.conn)
    audit_mod.record(auth.conn, "system", "user.created", username,
                     {"source": "setup"}, client_ip(request))
    audit_mod.record(auth.conn, "system", "setup.done", "", None, client_ip(request))
    # log the new admin straight in
    token_row = auth.conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    session_token = create_session(auth.conn, token_row["id"], request.headers.get("user-agent", ""))
    resp = RedirectResponse("/dashboard", status_code=303)
    set_session_cookie(resp, request, session_token)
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
    auth = Auth(request)
    if _first_run(auth.conn):
        return RedirectResponse("/setup", status_code=303)
    ip = client_ip(request)
    locked = login_locked(auth.conn, username, ip)
    # Run the hash check even when locked, so a locked reply takes the same time.
    user = authenticate(auth.conn, username, password)
    if locked:
        audit_mod.record(auth.conn, username or "system", "login.locked", username,
                         None, ip)
        minutes = config.LOGIN_WINDOW_MINUTES
        return TEMPLATES.TemplateResponse(
            request,
            "login.html",
            {
                "error": f"Too many failed sign-in attempts. Try again in {minutes} minutes, or ask an admin to unlock the account.",
                "username": username,
            },
        )
    if user is None:
        record_login_failure(auth.conn, username, ip)
        audit_mod.record(auth.conn, username or "system", "login.failed", username,
                         None, ip)
        return TEMPLATES.TemplateResponse(request, "login.html", {"error": "Wrong username or password.", "username": username})
    clear_login_failures(auth.conn, username, ip)
    if mfa.has_confirmed_totp(auth.conn, user["id"]):
        challenge = mfa.create_challenge(auth.conn, user["id"], ip)
        return TEMPLATES.TemplateResponse(
            request, "login_2fa.html", {"challenge": challenge, "username": username}
        )
    token = create_session(auth.conn, user["id"], request.headers.get("user-agent", ""))
    audit_mod.record(auth.conn, username, "login.success", username, None, ip)
    resp = RedirectResponse("/dashboard", status_code=303)
    set_session_cookie(resp, request, token)
    return resp


@router.post("/login/2fa", response_class=HTMLResponse)
def login_2fa_post(request: Request, challenge: str = Form(""), code: str = Form("")):
    auth = Auth(request)
    ip = client_ip(request)
    row = mfa.read_challenge(auth.conn, challenge)
    if row is None:
        return TEMPLATES.TemplateResponse(
            request, "login.html",
            {"error": "Sign-in expired. Enter your username and password again."},
        )
    username = row["username"]
    if login_locked(auth.conn, username, ip):
        audit_mod.record(auth.conn, username, "login.locked", username, None, ip)
        minutes = config.LOGIN_WINDOW_MINUTES
        return TEMPLATES.TemplateResponse(
            request, "login_2fa.html",
            {"challenge": challenge, "username": username,
             "error": f"Too many failed sign-in attempts. Try again in {minutes} minutes, or ask an admin to unlock the account."},
        )
    ok = mfa.verify_login(auth.conn, row["user_id"], code)
    method = "totp"
    if not ok and mfa.use_recovery_code(auth.conn, row["user_id"], code):
        ok = True
        method = "recovery"
    if not ok:
        record_login_failure(auth.conn, username, ip)
        audit_mod.record(auth.conn, username, "auth.2fa_failed", username, None, ip)
        return TEMPLATES.TemplateResponse(
            request, "login_2fa.html",
            {"challenge": challenge, "username": username,
             "error": "Wrong code. Enter the six-digit code or one recovery code."},
        )
    mfa.delete_challenge(auth.conn, challenge)
    clear_login_failures(auth.conn, username, ip)
    token = create_session(auth.conn, row["user_id"], request.headers.get("user-agent", ""))
    audit_mod.record(auth.conn, username, "login.success", username, {"method": method}, ip)
    if method == "recovery":
        audit_mod.record(auth.conn, username, "auth.recovery_used", username, None, ip)
    resp = RedirectResponse("/dashboard", status_code=303)
    set_session_cookie(resp, request, token)
    return resp


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return HTMLResponse("CSRF check failed.", status_code=403)
    audit_mod.record(auth.conn, auth.username, "logout", auth.username, None,
                     client_ip(request))
    delete_session(auth.conn, request_session_token(request))
    resp = RedirectResponse("/login", status_code=303)
    clear_session_cookie(resp, request)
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
    audit_mod.record(auth.conn, auth.username, "user.created", username,
                     {"source": "register"}, client_ip(request))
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
        auth.conn, auth.user_id, body.get("current") or "", body.get("new") or "",
        keep_session_id=auth.session["session_id"],
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=400)
    audit_mod.record(auth.conn, auth.username, "password.changed", auth.username,
                     None, client_ip(request))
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
    overview = findings = truths = trend = None
    queue: list[dict] = []
    finding_sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    if auth.is_admin:
        store.maybe_prune(conn)  # at most once per hour, see platform_store
        overview = store.overview(conn)
        findings_mod.derive(conn)
        findings = findings_mod.list_findings(conn, state=findings_mod.STATE_OPEN)
        for row in conn.execute(
            "SELECT severity, COUNT(*) AS n FROM findings WHERE state=? GROUP BY severity",
            (findings_mod.STATE_OPEN,),
        ):
            finding_sev[row["severity"]] = row["n"]
        ui_mod.finding_targets(conn, findings)
        queue = decisions.queue(conn)
        ui_mod.finding_targets(conn, queue[:6])
        truths = _truths(conn)
        trend = console_views.trend(conn)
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
            "queue": queue,
            "finding_total": sum(finding_sev.values()),
            "finding_sev": finding_sev,
            "truths": truths,
            "trend": trend,
            "egress_hosts": config.EGRESS_ALLOWLIST,
            "browser_egress": config.BROWSER_EGRESS,
            "locked_users": locked_usernames(conn) if auth.is_admin else [],
        },
    )


def _truths(conn) -> dict:
    """The three truths on one strip: observed, declared, reachable.

    Observed comes from the scanner inventory, declared from the last
    PhrourRepograph run, reachable from the last ExploitGraph run. A tool that
    has not run shows as not run, never as zero.
    """
    hosts = store.current_inventory(conn)
    observed = {"hosts": len(hosts), "ports": sum(len(h["ports"]) for h in hosts)}
    rg = store.last_integration_run(conn, "repograph") or {}
    rgs = rg.get("summary") or {}
    fleet = rgs.get("fleet") or {}
    declared = None
    if rg:
        inventories = len(fleet.get("inventories") or []) + (1 if rgs.get("declared") else 0)
        declared = {"status": rg.get("status"), "inventories": inventories,
                    "bindings": (rgs.get("declared") or {}).get("bindings", 0)
                    + sum(i.get("bindings", 0) for i in fleet.get("inventories") or []),
                    "undeclared": rgs.get("undeclared_total"), "teams": len(fleet.get("teams_seen") or {})}
    eg = store.last_integration_run(conn, "exploitgraph") or {}
    egs = eg.get("summary") or {}
    reachable = None
    if eg:
        counts = egs.get("counts") or {}
        reachable = {"status": eg.get("status"), "reachable": counts.get("reachable", 0),
                     "installed": counts.get("installed", 0), "reason": egs.get("reason", "")}
    return {"observed": observed, "declared": declared, "reachable": reachable}


@router.post("/admin/unlock")
def admin_unlock(request: Request, username: str = Form(...), csrf: str = Form("")):
    """Clear the login throttle for one username. Admin only."""
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    if not auth.is_admin:
        return Response(status_code=404)
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return HTMLResponse("CSRF check failed.", status_code=403)
    unlock_username(auth.conn, username)
    audit_mod.record(auth.conn, auth.username, "account.unlocked", username,
                     None, client_ip(request))
    return RedirectResponse("/dashboard", status_code=303)