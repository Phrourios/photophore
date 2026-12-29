"""Photophore app factory."""
import hashlib
import logging
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import config, db as dbmod
from . import mfa
from . import ui as _ui
from .auth import issue_setup_token, request_is_tls, request_session_token, server_secret

BASE = Path(__file__).resolve().parent.parent
TEMPLATES = Jinja2Templates(directory=str(BASE / "templates"))

log = logging.getLogger("photophore.startup")


def human_age(value) -> str:
    """A UTC timestamp or Unix time as a short relative age, such as '3 h ago'."""
    if value is None or value == "":
        return "never"
    if isinstance(value, (int, float)):
        stamp = float(value)
    else:
        try:
            stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return ""
    delta = time.time() - stamp
    if delta < 0:
        delta = 0
    if delta < 60:
        return "just now"
    if delta < 3600:
        return f"{int(delta // 60)} min ago"
    if delta < 86400:
        return f"{int(delta // 3600)} h ago"
    return f"{int(delta // 86400)} d ago"


TEMPLATES.env.filters["age"] = human_age
TEMPLATES.env.filters["utc_stamp"] = _ui.utc_stamp
TEMPLATES.env.filters["age_compact"] = _ui.age_compact
TEMPLATES.env.filters["interval_text"] = _ui.interval_text
TEMPLATES.env.filters["kind_label"] = _ui.kind_label
TEMPLATES.env.filters["age_short"] = _ui.age_short
TEMPLATES.env.filters["short_path"] = _ui.short_path
TEMPLATES.env.filters["home_user"] = _ui.home_user
TEMPLATES.env.filters["strip_target"] = _ui.strip_target
TEMPLATES.env.globals["query_url"] = _ui.query_url
TEMPLATES.env.globals["utc_clock_now"] = _ui.utc_clock_now
TEMPLATES.env.globals["utc_now_iso"] = _ui.utc_now_iso


def _connect_sources() -> str:
    """'self' plus each declared browser egress host (the scorecard breach lookup)."""
    hosts = " ".join(f"https://{h}" for h in sorted(config.BROWSER_EGRESS))
    return f"'self' {hosts}".strip()


def _security_headers(request, response, nonce: str) -> None:
    csp = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        f"connect-src {_connect_sources()}; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "worker-src 'self'; "
        "manifest-src 'self'"
    )
    response.headers["Content-Security-Policy"] = csp
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if request_is_tls(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"


@asynccontextmanager
async def lifespan(app: FastAPI):
    dbmod.init_schema()
    conn = dbmod.get_conn()
    server_secret(conn)  # generate once, store in settings
    token = issue_setup_token(conn)
    if token is not None:
        # Printed once per start while no admin exists. Only the hash is kept.
        app.state.setup_token = token
        log.warning(
            "Photophore first-run setup token: %s  (open /setup and paste it; it is not shown again)",
            token,
        )
    else:
        app.state.setup_token = None
    yield


def _suite(conn) -> list[dict]:
    """The companion tools for the sidebar: name, last run state, and where to open them.

    A tool with a ui_url setting opens its own UI; otherwise the link goes to
    its card on the Integrations page. Read only, one row per tool.
    """
    from . import integrations as integ
    from . import platform_store as store

    out = []
    for key, title in (("repograph", "PhrourRepograph"), ("exploitgraph", "ExploitGraph")):
        if key not in integ.REGISTRY:
            continue
        run = store.last_integration_run(conn, key) or {}
        status = run.get("status") or "never"
        state = {"ok": "up", "error": "error", "unavailable": "never"}.get(status, "stale")
        url = str(integ.settings_for(conn, key).get("ui_url") or "").strip()
        external = url.startswith(("http://", "https://"))
        out.append({"key": key, "title": title, "state": state, "status": status,
                    "url": url if external else f"/integrations#{key}", "external": external})
    return out


def create_app() -> FastAPI:
    app = FastAPI(title="Photophore", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
    TEMPLATES.env.globals["app_name"] = "Photophore"
    from .alerts import unread_count as _unread_alerts
    TEMPLATES.env.globals["unread_alerts"] = _unread_alerts
    from .version import VERSION as _version
    TEMPLATES.env.globals["app_version"] = _version
    TEMPLATES.env.globals["suite"] = _suite
    from . import outbox as _outbox
    from . import platform_store as _store
    TEMPLATES.env.globals["pulse_sensors"] = _store.sensor_status
    TEMPLATES.env.globals["live_cursor"] = _outbox.max_id
    from . import learning as _learning
    TEMPLATES.env.globals["learning_state"] = _learning.state
    from . import findings as _findings
    TEMPLATES.env.globals["rules_are_stale"] = _findings.rules_stale
    TEMPLATES.env.globals["open_high_findings"] = _findings.open_high_count
    from .alerts import inbox_summary as _inbox_summary
    TEMPLATES.env.globals["alerts_summary"] = _inbox_summary

    from . import decisions as _decisions
    TEMPLATES.env.globals["decision_queue"] = _decisions.queue
    from .routers import decisions as decision_routes
    from .routers import (activity, api_v1, cases as cases_routes, drop, fleet, integrations, ledger,
                          learning as learning_routes, live, models as models_routes, optout, pages,
                          platform, sanitize, scorecard, security as security_routes, watch)

    def case_choices(conn) -> list[dict]:
        from . import cases as cases_mod
        return [{"id": c["id"], "title": c["title"], "state": c["state"]}
                for c in cases_mod.list_cases(conn)]
    TEMPLATES.env.globals["case_choices"] = case_choices

    app.include_router(pages.router)
    app.include_router(cases_routes.router)
    app.include_router(ledger.router)
    app.include_router(scorecard.router)
    app.include_router(sanitize.router)
    app.include_router(drop.router)
    app.include_router(optout.router)
    app.include_router(watch.router)
    app.include_router(platform.router)
    app.include_router(decision_routes.router)
    app.include_router(learning_routes.router)
    app.include_router(fleet.router)
    app.include_router(integrations.router)
    app.include_router(live.router)
    app.include_router(activity.router)
    app.include_router(models_routes.router)
    app.include_router(security_routes.router)
    app.include_router(api_v1.router)

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def manifest():
        return FileResponse(
            BASE / "static" / "manifest.webmanifest",
            media_type="application/manifest+json",
        )

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        # Browsers and PWA installers ask for /favicon.ico at the root.
        return FileResponse(BASE / "static" / "icons" / "favicon.ico", media_type="image/x-icon")

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker():
        # Root scope: the worker controls /dashboard and the rest of the app.
        return FileResponse(
            BASE / "static" / "sw.js",
            media_type="text/javascript",
            headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
        )

    @app.middleware("http")
    async def second_factor_gate(request, call_next):
        path = request.url.path
        open_paths = ("/static/", "/login", "/setup", "/logout", "/security",
                      "/api/v1", "/favicon.ico", "/manifest.webmanifest", "/sw.js")
        if not path.startswith(open_paths):
            token = request_session_token(request)
            if token:
                conn = dbmod.get_conn()
                if dbmod.setting(conn, mfa.REQUIRE_2FA_SETTING) == "1":
                    row = conn.execute(
                        "SELECT u.id AS user_id, u.is_admin FROM sessions s "
                        "JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",
                        (hashlib.sha256(token.encode()).hexdigest(),),
                    ).fetchone()
                    if (row and row["is_admin"]
                            and not mfa.has_confirmed_totp(conn, row["user_id"])):
                        return RedirectResponse("/security", status_code=303)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request, call_next):
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce
        response = await call_next(request)
        _security_headers(request, response, nonce)
        return response

    return app


app = create_app()
