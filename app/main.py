"""Photophore app factory."""
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import config, db as dbmod
from .auth import server_secret

BASE = Path(__file__).resolve().parent.parent
TEMPLATES = Jinja2Templates(directory=str(BASE / "templates"))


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


@asynccontextmanager
async def lifespan(app: FastAPI):
    dbmod.init_schema()
    conn = dbmod.get_conn()
    server_secret(conn)  # generate once, store in settings
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="Photophore", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
    TEMPLATES.env.globals["app_name"] = "Photophore"
    from .alerts import unread_count as _unread_alerts
    TEMPLATES.env.globals["unread_alerts"] = _unread_alerts

    from .routers import drop, integrations, ledger, optout, pages, platform, sanitize, scorecard, watch

    app.include_router(pages.router)
    app.include_router(ledger.router)
    app.include_router(scorecard.router)
    app.include_router(sanitize.router)
    app.include_router(drop.router)
    app.include_router(optout.router)
    app.include_router(watch.router)
    app.include_router(platform.router)
    app.include_router(integrations.router)
    return app


app = create_app()