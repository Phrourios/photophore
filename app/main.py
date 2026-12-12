"""Photophore app factory."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import config, db as dbmod
from .auth import server_secret

BASE = Path(__file__).resolve().parent.parent
TEMPLATES = Jinja2Templates(directory=str(BASE / "templates"))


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

    from .routers import drop, ledger, optout, pages, platform, sanitize, scorecard, watch

    app.include_router(pages.router)
    app.include_router(ledger.router)
    app.include_router(scorecard.router)
    app.include_router(sanitize.router)
    app.include_router(drop.router)
    app.include_router(optout.router)
    app.include_router(watch.router)
    app.include_router(platform.router)
    return app


app = create_app()