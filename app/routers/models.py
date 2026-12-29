"""Models page: model artifacts, approvals and integrity findings. Admin only.

The page shows hashes and metadata that the host sensor reported. It never
shows template text, model bytes or credentials. Approve and unapprove write
audit rows and the approval HMAC is checked on every read.
"""
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import model_integrity as model_mod
from .. import platform_store as store
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()


def _page(request, auth, status: int = 200, **extra):
    conn = auth.conn
    store.maybe_prune(conn)
    rows = model_mod.artifact_rows(conn)
    rows.sort(key=lambda r: (r["host"], r["path"]))
    ctx = {
        "auth": auth, "csrf": auth.csrf(), "artifacts": rows,
        "approval_errors": 0,
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "models.html", ctx, status_code=status)


@router.get("/models", response_class=HTMLResponse)
def models_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _page(request, auth)


@router.post("/models/approve")
def models_approve(request: Request, host: str = Form(""), path: str = Form(""),
                   model_id: str = Form(""), action: str = Form("approve"),
                   csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        if action == "unapprove":
            model_mod.unapprove(auth.conn, host.strip(), path.strip(), auth.username,
                                client_ip(request))
        else:
            model_mod.approve(auth.conn, host.strip(), path.strip(), model_id.strip(),
                              auth.username, client_ip(request))
    except ValueError as exc:
        return _page(request, auth, status=400, error=str(exc))
    return RedirectResponse("/models", status_code=303)
