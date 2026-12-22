"""The network ledger page: every outbound call this instance made for you."""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import config
from ..auth import Auth
from ..main import TEMPLATES

router = APIRouter()


@router.get("/ledger", response_class=HTMLResponse)
def ledger_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    if auth.is_admin:
        rows = auth.conn.execute(
            "SELECT l.*, u.username FROM ledger l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 500"
        ).fetchall()
    else:
        rows = auth.conn.execute(
            "SELECT l.*, '' AS username FROM ledger l WHERE l.user_id=? ORDER BY l.id DESC LIMIT 500",
            (auth.user_id,),
        ).fetchall()
    return TEMPLATES.TemplateResponse(request, "ledger.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": rows,
        "egress_hosts": config.EGRESS_ALLOWLIST, "browser_egress": config.BROWSER_EGRESS,
    })