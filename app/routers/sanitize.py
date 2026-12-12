"""Sanitize page. All work happens in the browser; the server only serves it."""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..auth import Auth
from ..main import TEMPLATES

router = APIRouter()


@router.get("/sanitize", response_class=HTMLResponse)
def sanitize_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    return TEMPLATES.TemplateResponse(request, "sanitize.html", {"auth": auth, "csrf": auth.csrf()})