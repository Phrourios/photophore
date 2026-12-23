"""AI activity page. Admin only, read only."""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from .. import activity as activity_mod
from .. import automations as automations_mod
from .. import platform_store as store
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()


@router.get("/activity", response_class=HTMLResponse)
def activity_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    store.maybe_prune(auth.conn)
    return TEMPLATES.TemplateResponse(request, "activity.html", {
        "auth": auth, "csrf": auth.csrf(), "sensors": activity_mod.sensors(auth.conn),
        "changes": activity_mod.changes(auth.conn), "callers": activity_mod.callers(auth.conn),
        "days": activity_mod.CALLER_DAYS,
    })


@router.get("/automations", response_class=HTMLResponse)
def automations_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    store.maybe_prune(auth.conn)
    return TEMPLATES.TemplateResponse(request, "automations.html", {
        "auth": auth, "csrf": auth.csrf(), **automations_mod.register(auth.conn), "uses": automations_mod.USES,
        "cloud": automations_mod.cloud_callers(auth.conn), "network": automations_mod.network_hosts(auth.conn),
        "days": automations_mod.SEEN_DAYS,
    })
