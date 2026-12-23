"""Decision pages: the queue, ledger proposals, engagements and one export.

Admin only, with the same session, CSRF and audit rules as the other finding
actions in platform.py.
"""
import json

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import appendix, decisions, engagements
from .. import findings as findings_mod
from .. import learning as learning_mod
from .. import ui as ui_mod
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin, _finding_response

router = APIRouter()

# Form choices for the end of a decision. "" is no end date.
WHOLE_ADDRESS = "known-address"
MAX_LISTED = 500


def _post(request: Request, csrf: str):
    """Return (auth, None) for an admin with a good CSRF token."""
    auth, deny = _admin(request)
    if deny:
        return None, deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return None, Response("CSRF check failed.", status_code=403)
    return auth, None


def end_date(days: str) -> str:
    """The end of a decision from the form's number of days."""
    text = str(days or "").strip()
    if not text:
        return ""
    if not text.isdigit() or not 1 <= int(text) <= decisions.MAX_EXPIRY_DAYS:
        raise ValueError(f"the end must be 1 to {decisions.MAX_EXPIRY_DAYS} days from now")
    return learning_mod._iso(learning_mod._now() + int(text) * decisions.DAY)


def _page(request, auth, status: int = 200, **extra):
    conn = auth.conn
    queue = decisions.queue(conn)
    findings_mod.decorate(conn, queue[:MAX_LISTED])
    ui_mod.finding_targets(conn, queue[:MAX_LISTED])
    ledgers = decisions.ledgers(conn)
    ctx = {
        "auth": auth, "csrf": auth.csrf(), "queue": queue[:MAX_LISTED], "total": len(queue),
        "overdue": sum(1 for f in queue if f["overdue"]), "hours": decisions.hours(conn),
        "ledgers": ledgers, "listed": MAX_LISTED, "rules": decisions.address_rules(conn),
        "learning": learning_mod.mode_of(conn) == learning_mod.MODE_LEARNING,
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "decisions.html", ctx, status_code=status)


@router.get("/decisions", response_class=HTMLResponse)
def decisions_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    findings_mod.derive(auth.conn)
    return _page(request, auth)


@router.post("/findings/decide")
def finding_decide(request: Request, finding_pk: int = Form(...), decision: str = Form(""),
                   reason: str = Form(""), expires_days: str = Form(""), csrf: str = Form("")):
    auth, deny = _post(request, csrf)
    if deny:
        return deny
    whole = decision == WHOLE_ADDRESS
    try:
        decisions.decide(auth.conn, finding_pk, decisions.KNOWN_DEVICE if whole else decision, reason,
                         auth.username, end_date(expires_days), whole_address=whole, ip=client_ip(request))
    except LookupError:
        return Response(status_code=404)
    except ValueError as exc:
        return _finding_response(request, auth, finding_pk, status=400, error=str(exc))
    return RedirectResponse(f"/findings/{finding_pk}", status_code=303)


@router.post("/findings/accept-proposal")
def finding_accept_proposal(request: Request, finding_pk: int = Form(...), token: str = Form(""),
                            csrf: str = Form("")):
    auth, deny = _post(request, csrf)
    if deny:
        return deny
    out = decisions.accept(auth.conn, {finding_pk: token}, auth.username, ip=client_ip(request))
    if out["changed"]:
        return _finding_response(request, auth, finding_pk, status=409,
                                 error="The proposal changed or was withdrawn. Read it again.")
    return RedirectResponse(f"/findings/{finding_pk}", status_code=303)


@router.post("/decisions/accept-ledger", response_class=HTMLResponse)
def decisions_accept_ledger(request: Request, item: list[str] = Form(default=[]), csrf: str = Form("")):
    """Accept the proposals that the page listed, and no others."""
    auth, deny = _post(request, csrf)
    if deny:
        return deny
    wanted = {}
    for text in item[:MAX_LISTED]:
        pk, _, token = text.partition(":")
        if pk.isdigit() and len(pk) < 16:
            wanted[int(pk)] = token
    if not wanted:
        return _page(request, auth, status=400, error="No proposal was listed, so nothing was accepted.")
    out = decisions.accept(auth.conn, wanted, auth.username, ip=client_ip(request))
    if out["changed"]:
        return _page(request, auth, status=409, error=(
            f"{len(out['accepted'])} accepted. {len(out['changed'])} changed or went away after the page "
            "was loaded and were not accepted. Read them again."))
    return RedirectResponse("/decisions", status_code=303)


@router.post("/decisions/end-address")
def decisions_end_address(request: Request, address: str = Form(""), csrf: str = Form("")):
    auth, deny = _post(request, csrf)
    if deny:
        return deny
    try:
        decisions.end_address(auth.conn, address, auth.username, client_ip(request))
    except LookupError:
        return Response(status_code=404)
    return RedirectResponse("/decisions", status_code=303)


@router.post("/decisions/hours", response_class=HTMLResponse)
def decisions_hours(request: Request, high: int = Form(...), medium: int = Form(...), csrf: str = Form("")):
    auth, deny = _post(request, csrf)
    if deny:
        return deny
    try:
        decisions.set_hours(auth.conn, high, medium, auth.username, client_ip(request))
    except ValueError as exc:
        return _page(request, auth, status=400, error=str(exc))
    return RedirectResponse("/decisions", status_code=303)


@router.get("/findings/{finding_pk}/appendix.md")
def finding_appendix(request: Request, finding_pk: int):
    auth, deny = _admin(request)
    if deny:
        return deny
    try:
        text = appendix.markdown(auth.conn, finding_pk)
    except LookupError:
        return Response(status_code=404)
    return Response(text, media_type="text/markdown; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="finding-{finding_pk}.md"'})


@router.get("/engagements", response_class=HTMLResponse)
def engagements_page(request: Request, slug: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    read = engagements.sync(auth.conn)
    chosen, rows = None, []
    if slug:
        chosen = engagements.get(auth.conn, slug)
        if chosen is None:
            return Response(status_code=404)
        rows = engagements.findings_in(auth.conn, chosen)
        findings_mod.decorate(auth.conn, rows)
        ui_mod.finding_targets(auth.conn, rows)
    return TEMPLATES.TemplateResponse(request, "engagements.html", {
        "auth": auth, "csrf": auth.csrf(), "engagements": engagements.listing(auth.conn),
        "errors": read["errors"], "present": read["present"], "chosen": chosen, "items": rows,
    })


@router.get("/engagements/scope.json")
def engagements_scope(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    doc = engagements.scope_seed(auth.conn)
    return Response(json.dumps(doc, indent=2) + "\n", media_type="application/json", headers={
        "Content-Disposition": f'attachment; filename="{doc["slug"]}.json"'})
