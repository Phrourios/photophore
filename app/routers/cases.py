"""Cases pages: list, detail, state changes, tag form and timeline exports."""
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import cases as cases_mod
from .. import entities
from ..auth import Auth, check_csrf, client_ip
from ..main import TEMPLATES

router = APIRouter()


def _admin(request: Request):
    """Return (auth, None) for an admin, else (None, response to send)."""
    auth = Auth(request)
    if auth.session is None:
        return None, RedirectResponse("/login", status_code=303)
    if not auth.is_admin:
        return None, Response(status_code=404)
    return auth, None


def _describe(conn, entity_id: str) -> dict:
    row = entities.resolve(conn, entity_id)
    if row is None:
        return {"entity_id": entity_id, "label": "missing", "href": None}
    try:
        kind, pk = entities.parse_id(entity_id)
    except ValueError:
        return {"entity_id": entity_id, "label": "invalid", "href": None}
    if kind == "finding":
        return {"entity_id": entity_id, "label": f"{row['severity']} {row['title']}",
                "href": f"/findings/{pk}"}
    if kind == "event":
        return {"entity_id": entity_id,
                "label": f"{row['kind']} {row['severity']} {row['target']}: {row['summary']}",
                "href": f"/events?target={quote(str(row['target']))}"}
    if kind == "alert":
        return {"entity_id": entity_id, "label": f"{row['severity']} {row['title']}",
                "href": "/alerts"}
    if kind == "asset":
        return {"entity_id": entity_id, "label": str(row["address"]), "href": None}
    if kind == "sensor":
        return {"entity_id": entity_id, "label": f"{row['name']} ({row['kind']})",
                "href": "/sensors"}
    if kind == "case":
        return {"entity_id": entity_id, "label": str(row["title"]),
                "href": f"/cases/{pk}"}
    return {"entity_id": entity_id, "label": entity_id, "href": None}


def _list_page(request, auth, status: int = 200, state: str = "", **extra):
    st = state if state in cases_mod.STATES else ""
    ctx = {
        "auth": auth, "csrf": auth.csrf(),
        "cases": cases_mod.list_cases(auth.conn, st),
        "states": cases_mod.STATES, "state": st,
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "cases_list.html", ctx, status_code=status)


def _detail_page(request, auth, case, status: int = 200, **extra):
    conn = auth.conn
    items = []
    for it in cases_mod.list_items(conn, case["id"]):
        row = dict(it)
        row["entity"] = _describe(conn, it["entity_id"])
        items.append(row)
    ctx = {
        "auth": auth, "csrf": auth.csrf(), "case": case,
        "items": items, "notes": cases_mod.list_notes(conn, case["id"]),
        "timeline": cases_mod.timeline(conn, case["id"]),
        "indicators": cases_mod.indicators(conn, case["id"]),
        "transitions": cases_mod.TRANSITIONS.get(case["state"], ()),
        "states": cases_mod.STATES,
    }
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "cases_detail.html", ctx, status_code=status)


@router.get("/cases", response_class=HTMLResponse)
def cases_page(request: Request, state: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _list_page(request, auth, state=state)


@router.post("/cases", response_class=HTMLResponse)
def cases_create(request: Request, title: str = Form(""), csrf: str = Form("")):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        case = cases_mod.create_case(auth.conn, title, auth.username, ip=client_ip(request))
    except ValueError as exc:
        return _list_page(request, auth, error=str(exc), title=title, status=400)
    return RedirectResponse(f"/cases/{case['id']}", status_code=303)


@router.post("/cases/tag", response_class=HTMLResponse)
def cases_tag(
    request: Request,
    entity_id: str = Form(""),
    case_id: str = Form(""),
    new_title: str = Form(""),
    note: str = Form(""),
    csrf: str = Form(""),
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    eid = entity_id.strip()
    if entities.resolve(auth.conn, eid) is None:
        return Response("Unknown entity.", status_code=400)
    ip = client_ip(request)
    if case_id.strip():
        try:
            target_id = int(case_id)
        except ValueError:
            return Response("Case id is not a number.", status_code=400)
        if cases_mod.get_case(auth.conn, target_id) is None:
            return Response("Case not found.", status_code=404)
        try:
            cases_mod.add_item(auth.conn, target_id, eid, auth.username, note, ip)
        except ValueError as exc:
            return Response(str(exc), status_code=400)
        return RedirectResponse(f"/cases/{target_id}", status_code=303)
    try:
        case = cases_mod.create_case(auth.conn, new_title, auth.username, ip=ip)
    except ValueError as exc:
        return Response(str(exc), status_code=400)
    try:
        cases_mod.add_item(auth.conn, case["id"], eid, auth.username, note, ip)
    except ValueError as exc:
        return Response(str(exc), status_code=400)
    return RedirectResponse(f"/cases/{case['id']}", status_code=303)


@router.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail(request: Request, case_id: int):
    auth, deny = _admin(request)
    if deny:
        return deny
    case = cases_mod.get_case(auth.conn, case_id)
    if case is None:
        return Response(status_code=404)
    return _detail_page(request, auth, case)


@router.post("/cases/{case_id}/state", response_class=HTMLResponse)
def case_state(
    request: Request, case_id: int, new_state: str = Form(""), csrf: str = Form("")
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        cases_mod.set_state(auth.conn, case_id, new_state, auth.username, client_ip(request))
    except LookupError:
        return Response(status_code=404)
    except ValueError as exc:
        case = cases_mod.get_case(auth.conn, case_id)
        if case is None:
            return Response(status_code=404)
        return _detail_page(request, auth, case, error=str(exc), status=400)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/items", response_class=HTMLResponse)
def case_add_item(
    request: Request, case_id: int, entity_id: str = Form(""), note: str = Form(""),
    csrf: str = Form(""),
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        cases_mod.add_item(
            auth.conn, case_id, entity_id, auth.username, note, client_ip(request)
        )
    except LookupError:
        return Response(status_code=404)
    except ValueError as exc:
        case = cases_mod.get_case(auth.conn, case_id)
        if case is None:
            return Response(status_code=404)
        return _detail_page(request, auth, case, error=str(exc), status=400)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.post("/cases/{case_id}/notes", response_class=HTMLResponse)
def case_add_note(
    request: Request, case_id: int, body: str = Form(""), csrf: str = Form("")
):
    auth, deny = _admin(request)
    if deny:
        return deny
    if not check_csrf(auth.conn, auth.session["session_id"], csrf):
        return Response("CSRF check failed.", status_code=403)
    try:
        cases_mod.add_note(auth.conn, case_id, auth.username, body, client_ip(request))
    except LookupError:
        return Response(status_code=404)
    except ValueError as exc:
        case = cases_mod.get_case(auth.conn, case_id)
        if case is None:
            return Response(status_code=404)
        return _detail_page(request, auth, case, error=str(exc), status=400)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@router.get("/cases/{case_id}/timeline.jsonl")
def case_timeline_jsonl(request: Request, case_id: int):
    auth, deny = _admin(request)
    if deny:
        return deny
    if cases_mod.get_case(auth.conn, case_id) is None:
        return Response(status_code=404)
    return Response(
        cases_mod.jsonl_export(auth.conn, case_id),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="case-{case_id}-timeline.jsonl"'},
    )


@router.get("/cases/{case_id}/timeline.md")
def case_timeline_md(request: Request, case_id: int):
    auth, deny = _admin(request)
    if deny:
        return deny
    if cases_mod.get_case(auth.conn, case_id) is None:
        return Response(status_code=404)
    return Response(
        cases_mod.markdown_export(auth.conn, case_id),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="case-{case_id}-timeline.md"'},
    )
