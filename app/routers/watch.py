"""Watch: is your exposure growing?

Runs come from two places: the manual button on the page, and cron via
scripts/run_watch.py. Both go through app/watchlib.py. Sources: HIBP
breached-account for emails with the user's own key, and DNS diffs for
domains. Username targets have no source yet and are skipped with a note.
Every outbound call is ledgered.
"""
import re

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import watchlib
from ..auth import Auth, csrf_ok, get_user_secret, now_iso
from ..main import TEMPLATES

router = APIRouter()

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$", re.I)
KINDS = ("email", "username", "domain")


@router.get("/watch", response_class=HTMLResponse)
def watch_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    conn = auth.conn
    targets = conn.execute(
        "SELECT * FROM watch_targets WHERE user_id=? ORDER BY id", (auth.user_id,)
    ).fetchall()
    events = conn.execute(
        "SELECT e.*, t.value AS target_value, t.kind FROM watch_events e "
        "JOIN watch_targets t ON t.id = e.target_id "
        "WHERE t.user_id=? ORDER BY e.id DESC LIMIT 100",
        (auth.user_id,),
    ).fetchall()
    runs = conn.execute(
        "SELECT * FROM watch_runs WHERE user_id=? ORDER BY id DESC LIMIT 10", (auth.user_id,)
    ).fetchall()
    return TEMPLATES.TemplateResponse(
        request,
        "watch.html",
        {
            "auth": auth,
            "csrf": auth.csrf(),
            "targets": targets,
            "events": events,
            "runs": runs,
            "has_key": bool(get_user_secret(conn, auth.user_id, "hibp_api_key")),
        },
    )


@router.post("/api/watch/targets")
async def add_target(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    body = await request.json()
    kind = (body.get("kind") or "").strip()
    value = (body.get("value") or "").strip()
    label = (body.get("label") or "").strip()[:100]
    if kind not in KINDS:
        return JSONResponse({"error": "kind must be email, username or domain"}, status_code=400)
    if kind == "email" and not EMAIL_RE.match(value):
        return JSONResponse({"error": "invalid email"}, status_code=400)
    if kind == "domain" and not DOMAIN_RE.match(value):
        return JSONResponse({"error": "invalid domain"}, status_code=400)
    if kind == "username" and not re.match(r"^[A-Za-z0-9_.-]{2,64}$", value):
        return JSONResponse({"error": "invalid username"}, status_code=400)
    value = value.lower() if kind in ("email", "domain") else value
    dup = auth.conn.execute(
        "SELECT 1 FROM watch_targets WHERE user_id=? AND kind=? AND value=?",
        (auth.user_id, kind, value),
    ).fetchone()
    if dup:
        return JSONResponse({"error": "already watched"}, status_code=409)
    auth.conn.execute(
        "INSERT INTO watch_targets (user_id, kind, value, label, created_at) VALUES (?,?,?,?,?)",
        (auth.user_id, kind, value, label or value, now_iso()),
    )
    auth.conn.commit()
    return JSONResponse({"ok": True})


@router.delete("/api/watch/targets/{target_id}")
def delete_target(request: Request, target_id: int):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    row = auth.conn.execute(
        "SELECT id FROM watch_targets WHERE id=? AND user_id=?", (target_id, auth.user_id)
    ).fetchone()
    if row is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    auth.conn.execute("DELETE FROM dns_snapshots WHERE target_id=?", (target_id,))
    auth.conn.execute("DELETE FROM watch_events WHERE target_id=?", (target_id,))
    auth.conn.execute("DELETE FROM watch_targets WHERE id=?", (target_id,))
    auth.conn.commit()
    return JSONResponse({"ok": True})


@router.post("/api/watch/run")
async def run_watch(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    return JSONResponse(watchlib.run_all(auth.conn, auth.user_id))