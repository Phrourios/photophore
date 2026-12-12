"""Opt-out: track removal requests to people-search brokers.

v1 generates letters and tracks status. It makes no requests to brokers.
"""
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ..auth import Auth, csrf_ok, now_iso
from ..main import TEMPLATES
from ..optout_brokers import BROKERS, STATUSES, build_letter, get_broker

router = APIRouter()

PROFILE_FIELDS = ["full_name", "address", "city", "state", "zip", "email", "phone", "notes"]


def _profile(conn, user_id):
    row = conn.execute("SELECT * FROM optout_profiles WHERE user_id=?", (user_id,)).fetchone()
    return {f: (row[f] if row else "") for f in PROFILE_FIELDS}


@router.get("/optout", response_class=HTMLResponse)
def optout_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    conn = auth.conn
    profile = _profile(conn, auth.user_id)
    statuses = {
        r["broker_key"]: r["status"]
        for r in conn.execute("SELECT broker_key, status FROM optouts WHERE user_id=?", (auth.user_id,))
    }
    brokers = [dict(b, status=statuses.get(b["key"], "todo")) for b in BROKERS]
    return TEMPLATES.TemplateResponse(
        request,
        "optout.html",
        {"auth": auth, "csrf": auth.csrf(), "profile": profile, "brokers": brokers, "statuses": STATUSES},
    )


@router.post("/api/optout/profile")
async def save_profile(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    body = await request.json()
    values = {f: str(body.get(f) or "")[:200] for f in PROFILE_FIELDS}
    auth.conn.execute(
        "INSERT INTO optout_profiles (user_id, full_name, address, city, state, zip, email, phone, notes, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(user_id) DO UPDATE SET full_name=excluded.full_name, address=excluded.address, "
        "city=excluded.city, state=excluded.state, zip=excluded.zip, email=excluded.email, "
        "phone=excluded.phone, notes=excluded.notes, updated_at=excluded.updated_at",
        (auth.user_id, values["full_name"], values["address"], values["city"], values["state"],
         values["zip"], values["email"], values["phone"], values["notes"], now_iso()),
    )
    auth.conn.commit()
    return JSONResponse({"ok": True})


def _get_or_create(conn, user_id, broker_key):
    row = conn.execute(
        "SELECT * FROM optouts WHERE user_id=? AND broker_key=?", (user_id, broker_key)
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO optouts (user_id, broker_key, status, created_at, updated_at) VALUES (?,?,?,?,?)",
            (user_id, broker_key, "todo", now_iso(), now_iso()),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM optouts WHERE user_id=? AND broker_key=?", (user_id, broker_key)
        ).fetchone()
    return row


@router.post("/api/optout/{broker_key}/status")
async def set_status(request: Request, broker_key: str):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    if get_broker(broker_key) is None:
        return JSONResponse({"error": "unknown broker"}, status_code=404)
    body = await request.json()
    status = body.get("status")
    if status not in STATUSES:
        return JSONResponse({"error": "bad status"}, status_code=400)
    _get_or_create(auth.conn, auth.user_id, broker_key)
    auth.conn.execute(
        "UPDATE optouts SET status=?, updated_at=? WHERE user_id=? AND broker_key=?",
        (status, now_iso(), auth.user_id, broker_key),
    )
    auth.conn.commit()
    return JSONResponse({"ok": True, "status": status})


@router.post("/api/optout/{broker_key}/letter")
async def letter(request: Request, broker_key: str):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    broker = get_broker(broker_key)
    if broker is None:
        return JSONResponse({"error": "unknown broker"}, status_code=404)
    profile = _profile(auth.conn, auth.user_id)
    if not profile.get("full_name"):
        return JSONResponse({"error": "fill in your name in the profile first"}, status_code=400)
    text = build_letter(profile, broker["name"])
    row = _get_or_create(auth.conn, auth.user_id, broker_key)
    auth.conn.execute(
        "UPDATE optouts SET letter=?, updated_at=? WHERE id=?", (text, now_iso(), row["id"])
    )
    auth.conn.commit()
    return JSONResponse({"ok": True, "letter": text})