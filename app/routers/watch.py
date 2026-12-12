"""Watch: is your exposure growing?

Runs are manual in v1 (a cron line in docs/DEPLOY.md schedules them).
Sources: HIBP breached-account for emails with the user's own key, and
DNS diffs for domains. Username targets have no source yet and are skipped
with a note. Every outbound call is ledgered.
"""
import json
import re

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from ..auth import Auth, csrf_ok, get_user_secret, now_iso
from ..egress import EgressError, EgressRefused, fetch
from ..main import TEMPLATES

router = APIRouter()

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$", re.I)
KINDS = ("email", "username", "domain")


def _doh_records(conn, user_id, name, rtype):
    """Return sorted record strings for a DNS type via the ledgered resolver."""
    resp = fetch(
        conn, user_id, "dns.google", f"watch: {rtype} lookup for {name}",
        path="/resolve", params={"name": name, "type": rtype},
    )
    data = resp.json()
    type_num = {"MX": 15, "TXT": 16}[rtype]
    out = []
    for ans in data.get("Answer", []):
        if ans.get("type") == type_num:
            out.append(ans.get("data", "").strip('"'))
    return sorted(out)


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


def _run_email(auth, target):
    """One HIBP check for one email target. Returns (found, note)."""
    conn, user_id = auth.conn, auth.user_id
    key = get_user_secret(conn, user_id, "hibp_api_key")
    if not key:
        return None, "no HIBP API key set"
    try:
        resp = fetch(
            conn, user_id, "haveibeenpwned.com", f"watch: breach check for {target['value']}",
            path=f"/api/v3/breachedaccount/{target['value']}",
            params={"truncateResponse": "true"},
            headers={"hibp-api-key": key, "User-Agent": "NoEyes/1.0"},
        )
    except (EgressRefused, EgressError) as exc:
        return None, f"HIBP call failed: {exc}"
    if resp.status_code == 404:
        return 0, "clean"
    if resp.status_code == 200:
        try:
            names = [b.get("Name", "?") for b in resp.json()]
        except ValueError:
            names = ["?"]
        return len(names), "breached: " + ", ".join(names[:10])
    if resp.status_code in (401, 403):
        return None, "HIBP rejected the API key"
    return None, f"HIBP returned HTTP {resp.status_code}"


def _run_domain(auth, target):
    """DNS diff for one domain target. Returns (found, note)."""
    conn, user_id = auth.conn, auth.user_id
    try:
        mx = _doh_records(conn, user_id, target["value"], "MX")
        txt = _doh_records(conn, user_id, target["value"], "TXT")
    except (EgressRefused, EgressError) as exc:
        return None, f"DNS lookup failed: {exc}"

    prev = conn.execute(
        "SELECT * FROM dns_snapshots WHERE target_id=? ORDER BY id DESC LIMIT 1", (target["id"],)
    ).fetchone()
    conn.execute(
        "INSERT INTO dns_snapshots (target_id, ts, mx, txt) VALUES (?,?,?,?)",
        (target["id"], now_iso(), json.dumps(mx), json.dumps(txt)),
    )
    conn.commit()

    if prev is None:
        return 0, "baseline recorded"
    changes = []
    if json.dumps(mx) != prev["mx"]:
        changes.append("MX changed")
    if json.dumps(txt) != prev["txt"]:
        changes.append("TXT changed")
    if changes:
        return 1, "; ".join(changes)
    return 0, "unchanged"


@router.post("/api/watch/run")
async def run_watch(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    conn = auth.conn
    targets = conn.execute(
        "SELECT * FROM watch_targets WHERE user_id=? ORDER BY id", (auth.user_id,)
    ).fetchall()
    summary = {"checked": 0, "events": 0, "skipped": []}
    for t in targets:
        if t["kind"] == "username":
            summary["skipped"].append({"target": t["value"], "why": "no source for usernames yet"})
            continue
        runner = _run_email if t["kind"] == "email" else _run_domain
        source = "hibp" if t["kind"] == "email" else "dns"
        found, note = runner(auth, t)
        if found is None:
            summary["skipped"].append({"target": t["value"], "why": note})
            continue
        cur = conn.execute(
            "INSERT INTO watch_runs (user_id, ts, source, found) VALUES (?,?,?,?)",
            (auth.user_id, now_iso(), source, found),
        )
        conn.commit()
        if found > 0:
            conn.execute(
                "INSERT INTO watch_events (target_id, run_id, ts, source, detail) VALUES (?,?,?,?,?)",
                (t["id"], cur.lastrowid, now_iso(), source, note),
            )
            conn.commit()
        summary["checked"] += 1
        summary["events"] += 1 if found > 0 else 0
    return JSONResponse(summary)