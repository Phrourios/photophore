"""Scorecard: one audit, six checks, one score.

Browser checks (breach, strength, WebRTC, fingerprint) run in the page and
arrive as JSON. Server checks (email breach, domain posture) go through the
ledgered egress module. Skipped checks earn zero, which lowers the ceiling.
"""
import json
import re

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import config, db as dbmod
from ..auth import Auth, csrf_ok, get_user_secret, now_iso, set_user_secret
from ..egress import EgressError, EgressRefused, fetch
from ..main import TEMPLATES

router = APIRouter()

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$", re.I)

# name -> max points
WEIGHTS = {
    "breach": 25,
    "strength": 15,
    "webrtc": 10,
    "fingerprint": 15,
    "email": 20,
    "domain": 15,
}


def _check(name, status, detail, points):
    return {"name": name, "status": status, "detail": detail, "points": points}


def check_breach(browser):
    data = (browser or {}).get("breach") or {}
    checked, breached = data.get("checked", 0), data.get("breached", 0)
    if not checked:
        return _check("Password breaches", "skipped", "No passwords checked.", 0)
    if breached:
        return _check("Password breaches", "fail", f"{breached} of {checked} passwords appear in breaches.", 0)
    return _check("Password breaches", "pass", f"None of the {checked} checked passwords appear in breaches.", WEIGHTS["breach"])


def check_strength(browser):
    level = ((browser or {}).get("strength") or {}).get("level", "")
    if level == "strong":
        return _check("Password strength", "pass", "Strongest password rates strong.", WEIGHTS["strength"])
    if level == "moderate":
        return _check("Password strength", "warn", "Strongest password rates moderate.", 8)
    if level == "weak":
        return _check("Password strength", "fail", "Strongest password rates weak.", 0)
    return _check("Password strength", "skipped", "No password checked.", 0)


def check_webrtc(browser):
    data = (browser or {}).get("webrtc") or {}
    if "exposed" not in data:
        return _check("Local IP exposure (WebRTC)", "skipped", "Not checked.", 0)
    if data["exposed"]:
        return _check("Local IP exposure (WebRTC)", "warn", f"{data.get('ips', '?')} local address(es) visible to the page.", 3)
    return _check("Local IP exposure (WebRTC)", "pass", "No local addresses visible to the page.", WEIGHTS["webrtc"])


def check_fingerprint(browser):
    cls = ((browser or {}).get("fingerprint") or {}).get("class", "")
    if cls == "common":
        return _check("Fingerprint surface", "pass", "Probe surface is common.", WEIGHTS["fingerprint"])
    if cls == "moderate":
        return _check("Fingerprint surface", "warn", "Probe surface is partially unique.", 8)
    if cls == "unique":
        return _check("Fingerprint surface", "fail", "Probe surface is highly unique.", 0)
    return _check("Fingerprint surface", "skipped", "Not checked.", 0)


def check_email(conn, user_id, email):
    """HIBP breached-account check with the user's own API key. Ledgered."""
    if not email:
        return _check("Email breaches", "skipped", "No email given, or no HIBP API key set.", 0)
    key = get_user_secret(conn, user_id, "hibp_api_key")
    if not key:
        return _check("Email breaches", "skipped", "Set a HIBP API key on this page to enable the check.", 0)
    try:
        resp = fetch(
            conn, user_id, "haveibeenpwned.com", "scorecard: email breach check",
            path=f"/api/v3/breachedaccount/{email}",
            params={"truncateResponse": "true"},
            headers={"hibp-api-key": key, "User-Agent": "Photophore/1.0"},
        )
    except (EgressRefused, EgressError) as exc:
        return _check("Email breaches", "skipped", f"Check could not run: {exc}", 0)
    if resp.status_code == 404:
        return _check("Email breaches", "pass", "This email is not in any known breach.", WEIGHTS["email"])
    if resp.status_code == 200:
        try:
            breaches = [b.get("Name", "?") for b in resp.json()]
        except ValueError:
            breaches = ["?"]
        return _check("Email breaches", "fail", f"Found in {len(breaches)} breach(es): {', '.join(breaches[:8])}.", 0)
    if resp.status_code in (401, 403):
        return _check("Email breaches", "skipped", "HIBP rejected the API key. Check it and try again.", 0)
    return _check("Email breaches", "skipped", f"HIBP returned HTTP {resp.status_code}.", 0)


def _doh_txt(conn, user_id, name, record_type="TXT"):
    resp = fetch(
        conn, user_id, "dns.google", f"scorecard: {record_type} lookup for {name}",
        path="/resolve", params={"name": name, "type": record_type},
    )
    data = resp.json()
    out = []
    for ans in data.get("Answer", []):
        if ans.get("type") == 16:  # TXT
            out.append(ans.get("data", "").strip('"'))
    return out


def check_domain(conn, user_id, domain):
    if not domain:
        return _check("Domain posture", "skipped", "No domain given.", 0)
    if not DOMAIN_RE.match(domain):
        return _check("Domain posture", "skipped", "That does not look like a domain name.", 0)
    try:
        spf = any("v=spf1" in t.lower() for t in _doh_txt(conn, user_id, domain))
        dmarc = any("v=dmarc1" in t.lower() for t in _doh_txt(conn, user_id, f"_dmarc.{domain}"))
    except (EgressRefused, EgressError) as exc:
        return _check("Domain posture", "skipped", f"DNS lookup failed: {exc}", 0)
    if spf and dmarc:
        return _check("Domain posture", "pass", "SPF and DMARC both published.", WEIGHTS["domain"])
    if spf or dmarc:
        missing = "DMARC" if spf else "SPF"
        return _check("Domain posture", "warn", f"{missing} record missing.", 8)
    return _check("Domain posture", "fail", "Neither SPF nor DMARC published.", 0)


def run_audit(conn, user_id, browser, email, domain):
    checks = [
        check_breach(browser),
        check_strength(browser),
        check_webrtc(browser),
        check_fingerprint(browser),
        check_email(conn, user_id, email),
        check_domain(conn, user_id, domain),
    ]
    score = sum(c["points"] for c in checks)
    cur = conn.execute(
        "INSERT INTO audits (user_id, ts, score) VALUES (?,?,?)",
        (user_id, now_iso(), score),
    )
    conn.commit()
    audit_id = cur.lastrowid
    for c in checks:
        conn.execute(
            "INSERT INTO audit_checks (audit_id, name, status, detail) VALUES (?,?,?,?)",
            (audit_id, c["name"], c["status"], json.dumps({"points": c["points"]})),
        )
    conn.commit()
    return score, checks


@router.get("/scorecard", response_class=HTMLResponse)
def scorecard_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    history = auth.conn.execute(
        "SELECT id, ts, score FROM audits WHERE user_id=? ORDER BY id DESC LIMIT 5", (auth.user_id,)
    ).fetchall()
    has_key = bool(get_user_secret(auth.conn, auth.user_id, "hibp_api_key"))
    return TEMPLATES.TemplateResponse(
        request,
        "scorecard.html",
        {
            "auth": auth,
            "csrf": auth.csrf(),
            "history": history,
            "has_key": has_key,
            "browser_egress": config.BROWSER_EGRESS,
        },
    )


@router.post("/api/scorecard/hibp-key")
async def set_hibp_key(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    body = await request.json()
    key = (body.get("key") or "").strip()
    if not key:
        auth.conn.execute("DELETE FROM user_secrets WHERE user_id=? AND name='hibp_api_key'", (auth.user_id,))
        auth.conn.commit()
        return JSONResponse({"ok": True, "set": False})
    set_user_secret(auth.conn, auth.user_id, "hibp_api_key", key)
    return JSONResponse({"ok": True, "set": True})


@router.post("/api/scorecard/run")
async def run(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    body = await request.json()
    browser = body.get("browser") or {}
    email = (body.get("email") or "").strip().lower()
    domain = (body.get("domain") or "").strip().lower().rstrip(".")
    if email and not EMAIL_RE.match(email):
        return JSONResponse({"error": "invalid email"}, status_code=400)
    if domain and not DOMAIN_RE.match(domain):
        return JSONResponse({"error": "invalid domain"}, status_code=400)
    score, checks = run_audit(auth.conn, auth.user_id, browser, email, domain)
    return JSONResponse({"score": score, "checks": checks})