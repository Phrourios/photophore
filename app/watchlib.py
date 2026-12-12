"""Watch run logic, framework-free so a cron job can use it without HTTP."""
import json

from .auth import get_user_secret, now_iso
from .egress import EgressError, EgressRefused, fetch


def doh_records(conn, user_id, name, rtype):
    """Sorted record strings for a DNS type via the ledgered resolver."""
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


def run_email(conn, user_id, target):
    """One HIBP check for one email target. Returns (found, note); found None
    means the check could not run."""
    key = get_user_secret(conn, user_id, "hibp_api_key")
    if not key:
        return None, "no HIBP API key set"
    try:
        resp = fetch(
            conn, user_id, "haveibeenpwned.com", f"watch: breach check for {target['value']}",
            path=f"/api/v3/breachedaccount/{target['value']}",
            params={"truncateResponse": "true"},
            headers={"hibp-api-key": key, "User-Agent": "Photophore/1.0"},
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


def run_domain(conn, user_id, target):
    """DNS diff for one domain target. Returns (found, note)."""
    try:
        mx = doh_records(conn, user_id, target["value"], "MX")
        txt = doh_records(conn, user_id, target["value"], "TXT")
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


def run_all(conn, user_id):
    """Run every enabled source for one user's targets. Returns a summary."""
    targets = conn.execute(
        "SELECT * FROM watch_targets WHERE user_id=? ORDER BY id", (user_id,)
    ).fetchall()
    summary = {"checked": 0, "events": 0, "skipped": []}
    for t in targets:
        if t["kind"] == "username":
            summary["skipped"].append({"target": t["value"], "why": "no source for usernames yet"})
            continue
        if t["kind"] == "email":
            runner, source = run_email, "hibp"
        else:
            runner, source = run_domain, "dns"
        found, note = runner(conn, user_id, t)
        if found is None:
            summary["skipped"].append({"target": t["value"], "why": note})
            continue
        cur = conn.execute(
            "INSERT INTO watch_runs (user_id, ts, source, found) VALUES (?,?,?,?)",
            (user_id, now_iso(), source, found),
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
    return summary