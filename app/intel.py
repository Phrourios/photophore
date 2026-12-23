"""Which vulnerability first: public data and the operator's own notes.

scripts/update_intel.py writes three public files to `intel/` in the data
folder: the CISA KEV catalog, the EPSS scores and the nuclei template index.
The operator can add ledgers under `knowledge/` (app/knowledge.py). This module
reads those files, and nothing here opens a network connection, runs a template
or opens a path that a ledger names.

The severity rule, applied to each member of a finding:

1. A CVE in KEV makes the member high. Nothing lowers it.
2. A `vetted` ledger verdict raises it one step, but only when EPSS is at or
   above EPSS_AGREES. (KEV agrees too, and then rule 1 already gave high.)
3. A `dropped` verdict lowers it one step, but never when KEV lists the CVE or
   when KEV was not checked.

The finding has the highest severity of its members. A missing file never says
"not listed": it says "not checked".
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import config, knowledge
from . import platform_store as store
from .knowledge import clean, epoch

FOLDER = "intel"
SCHEMA_MAJOR = "1"
RULE = "1"  # part of the signature: a new value makes the hub judge every finding again
KINDS = ("vuln.match", "vuln.validated")
DOWNLOADS_SETTING = "intel.last_download"
# FIRST names 0.10 as a common threshold and says it has no special authority.
EPSS_AGREES = 0.10
DAY = 86400
WARNING = "Run this only on a system that you may test."
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_PATH_RE = re.compile(r"[a-z]+/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.yaml")
_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HOST_RE = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*")
# Templates with these tags can change, fill or stop the service. nuclei leaves
# dos, fuzz, bruteforce and local out of a normal run as well.
_UNSAFE_TAGS = {"dos", "ddos", "fuzz", "bruteforce", "brute-force", "local", "file-upload", "fileupload"}


@dataclass(frozen=True)
class Kind:
    """One public file: its label, how old it may be and how large."""
    label: str
    max_age_s: int
    max_bytes: int


PUBLIC = {
    "kev": Kind("CISA KEV", 7 * DAY, 8 * 1024 * 1024),
    "epss": Kind("EPSS", 7 * DAY, 48 * 1024 * 1024),
    "templates": Kind("nuclei templates", 30 * DAY, 16 * 1024 * 1024),
}


@dataclass
class Source:
    """One public file as read. `state` is ok, old, missing or refused."""
    name: str
    state: str = "missing"
    why: str = "no file"
    generated_at: str = ""
    data_date: str = ""
    sha256: str = ""
    attribution: str = ""
    entries: dict = field(default_factory=dict)
    raw: bytes = b""
    scores: dict = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return self.state in ("ok", "old")


_lock = threading.Lock()
_cache: dict[Path, tuple[tuple, object]] = {}


def _stamp(*paths: Path) -> tuple:
    """What changes when a file is written again: inode, size and mtime."""
    out = []
    for path in paths:
        try:
            st = path.stat()
            out.append((st.st_ino, st.st_size, st.st_mtime_ns))
        except OSError:
            out.append(())
    return tuple(out)


def _cached(key: Path, stamp: tuple, load):
    with _lock:
        hit = _cache.get(key)
        if hit is not None and hit[0] == stamp:
            return hit[1]
    value = load()
    with _lock:
        _cache[key] = (stamp, value)
        while len(_cache) > 64:
            _cache.pop(next(iter(_cache)))
    return value


def _read_public(name: str, path: Path) -> Source:
    source = Source(name)
    try:
        raw = knowledge.read_capped(path, PUBLIC[name].max_bytes)
        source.sha256 = hashlib.sha256(raw).hexdigest()
        if name == "epss":
            # About 430,000 scores. As Python objects they need more than
            # 100 MB, and the hub service has a 512 MB limit. The writer puts
            # "entries" last, so the head parses alone and a score is looked up
            # in the bytes.
            head, mark, tail = raw.partition(b'"entries"')
            if not mark or not re.search(rb"\}\s*\}\s*\Z", tail[-64:]):
                raise ValueError("the file is not complete")
            doc = json.loads(head.rstrip().rstrip(b",") + b"}")
            source.raw = tail
        else:
            doc = json.loads(raw)
            entries = doc.get("entries") if isinstance(doc, dict) else None
            if not isinstance(entries, dict) or not entries:
                raise ValueError("the file has no entries")
            source.entries = entries
        if not isinstance(doc, dict) or doc.get("schema") != f"photophore.intel.{name}":
            raise ValueError(f"not a photophore.intel.{name} file")
        version = doc.get("schema_version")
        if not isinstance(version, str) or version.split(".")[0] != SCHEMA_MAJOR:
            raise ValueError(f"schema_version is {clean(version, 20) or 'missing'}; this hub reads {SCHEMA_MAJOR}.x")
        if epoch(doc.get("generated_at")) is None:
            raise ValueError("generated_at is not a UTC time")
        origin = doc.get("source") if isinstance(doc.get("source"), dict) else {}
        source.generated_at = str(doc["generated_at"])[:40]
        source.data_date = clean(origin.get("data_date"), 40)
        source.attribution = clean(origin.get("attribution"), 200)
        source.state, source.why = "ok", ""
    except FileNotFoundError:
        return Source(name)
    except OSError as exc:
        source.state, source.why = "refused", f"not readable: {type(exc).__name__}"
    except (ValueError, RecursionError) as exc:
        why = "not readable JSON" if isinstance(exc, (json.JSONDecodeError, RecursionError)) else clean(exc, 200)
        source.state, source.why = "refused", why
        source.entries, source.raw = {}, b""
    return source


def _aged(source: Source, now: float) -> Source:
    """The same source with its age judged now. The cached copy stays as read."""
    made = epoch(source.generated_at)
    if source.state != "ok" or made is None:
        return source
    if made > now + knowledge.MAX_FUTURE_S:
        return Source(source.name, "refused", "generated_at is in the future", sha256=source.sha256)
    if now - made <= PUBLIC[source.name].max_age_s:
        return source
    return Source(**{**source.__dict__, "state": "old",
                     "why": f"last update {int((now - made) // DAY)} days ago"})


def _number(text: bytes) -> float | None:
    try:
        value = float(text)
    except ValueError:
        return None
    return value if 0.0 <= value <= 1.0 else None


def _score(source: Source, cve: str) -> tuple[float, float] | None:
    """(score, percentile) for one CVE, looked up in the bytes and remembered."""
    if cve in source.scores:
        return source.scores[cve]
    found = None
    at = source.raw.find(f'"{cve}"'.encode())
    if at >= 0:
        match = re.match(rb'"[^"]+"\s*:\s*\[\s*([0-9.eE+-]+)\s*,\s*([0-9.eE+-]+)\s*\]', source.raw[at:at + 120])
        pair = [_number(part) for part in match.groups()] if match else [None]
        if None not in pair:
            found = (pair[0], pair[1])
    if len(source.scores) < 20_000:
        source.scores[cve] = found
    return found


@dataclass
class Snapshot:
    """Every file as it is now, so one answer never mixes two versions."""
    kev: Source
    epss: Source
    templates: Source
    ledgers: list[knowledge.Ledger]
    now: float

    @property
    def empty(self) -> bool:
        return not self.ledgers and all(s.state == "missing" for s in (self.kev, self.epss, self.templates))

    def is_old(self, ledger: knowledge.Ledger) -> bool:
        return self.now - (epoch(ledger.generated_at) or 0.0) > knowledge.MAX_AGE_S


def snapshot(now: float | None = None) -> Snapshot:
    now = time.time() if now is None else now
    base = Path(config.DATA_DIR)
    public = {}
    for name in PUBLIC:
        path = base / FOLDER / f"{name}.json"
        public[name] = _aged(_cached(path, _stamp(path), lambda n=name, p=path: _read_public(n, p)), now)
    ledgers = []
    root = base / knowledge.FOLDER
    try:
        folders = sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("."))
    except OSError:
        folders = []
    for folder in folders[:knowledge.MAX_LEDGERS]:
        stamp = _stamp(folder / knowledge.MANIFEST_FILE, folder / knowledge.RECORDS_FILE)
        ledgers.append(_cached(folder, stamp, lambda f=folder: knowledge.read_ledger(f)))
    return Snapshot(public["kev"], public["epss"], public["templates"], ledgers, now)


def signature(snap: Snapshot | None = None) -> str:
    """Changes when a file that can move a severity or a title changes, also
    when it becomes too old. Findings are judged again when it does."""
    snap = snap or snapshot()
    parts = [RULE, snap.kev.sha256 if snap.kev.usable else "", snap.kev.state,
             snap.epss.sha256 if snap.epss.usable else ""]
    parts += [f"{led.folder}:{led.sha256}:{snap.is_old(led)}" for led in snap.ledgers if led.state == "ok"]
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


# ---------------------------------------------------------------- facts about one CVE

def _kev(snap: Snapshot, cve: str) -> dict | None:
    row = snap.kev.entries.get(cve) if snap.kev.usable else None
    if not isinstance(row, dict):
        return None
    dates = {k: str(row.get(k) or "") for k in ("date_added", "due_date")}
    return {**{k: v if _DATE_RE.fullmatch(v) else "" for k, v in dates.items()},
            "ransomware": row.get("ransomware") is True, "name": clean(row.get("name"), 200)}


def _epss(snap: Snapshot, cve: str) -> dict | None:
    pair = _score(snap.epss, cve) if snap.epss.usable else None
    return {"score": pair[0], "percentile": pair[1], "date": snap.epss.data_date} if pair else None


def _template(snap: Snapshot, cve: str) -> dict | None:
    row = snap.templates.entries.get(cve) if snap.templates.usable else None
    if not isinstance(row, dict):
        return None
    path = str(row.get("path") or "")
    tags = row.get("tags")
    return {"id": cve, "severity": clean(row.get("severity"), 20),
            "path": path if len(path) <= 200 and _PATH_RE.fullmatch(path) else "",
            "tags": [clean(t, 40).lower() for t in tags[:60]] if isinstance(tags, list) else None}


def _local(snap: Snapshot, cve: str) -> dict | None:
    """The newest ledger record for a CVE, and every ledger that says otherwise."""
    found = [(epoch(led.cves[cve]["updated_at"]) or 0.0, led.generated_at, led.folder, led)
             for led in snap.ledgers if cve in led.cves]
    if not found:
        return None
    found.sort(key=lambda item: item[:3], reverse=True)
    ledger = found[0][3]
    record = ledger.cves[cve]
    others = [{"source": led.source, "verdict": led.cves[cve]["verdict"]}
              for *_, led in found[1:] if led.cves[cve]["verdict"] != record["verdict"]]
    return {**record, "source": ledger.source, "source_note": record.get("source", ""),
            "old": snap.is_old(ledger), "disagree": others, "advice": _advice(record)}


def _pointer(part) -> str:
    return (part.get("ref") or part.get("path") or "") if isinstance(part, dict) else ""


def _advice(record: dict) -> str:
    """The one sentence a verdict gives the person."""
    verdict, scanner, exploit = record["verdict"], record.get("scanner"), record.get("exploit")
    if verdict == "unvetted":
        return "Not vetted. Read the source before you run it."
    if verdict == "dropped":
        return f"Dropped by {record['verdict_by']} on {record['verdict_date'][:10]}: {record['summary']}"
    if _pointer(scanner):
        # The path first: a scanner is a file that the person runs.
        where = scanner.get("path") or scanner.get("ref")
        return f"Safe verify: {where}" if scanner["safe"] else (
            f"Local scanner at {where}. It is not marked safe: read it before you run it.")
    if _pointer(exploit):
        return f"Local exploit at {_pointer(exploit)}. Read it before you run it."
    return "Vetted, with no scanner or exploit named."


# ---------------------------------------------------------------- the severity rule

def _step(severity: str, by: int) -> str:
    order = store.SEVERITIES
    at = order.index(severity) if severity in order else 0
    return order[max(0, min(len(order) - 1, at + by))]


def _member(row: dict) -> tuple[str, dict]:
    """(id, facts) from a finding_members row or from findings.members_of."""
    detail = row.get("detail") if isinstance(row.get("detail"), dict) else row
    return str(row.get("member") or row.get("id") or ""), detail


def _advisories(members: list[dict]) -> list[dict]:
    """Members grouped into advisories: ids that name each other are one flaw."""
    groups: list[dict] = []
    for row in members:
        name, detail = _member(row)
        aliases = detail.get("aliases")
        ids = {name, *(str(a) for a in aliases if isinstance(a, str))} if isinstance(aliases, list) else {name}
        ids = {i.upper() if i.upper().startswith("CVE-") else i for i in ids if i}
        joined = {"ids": ids, "members": [row]}
        for other in [g for g in groups if g["ids"] & ids]:
            groups.remove(other)
            joined = {"ids": joined["ids"] | other["ids"], "members": other["members"] + joined["members"]}
        groups.append(joined)
    for group in groups:
        group["cves"] = sorted(i for i in group["ids"] if CVE_RE.fullmatch(i))
    return groups


def _facts(snap: Snapshot, cve: str) -> dict:
    return {"cve": cve, "kev": _kev(snap, cve), "epss": _epss(snap, cve), "local": _local(snap, cve)}


def _verdict(fact: dict) -> str:
    local = fact["local"]
    return local["verdict"] if local and not local["old"] else ""


def _judge(snap: Snapshot, facts: list[dict]) -> tuple[int | None, str]:
    """(steps, reason) for one advisory. None means high, whatever it was."""
    listed = [f["cve"] for f in facts if f["kev"]]
    if listed:
        return None, f"{listed[0]} is in CISA KEV, so the severity is high."
    vetted = [f for f in facts if _verdict(f) == "vetted"]
    agreed = [f for f in vetted if f["epss"] and f["epss"]["score"] >= EPSS_AGREES]
    if agreed:
        return 1, (f"One step up: {agreed[0]['local']['source']} vetted an exploit and EPSS is "
                   f"{EPSS_AGREES:.0%} or more.")
    if vetted:
        return 0, "Vetted, but neither KEV nor EPSS agrees, so the severity stays."
    if facts and all(_verdict(f) == "dropped" for f in facts):
        if snap.kev.state != "ok":
            return 0, "Dropped, but KEV was not checked, so the severity stays."
        return -1, f"One step down: {facts[0]['local']['source']} dropped the exploit."
    return 0, ""


def _apply_steps(severity: str, steps: int | None) -> str:
    return "high" if steps is None else _step(severity, steps)


def _urgency(fact: dict, severity: str) -> tuple:
    """KEV first, then a vetted local exploit, then EPSS, then severity."""
    return (fact["kev"] is not None, _verdict(fact) == "vetted",
            fact["epss"]["score"] if fact["epss"] else -1.0,
            store.SEVERITIES.index(severity) if severity in store.SEVERITIES else 0)


def _lead(fact: dict) -> str:
    """Why this CVE is named in the title, or ""."""
    if fact["kev"]:
        return KEV_MARK
    if _verdict(fact) == "vetted":
        return "vetted local exploit"
    if fact["epss"] and fact["epss"]["score"] >= EPSS_AGREES:
        return f"EPSS {EPSS_AGREES:.0%} or more"
    return ""


KEV_MARK = "in CISA KEV"


def judge_members(members: list[dict], snap: Snapshot | None = None) -> tuple[list[str], str]:
    """(severity of each member, title suffix). The stored severity of a finding
    comes from here, both for a new event and for a rebuild."""
    snap = snap or snapshot()
    base = [str(m["severity"]) for m in members]
    if snap.empty:
        return base, ""
    at = {id(m): i for i, m in enumerate(members)}
    best: tuple | None = None
    for group in _advisories(members):
        facts = [_facts(snap, cve) for cve in group["cves"]]
        steps, _ = _judge(snap, facts)
        for row in group["members"]:
            base[at[id(row)]] = _apply_steps(str(row["severity"]), steps)
        top = max((base[at[id(row)]] for row in group["members"]), key=store.SEVERITIES.index)
        for fact in facts:
            if why := _lead(fact):
                found = (_urgency(fact, top), fact["cve"], why)
                best = found if best is None or found > best else best
    return base, f"; most urgent: {best[1]} ({best[2]})" if best else ""


def kev_lists(cves: list[str], snap: Snapshot | None = None) -> bool:
    snap = snap or snapshot()
    return any(_kev(snap, cve) for cve in cves)


def cves_in(*texts) -> list[str]:
    """CVE ids in our own fields and in remote text, in order, once each."""
    return list(dict.fromkeys(m for t in texts for m in CVE_RE.findall(str(t or "").upper()[:4000])))


# ---------------------------------------------------------------- the verify command

def verify_target(target: str) -> str:
    """A target that is safe to put on a command line, or "".

    The target is built again from its parsed parts, so nothing else in the
    remote text survives. A bare name without a port can be a package name, so
    only an address may stand alone."""
    text = str(target or "")
    if re.search(r"[\s\x00-\x1f\x7f]", text):
        return ""  # urlsplit drops a line break and would join the two parts
    has_scheme = "://" in text
    try:
        parts = urlsplit(text if has_scheme else f"//{text}")
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return ""
    if has_scheme and parts.scheme not in ("http", "https"):
        return ""
    if "@" in parts.netloc or not has_scheme and (parts.path or parts.query or parts.fragment):
        return ""
    try:
        address = ipaddress.ip_address(host)
        name = f"[{address}]" if address.version == 6 else str(address)
    except ValueError:
        if not _HOST_RE.fullmatch(host) or not (has_scheme or port):
            return ""
        name = host
    return (f"{parts.scheme}://" if has_scheme else "") + name + (f":{port}" if port else "")


def _verify(template: dict | None, target: str, decoy: bool) -> dict:
    """{command, note}. The hub shows the command as text and never runs it."""
    if template is None:
        return {"command": "", "note": ""}
    if decoy:
        return {"command": "", "note": "This is our decoy. There is nothing to verify."}
    tags = template["tags"]
    if tags is None:
        return {"command": "", "note": "The template tags are not known, so no command is shown."}
    bad = sorted(t for t in tags if t in _UNSAFE_TAGS or "trusive" in t)
    if bad:
        return {"command": "", "note": f"The template is marked {', '.join(bad)}: it can change or stop the "
                                       "service. No command is shown."}
    safe = verify_target(target)
    if not safe:
        return {"command": "", "note": "This finding has no address to test."}
    note = "The template can send a real exploit. Read it first."
    if "oast" in tags:
        note += " It also makes the target call a public server, unless you set your own with -iserver."
    return {"command": f"nuclei -id {template['id']} -u {shlex.quote(safe)}", "note": note}


# ---------------------------------------------------------------- for the page and the tools

def _percent(value: float) -> str:
    return f"{value * 100:.1f} percent"


def _kev_text(snap: Snapshot, kev: dict | None) -> str:
    if kev:
        return "listed"
    return "not listed" if snap.kev.state == "ok" else "not checked"


def _priority(fact: dict, severity: str, today: str) -> dict:
    kev, epss = fact["kev"], fact["epss"]
    if kev:
        due = kev["due_date"]
        reason = f"Attackers use it: in CISA KEV since {kev['date_added'] or 'an unknown date'}"
        reason += f", CISA due date {due}{' (passed)' if due < today else ''}" if due else ""
        reason += ", used by ransomware groups" if kev["ransomware"] else ""
        return {"level": "urgent", "reason": reason + "."}
    if _verdict(fact) == "vetted":
        return {"level": "high", "reason": f"{fact['local']['source']} has a vetted exploit for it."}
    if epss:
        text = (f"EPSS gives it a {_percent(epss['score'])} chance of use by attackers in 30 days, "
                f"at or above {_percent(epss['percentile'])} of all CVEs.")
        return {"level": "high" if epss["score"] >= EPSS_AGREES else "normal", "reason": text}
    return {"level": "normal" if severity in ("medium", "high") else "low",
            "reason": f"The advisory severity is {severity}. No exploit data for it."}


def _source_row(name: str, source: Source) -> dict:
    return {"name": name, "label": PUBLIC[name].label, "state": source.state, "why": source.why,
            "checked": source.state == "ok", "generated_at": source.generated_at,
            "data_date": source.data_date, "sha256": source.sha256, "attribution": source.attribution}


def status(snap: Snapshot | None = None) -> dict:
    """State, age and SHA-256 of every file, for the page and the tools."""
    snap = snap or snapshot()
    return {
        "sources": [_source_row(n, s) for n, s in
                    (("kev", snap.kev), ("epss", snap.epss), ("templates", snap.templates))],
        "ledgers": [{"folder": led.folder, "source": led.source, "state":
                     "old" if led.state == "ok" and snap.is_old(led) else led.state,
                     "why": led.why, "generated_at": led.generated_at, "sha256": led.sha256,
                     "cves": len(led.cves), "contexts": len(led.contexts), "skipped": led.skipped,
                     "reasons": list(led.reasons), "notes": list(led.notes)} for led in snap.ledgers],
    }


def context_records(conn=None, now: float | None = None) -> list[dict]:
    """Every valid context record, newest first. `source` is the producer's name.

    `conn` is not used: the records come from files. A refused export gives no
    records, so a caller that watches for a withdrawn record must look at
    status()["ledgers"] first: unreadable is not withdrawn."""
    snap = snapshot(now)
    out = [{**record, "source": led.source, "ledger": led.folder, "generated_at": led.generated_at,
            "ledger_old": snap.is_old(led), "expired": knowledge.is_expired(record["expires_at"], snap.now)}
           for led in snap.ledgers for record in led.contexts]
    out.sort(key=lambda r: (epoch(r["declared_at"]) or 0.0, r["ledger"], r["target"]), reverse=True)
    return out


def record_downloads(conn) -> int:
    """Copy the update command's download log into the ledger of outbound calls.

    The command opens no database, so that a parser of public files never holds
    the hub's keys. Without this copy its calls would not be in the ledger."""
    path = config.DATA_DIR / FOLDER / "downloads.jsonl"
    try:
        if path.stat().st_size > 256 * 1024:
            return 0
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        return 0
    row = conn.execute("SELECT value FROM settings WHERE key=?", (DOWNLOADS_SETTING,)).fetchone()
    last, newest, count = row["value"] if row else "", "", 0
    owner = conn.execute("SELECT MIN(id) FROM users").fetchone()[0]
    if owner is None:
        return 0
    for line in lines[-200:]:
        try:
            item = json.loads(line)
            host = urlsplit(str(item["url"])).hostname or ""
            stamp, size = str(item["ts"])[:20], int(item["bytes_in"])
        except (ValueError, TypeError, KeyError):
            continue
        url = clean(item["url"], 200)
        if not re.fullmatch(r"[0-9T:-]{19}Z", stamp) or not _HOST_RE.fullmatch(host) or stamp < last:
            continue
        if conn.execute("SELECT 1 FROM ledger WHERE ts=? AND url=?", (stamp, url)).fetchone():
            continue
        conn.execute(
            "INSERT INTO ledger (user_id, ts, host, purpose, method, url, bytes_out, bytes_in, status, note) "
            "VALUES (?,?,?,'vulnerability lists','GET',?,0,?,?,?)",
            (owner, stamp, host, url, max(0, size),
             "ok" if item.get("status") == "ok" else "error", clean(item.get("note"), 200)))
        newest, count = max(newest, stamp), count + 1
    if count:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (DOWNLOADS_SETTING, newest))
    return count


def _is_decoy(conn, target: str) -> bool:
    from . import findings  # findings imports this module

    return findings._is_decoy(findings._decoy_hosts(conn), target)


def enrich(conn, finding: dict, members: list[dict]) -> dict:
    """What is known about each CVE of a finding, most urgent first.

    {} when the finding is not about a vulnerability or no file exists."""
    if finding.get("kind") not in KINDS:
        return {}
    snap = snapshot()
    if snap.empty:
        return {}
    severity, target = str(finding.get("severity") or "info"), str(finding.get("target") or "")
    if not members:
        members = [{"member": cve, "severity": severity, "detail": {}}
                   for cve in cves_in(finding.get("title"), target)]
    decoy = _is_decoy(conn, target)
    today = time.strftime("%Y-%m-%d", time.gmtime(snap.now))
    items = []
    for group in _advisories(members):
        facts = [_facts(snap, cve) for cve in group["cves"]]
        steps, why = _judge(snap, facts)
        names = [_member(row) for row in group["members"]]
        base = max((str(row["severity"]) for row in group["members"]),
                   key=lambda s: store.SEVERITIES.index(s) if s in store.SEVERITIES else 0)
        now_sev = "info" if decoy else _apply_steps(base, steps)
        shared = {
            "advisories": sorted(name for name, _ in names), "base_severity": base, "severity": now_sev,
            "severity_reason": "" if decoy else why,
            "label": next((str(d.get("label")) for _, d in names if d.get("label")), ""),
            "fixed": next((str(d.get("fixed")) for _, d in names if d.get("fixed")), ""),
        }
        for fact in facts or [{"cve": "", "kev": None, "epss": None, "local": None}]:
            template = _template(snap, fact["cve"]) if fact["cve"] else None
            has_cve = bool(fact["cve"])
            items.append({
                **shared, **fact, "template": template,
                "kev_state": _kev_text(snap, fact["kev"]) if has_cve else "no CVE id",
                "epss_state": "scored" if fact["epss"] else (
                    "no CVE id" if not has_cve else "no score" if snap.epss.state == "ok" else "not checked"),
                "template_state": "found" if template else (
                    "no CVE id" if not has_cve else "none" if snap.templates.state == "ok" else "not checked"),
                "verify": _verify(template, target, decoy),
                "priority": _priority(fact, now_sev, today),
                "_order": _urgency(fact, now_sev),
            })
    items.sort(key=lambda item: item["cve"] or item["advisories"][0], reverse=True)
    items.sort(key=lambda item: item.pop("_order"), reverse=True)
    for rank, item in enumerate(items, 1):
        item["priority"]["rank"] = rank
    return {"items": items, "warning": WARNING, **status(snap)}
