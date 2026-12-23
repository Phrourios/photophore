"""Authorised tests: scope files, and the findings that fall inside one.

An operator puts a scope file in engagements/ in the hub's data folder (schema
photophore.engagement 1.0, see docs/DECISIONS.md). The hub reads it, shows the
test and labels each finding inside its targets and its time window. A label
hides nothing: the finding stays in the list and in the decision queue,
because a test can also find something real.

The hub never starts a test and never opens anything that a scope file names.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from . import audit, config, learning
from . import platform_store as store

SCHEMA = "photophore.engagement"
SCHEMA_VERSION = "1.0"
MAX_BYTES = 1024 * 1024
MAX_FILES = 200
MAX_TARGETS = 4096
MAX_TITLE = 200
_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


# The files' names, sizes and times at the last read, and its result. Every
# batch and page load calls sync(), and most of them find nothing new.
_last: tuple | None = None


def folder() -> Path:
    return config.DATA_DIR / "engagements"


def _time(doc: dict, key: str, required: bool) -> str:
    value = doc.get(key)
    if value in (None, "") and not required:
        return ""
    epoch = learning._parse_iso(value) if isinstance(value, str) else None
    if epoch is None:
        raise ValueError(f"{key} must be an ISO 8601 time")
    if "T" in value and not re.search(r"(?:Z|[+-]\d\d:?\d\d)$", value.strip()):
        raise ValueError(f"{key} needs a time zone, such as Z for UTC")
    if "T" not in value:
        raise ValueError(f"{key} needs a time and not only a date")
    return learning._iso(epoch)


def parse(raw: bytes) -> dict:
    """One checked engagement, or ValueError that says what is wrong."""
    if len(raw) > MAX_BYTES:
        raise ValueError(f"larger than {MAX_BYTES} bytes")
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("not readable JSON") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise ValueError(f"not a {SCHEMA} document")
    version = doc.get("schema_version")
    if not isinstance(version, str) or version.split(".")[0] != "1":
        raise ValueError(f"schema_version {str(version)[:20]!r} is not supported; this hub reads 1.x")
    slug = doc.get("slug")
    if not isinstance(slug, str) or not _SLUG_RE.match(slug):
        raise ValueError("slug must be 1 to 64 lower-case letters, digits and hyphens")
    title = " ".join(_CTRL_RE.sub(" ", str(doc.get("title") or "")).split())[:MAX_TITLE]
    starts, ends = _time(doc, "starts_at", True), _time(doc, "ends_at", False)
    if ends and ends <= starts:
        raise ValueError("ends_at must be after starts_at")
    targets = doc.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("targets must list at least one address or CIDR")
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"more than {MAX_TARGETS} targets")
    nets = []
    for item in targets:
        try:
            if not isinstance(item, str):
                raise ValueError
            net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"target {str(item)[:60]!r} is not an address or CIDR") from exc
        # A scope that covers every address labels every finding as a test.
        if net.prefixlen == 0:
            raise ValueError("a target that covers every address is not a scope")
        nets.append(str(net.network_address) if net.num_addresses == 1 else str(net))
    return {"slug": slug, "title": title or slug, "starts_at": starts, "ends_at": ends,
            "targets": sorted(set(nets))}


def sync(conn) -> dict:
    """Read the scope files and store what they say.

    A bad file is named and skipped; the last good copy stays. An engagement
    whose file is gone stays too, because the test did happen.
    """
    global _last
    out = {"files": 0, "errors": [], "present": set()}
    base = folder()
    try:
        if not base.is_dir():
            return out
        paths = sorted(p for p in base.iterdir() if p.suffix == ".json" and p.is_file())
        stats = [(p, p.stat()) for p in paths]
    except OSError as exc:
        out["errors"].append({"file": base.name, "reason": f"not readable: {type(exc).__name__}"})
        return out
    seen = (str(config.DB_PATH), [(str(p), s.st_mtime_ns, s.st_size, s.st_ino) for p, s in stats])
    if _last is not None and _last[0] == seen:
        return _last[1]
    if len(paths) > MAX_FILES:
        out["errors"].append({"file": base.name, "reason": f"only the first {MAX_FILES} files were read"})
    stored = {r["slug"]: dict(r) for r in conn.execute("SELECT * FROM engagements")}
    for path in paths[:MAX_FILES]:
        name = _CTRL_RE.sub(" ", path.name)[:80]
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_BYTES + 1)
            item = parse(raw)
            if item["slug"] in out["present"]:
                raise ValueError(f"another file already uses the slug {item['slug']}")
        except OSError as exc:
            out["errors"].append({"file": name, "reason": f"not readable: {type(exc).__name__}"})
            continue
        except ValueError as exc:
            out["errors"].append({"file": name, "reason": str(exc)})
            continue
        out["files"] += 1
        out["present"].add(item["slug"])
        digest = hashlib.sha256(raw).hexdigest()
        old = stored.get(item["slug"])
        if old is not None and old["sha256"] == digest:
            continue
        conn.execute(
            "INSERT INTO engagements (slug, title, starts_at, ends_at, targets, sha256, imported_at) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(slug) DO UPDATE SET title=excluded.title, "
            "starts_at=excluded.starts_at, ends_at=excluded.ends_at, targets=excluded.targets, "
            "sha256=excluded.sha256, imported_at=excluded.imported_at",
            (item["slug"], item["title"], item["starts_at"], item["ends_at"],
             json.dumps(item["targets"]), digest, learning._iso(learning._now())))
        audit.record(conn, "system", "engagement.imported" if old is None else "engagement.changed",
                     f"engagement:{item['slug']}", {
                         "starts_at": item["starts_at"], "ends_at": item["ends_at"],
                         "targets": len(item["targets"]), "sha256": digest}, "")
    _last = (seen, out)
    return out


def _row(row, now: float) -> dict:
    item = dict(row)
    item["targets"] = json.loads(row["targets"])
    item["state"] = ("planned" if learning._parse_iso(row["starts_at"]) > now else
                     "ended" if row["ends_at"] and learning._parse_iso(row["ends_at"]) < now else "running")
    return item


def listing(conn, now: float | None = None) -> list[dict]:
    current = learning._now(now)
    return [_row(r, current) for r in conn.execute("SELECT * FROM engagements ORDER BY starts_at DESC, slug")]


def get(conn, slug: str, now: float | None = None) -> dict | None:
    row = conn.execute("SELECT * FROM engagements WHERE slug=?", (slug,)).fetchone()
    return _row(row, learning._now(now)) if row else None


def labels(conn, rows, items: list[dict] | None = None, now: float | None = None) -> dict[str, list[dict]]:
    """{finding key: engagements it falls inside}.

    `opened` is true when the finding was first seen inside the window. False
    means it was there before the test and was seen again during it.
    """
    from . import decisions

    current = learning._now(now)
    items = listing(conn, current) if items is None else items
    if not items or not rows:
        return {}
    nets = {e["slug"]: [ipaddress.ip_network(t) for t in e["targets"]] for e in items}
    where = decisions.hosts_of(conn, rows)
    out: dict[str, list[dict]] = {}
    for row in rows:
        first, last = (learning._parse_iso(row[c]) or 0.0 for c in ("first_seen", "last_seen"))
        addresses = []
        for name in where[row["key"]]:
            try:
                addresses.append(ipaddress.ip_address(name))
            except ValueError:
                continue
        for e in items:
            start = learning._parse_iso(e["starts_at"])
            end = learning._parse_iso(e["ends_at"]) if e["ends_at"] else max(current, last)
            if first > end or last < start:
                continue
            if any(a in net for a in addresses for net in nets[e["slug"]] if net.version == a.version):
                out.setdefault(row["key"], []).append(
                    {"slug": e["slug"], "title": e["title"], "opened": first >= start})
    return out


def annotate(conn, rows: list[dict]) -> list[dict]:
    found = labels(conn, rows)
    for row in rows:
        row["engagements"] = found.get(row["key"], [])
    return rows


def findings_in(conn, engagement: dict) -> list[dict]:
    """The findings inside one engagement, in every state."""
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings ORDER BY first_seen, id")]
    found = labels(conn, rows, [engagement])
    out = [dict(r, opened=found[r["key"]][0]["opened"]) for r in rows if r["key"] in found]
    out.sort(key=lambda r: (not r["opened"], -store.SEVERITIES.index(r["severity"]), r["id"]))
    return out


def scope_seed(conn) -> dict:
    """The observed hosts as a scope file that a person must finish.

    starts_at is empty on purpose. The hub refuses the file until a person sets
    the window, so an export is never an authorisation.
    """
    targets = []
    for host in store.current_inventory(conn):
        try:
            targets.append(str(ipaddress.ip_address(host["address"])))
        except ValueError:
            continue
    stamp = datetime.fromtimestamp(learning._now(), timezone.utc)
    return {"schema": SCHEMA, "schema_version": SCHEMA_VERSION, "generated_at": learning._iso(stamp.timestamp()),
            "slug": f"scope-{stamp:%Y-%m-%d}", "title": "Observed hosts: remove what is out of scope",
            "starts_at": "", "ends_at": "", "targets": targets}
