"""Findings that stand for many conditions with one fix.

The 7-day soak opened 217 findings for two outdated services, one per
advisory, and they hid the six exposures the soak had planted. A person fixes
the service once, so it is one finding, and each advisory is a member of it.
The same holds for guests that share a hypervisor's management bridge.

This module is pure: which group an event belongs to, and what the finding
says for a set of members. app/findings.py owns the tables.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_TEXT = 200
_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+){0,5})$")
# hv.posture codes that repeat for each guest and have one fix per bridge.
HV_GUEST_CODES = ("guest-on-management-bridge", "nic-firewall-off")


@dataclass(frozen=True)
class Group:
    kind: str
    target: str
    code: str
    member: str
    detail: dict = field(default_factory=dict)


def _text(value, limit: int = MAX_TEXT) -> str:
    return str(value or "").strip()[:limit]


def version_tuple(value) -> tuple | None:
    """A plain release number as a tuple, or None. A pre-release or any other
    form is not ordered here: a wrong 'update to' is worse than none."""
    match = _VERSION_RE.match(str(value or "").strip())
    if not match:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def group_of(kind: str, sensor: str, target: str, summary: str, data: dict) -> Group | None:
    """The group an event belongs to, or None when it is a finding of its own."""
    if kind == "vuln.match":
        package = _text(data.get("raw_package"))
        member = _text(data.get("raw_vuln_id") or data.get("raw_name") or summary)
        if not package or not member:
            return None
        aliases = data.get("aliases")
        return Group(kind, target, f"package\x1f{package}", member, {
            "package": package, "version": _text(data.get("raw_version"), 100),
            "label": _text(data.get("raw_summary")),
            "aliases": [_text(a, 100) for a in aliases[:20]] if isinstance(aliases, list) else [],
            "fixed": _text(data.get("fixed"), 60), "last_affected": _text(data.get("last_affected"), 60),
            "exposure": _text(data.get("exposure"), 40)})
    if kind == "hv.posture":
        code, node = _text(data.get("code")), _text(data.get("node"))
        vmid = data.get("vmid")
        if code not in HV_GUEST_CODES or not node or vmid in (None, ""):
            return None
        bridge, nic = _text(data.get("bridge"), 60), _text(data.get("nic"), 40)
        # Two hypervisors can both have a node named "pve", so the sensor is
        # part of the key. The guest id is the member: the asset id of a guest
        # changes with its address.
        return Group(kind, node, f"{code}\x1f{bridge}\x1f{sensor}", f"{vmid}/{nic}", {
            "code": code, "bridge": bridge, "node": node, "nic": nic,
            "label": _text(data.get("guest")) or str(vmid), "title": _text(summary)})
    return None


def distinct_advisories(members: list[dict]) -> int:
    """Advisories, with one count for ids that name each other as aliases."""
    parent: dict[str, str] = {}

    def find(item: str) -> str:
        parent.setdefault(item, item)
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for m in members:
        root = find(m["member"])
        for alias in m["detail"].get("aliases") or []:
            parent[find(alias)] = root
            root = find(root)
    return len({find(m["member"]) for m in members})


def _advisory_fix(package: str, members: list[dict], default: str) -> str:
    """'Update to X' when the feed says so for the members, else the default."""
    best: tuple | None = None  # (version tuple, is_exclusive, text)
    unknown = 0
    for m in members:
        fixed, last = m["detail"].get("fixed") or "", m["detail"].get("last_affected") or ""
        text = fixed or last
        parsed = version_tuple(text)
        if parsed is None:
            unknown += 1
            continue
        found = (parsed, not fixed, text)
        if best is None or found[:2] > best[:2]:
            best = found
    if best is None:
        return default
    to = f"a version later than {best[2]}" if best[1] else f"{best[2]} or later"
    fix = f"Update {package} to {to}, then restart the service."
    if unknown:
        verb = "advisory names" if unknown == 1 else "advisories name"
        fix += f" {unknown} matching {verb} no fixed version."
    return fix


def describe(kind: str, target: str, members: list[dict], default_fix: str,
             decoy: bool = False) -> tuple[str, str]:
    """(title, fix) for the current members. Each member is a dict with
    `member`, `severity` and `detail`."""
    newest = max(members, key=lambda m: m["event_id"])["detail"]
    if kind == "vuln.match":
        package = newest.get("package") or ""
        named = f"{package} {newest.get('version') or ''}".strip()
        count = distinct_advisories(members)
        if decoy:
            title = (f"Decoy advertises a vulnerable version: {members[0]['member']}" if len(members) == 1
                     else f"Decoy advertises a vulnerable version: {named}, {count} known advisories")
            return title, default_fix
        title = (f"{members[0]['member']} affects {package}" if len(members) == 1
                 else f"{named} matches {count} known advisor{'y' if count == 1 else 'ies'}")
        return title, _advisory_fix(package, members, default_fix)
    if len(members) == 1:
        return newest.get("title") or "Hypervisor posture", default_fix
    bridge = newest.get("bridge") or "a bridge"
    if newest.get("code") == "nic-firewall-off":
        return f"{len(members)} guest NICs on {target} have firewall=0 (bridge {bridge})", default_fix
    return f"{len(members)} guest NICs on {target} share management bridge {bridge}", default_fix
