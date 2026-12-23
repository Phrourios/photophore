"""Which detection rule belongs to a finding.

A finding says that something is open or changed. A rule in detections/ says how
to see somebody use it. The rules are ours, in Sigma form, and the hub only
shows them: it runs no rule and reads no log.

Some findings have no log source that would show an attack. Then the answer is
an empty list and a sentence that says so.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import config

FOLDER = "detections"
MAX_RULE_BYTES = 16 * 1024

_MANAGE, _CALLER = "ai_api_management_from_network", "ai_api_unknown_caller"
_BIND, _MCP = "ai_server_wildcard_bind", "mcp_server_package_runner"
_AGENT, _DECOY = "agent_config_file_written", "decoy_address_contacted"
_PVE_API, _PVE_CLI = "proxmox_api_token_change", "proxmox_token_without_privsep"
_ADMIN, _PRIVATE = "web_admin_page_opened", "web_private_file_served"

# (kind, code) -> rule files, the most useful first.
RULES: dict[tuple[str, str], tuple[str, ...]] = {
    ("ai.exposure", "no-auth"): (_MANAGE, _CALLER),
    ("ai.exposure", "mcp-no-auth"): (_MCP,),
    ("scan.diff", "no-auth"): (_MANAGE, _CALLER),
    ("scan.diff", "auth-lost"): (_MANAGE, _CALLER),
    ("scan.diff", "model-digest-changed"): (_MANAGE,),
    ("scan.diff", "mcp-no-auth"): (_MCP,),
    ("scan.diff", "mcp-tools-changed"): (_MCP,),
    ("scan.diff", "mcp-rugpull"): (_MCP,),
    ("scan.diff", "mcp-tools-empty"): (_MCP,),
    ("host.exposure", "wildcard-bind"): (_BIND, _MANAGE, _CALLER),
    ("host.exposure", "docker-wildcard-publish"): (_MANAGE, _CALLER),
    ("host.exposure", "ufw-ai-allow"): (_MANAGE, _CALLER),
    ("host.exposure", "agent-config-changed"): (_AGENT,),
    ("host.exposure", "agent-config-removed"): (_AGENT,),
    ("hv.posture", "token-privsep-off"): (_PVE_CLI, _PVE_API),
    ("hv.posture", "token-no-expiry"): (_PVE_API,),
    ("pot.hit", "pot-hit"): (_DECOY,),
    ("ai.request", "origin-new"): (_CALLER,),
    ("ai.model_event", "unattributed-load"): (_CALLER,),
    ("web.exposure", "admin-no-auth"): (_ADMIN,),
    ("web.exposure", "actuator-exposed"): (_ADMIN,),
    ("web.exposure", "git-exposed"): (_PRIVATE,),
    ("web.exposure", "env-exposed"): (_PRIVATE,),
    ("web.exposure", "backup-exposed"): (_PRIVATE,),
    # The rule shows use of the open API, not a certain CVE.
    ("vuln.match", "package\x1fgithub.com/ollama/ollama"): (_MANAGE, _CALLER),
    ("vuln.match", "package\x1fvllm"): (_CALLER,),
}
NONE = "No log source for this. No rule in this release would show an attack on it."
# The host sensor puts a content hash behind these two codes.
_HASHED_RE = re.compile(r"^(agent-config-(?:changed|removed))-[0-9a-f]{0,64}$")
_SCALAR_RE = re.compile(r"^([a-z]+):[ ]+(\S.*)$")


def _base_code(kind: str, code: str) -> str:
    """The code without its per-event or per-caller part."""
    if kind in ("ai.request", "ai.model_event"):
        return code.partition("\x1f")[0]
    match = _HASHED_RE.match(code) if kind == "host.exposure" else None
    return match.group(1) if match else code


def _unquote(value: str) -> str:
    value = value.strip()
    return value[1:-1].replace("''", "'") if len(value) > 1 and value[0] == value[-1] == "'" else value


def parse_rule(text: str) -> dict:
    """The parts of our own rule files that the page shows. This is not a YAML
    parser: the hub has none, and a test keeps the files in this form."""
    out: dict = {"logsource": {}, "tags": [], "falsepositives": [], "description": ""}
    section = ""
    for line in text.splitlines():
        if line[:1] not in ("", " ", "#"):
            section = line.partition(":")[0]
            if match := _SCALAR_RE.match(line):
                if match.group(2) != "|":
                    out[section] = _unquote(match.group(2))
        elif section in ("tags", "falsepositives") and line.startswith("    - "):
            out[section].append(_unquote(line[6:]))
        elif section == "logsource" and ":" in line:
            key, _, value = line.strip().partition(":")
            out["logsource"][key] = _unquote(value)
        elif section == "description" and line.strip():
            out["description"] = f"{out['description']} {line.strip()}".strip()
    return out


def _rule(name: str) -> dict | None:
    path = Path(config.BASE_DIR) / FOLDER / f"{name}.yml"
    try:
        text = path.read_text(encoding="utf-8")[:MAX_RULE_BYTES]
    except OSError:
        return None
    parsed = parse_rule(text)
    source = parsed["logsource"]
    return {
        "file": f"{FOLDER}/{name}.yml", "id": parsed.get("id", ""), "title": parsed.get("title", ""),
        "description": parsed["description"], "level": parsed.get("level", ""), "status": parsed.get("status", ""),
        "technique": next((t[7:].upper() for t in parsed["tags"] if re.match(r"attack\.t\d", t)), ""),
        "logsource": ", ".join(source[k] for k in ("product", "category", "service") if source.get(k)),
        "needs": source.get("definition", ""), "falsepositives": parsed["falsepositives"], "text": text,
    }


def for_finding(kind: str, code: str) -> list[dict]:
    """The rules for one finding kind and code; empty when there is no log source."""
    names = RULES.get((kind, _base_code(kind, str(code or ""))), ())
    return [rule for rule in map(_rule, names) if rule is not None]


def code_of(row) -> str:
    """The code of a findings row, for the codes that have a rule, or "".

    A row keeps only a hash of its kind, target and code, so this looks for the
    known code that gives the same hash. A group has more in its code."""
    from .findings import key_for  # findings is loaded first by the app

    kind, target, key = str(row["kind"]), str(row["target"]), row["key"]
    if kind in ("ai.request", "ai.model_event"):
        # The caller is part of the hash. Only one title belongs to a load without a caller.
        if kind == "ai.request":
            return "origin-new"
        return "unattributed-load" if str(row["title"]).endswith("loaded and no caller was found") else ""
    return next((code for k, code in RULES if k == kind and key_for(kind, target, code) == key), "")


def for_row(row) -> list[dict]:
    return for_finding(str(row["kind"]), code_of(row))
