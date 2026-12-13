"""SARIF 2.1.0 export for findings.

SARIF is a transport format for other tools: a code-scanning dashboard, a
CI annotator or an advisory pipeline. It is an export, not a new source of
truth. The SEF record stays canonical and findings keep their own state.

The module is pure: `to_sarif` takes the dicts that `findings.list_findings`
returns and builds one run. It never reads the database, never calls the
network and never uses a clock, so the same input gives byte-identical JSON
once `json.dumps(..., sort_keys=True)` runs on it.
"""
from .findings import key_for
from .version import VERSION

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://photophore.dev"
AUTOMATION_ID = "photophore/findings"
TOOL_NAME = "Photophore"

# Rule catalog. `defaultLevel` is the SARIF fallback; each result carries the
# level of its finding severity. `id` is stable, so a downstream baseline can
# match it across releases.
RULES = {
    "PH-EXPOSED-NOAUTH": {
        "id": "PH-EXPOSED-NOAUTH",
        "name": "AIExposedWithoutAuth",
        "shortDescription": {"text": "AI service exposed without authentication"},
        "fullDescription": {"text": (
            "A local AI service answers on a reachable port with no API key "
            "or sign-in. Anyone who can route to the port can use the model."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "error",
    },
    "PH-MCP-NOAUTH": {
        "id": "PH-MCP-NOAUTH",
        "name": "MCPEndpointWithoutAuth",
        "shortDescription": {"text": "MCP endpoint without authentication"},
        "fullDescription": {"text": (
            "A Model Context Protocol endpoint is reachable without an access "
            "key, so its tools can be called by anyone who can route to it."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "error",
    },
    "PH-AI-FLAG": {
        "id": "PH-AI-FLAG",
        "name": "AIExposureFlag",
        "shortDescription": {"text": "Scanner flagged an AI exposure condition"},
        "fullDescription": {"text": (
            "The scanner raised a flag for an AI service. The flag code names "
            "the exact condition in the scanner's own rule set."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "warning",
    },
    "PH-AUTH-LOST": {
        "id": "PH-AUTH-LOST",
        "name": "AuthenticationLost",
        "shortDescription": {"text": "A service lost its authentication"},
        "fullDescription": {"text": (
            "A service that required a key on an earlier scan now answers with "
            "none. A config change or a restart likely dropped the key."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "error",
    },
    "PH-MCP-TOOLS-CHANGED": {
        "id": "PH-MCP-TOOLS-CHANGED",
        "name": "MCPToolsChanged",
        "shortDescription": {"text": "The MCP tool list changed"},
        "fullDescription": {"text": (
            "An MCP server offers a different tool list than the last scan. "
            "New tools run with the server's privilege, so review them."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "warning",
    },
    "PH-MODEL-DIGEST-CHANGED": {
        "id": "PH-MODEL-DIGEST-CHANGED",
        "name": "ModelDigestChanged",
        "shortDescription": {"text": "A model digest changed under the same tag"},
        "fullDescription": {"text": (
            "A model served under a tag has a new digest. A tag can be moved, "
            "so compare the digest against a trusted source."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "warning",
    },
    "PH-PORT-OPEN": {
        "id": "PH-PORT-OPEN",
        "name": "PortOpened",
        "shortDescription": {"text": "A port opened since the last scan"},
        "fullDescription": {"text": (
            "A TCP port accepts connections that were closed on the last scan. "
            "Close it or block it when nothing needs it."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "note",
    },
    "PH-VULN-MATCH": {
        "id": "PH-VULN-MATCH",
        "name": "VulnerablePackageReachable",
        "shortDescription": {"text": "A reachable package matches an advisory"},
        "fullDescription": {"text": (
            "A package version reachable on the network matches a public "
            "advisory. Update the package and restart the service."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "warning",
    },
    "PH-DECOY-HIT": {
        "id": "PH-DECOY-HIT",
        "name": "DecoyEndpointHit",
        "shortDescription": {"text": "A decoy endpoint received a request"},
        "fullDescription": {"text": (
            "Something on the network talked to a honeypot decoy. The captured "
            "request is attacker-controlled text; do not follow it."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "note",
    },
    "PH-HOST-EXPOSURE": {
        "id": "PH-HOST-EXPOSURE",
        "name": "HostExposure",
        "shortDescription": {"text": "Host sensor reported an exposure"},
        "fullDescription": {"text": (
            "The local host sensor found a listening socket, a Docker publish "
            "or a firewall gap that exposes a service."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "warning",
    },
    "PH-EXT-FINDING": {
        "id": "PH-EXT-FINDING",
        "name": "ExternalFinding",
        "shortDescription": {"text": "An external sensor reported a finding"},
        "fullDescription": {"text": (
            "An out-of-process extension sensor sent a finding. The extension "
            "owns the rule; Photophore records and exports it."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "note",
    },
    "PH-FINDING": {
        "id": "PH-FINDING",
        "name": "OtherFinding",
        "shortDescription": {"text": "An unrecognised finding"},
        "fullDescription": {"text": (
            "A finding whose kind and code have no dedicated rule. It is "
            "exported so it is not lost, but a rule should be added."
        )},
        "helpUri": "https://docs.photophore.dev/SARIF/",
        "defaultLevel": "note",
    },
}

# Severity -> SARIF result level.
LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

# Codes used by the derivation rules, per kind. The findings table stores only
# the hashed key, not the code, so the code is recovered by rebuilding the key
# for each candidate. The set is small and stable.
_CANDIDATE_CODES = {
    "ai.exposure": ("no-auth", "mcp-no-auth"),
    "scan.diff": ("auth-lost", "mcp-tools-changed", "model-digest-changed",
                  "port-open", "no-auth"),
}


def _code(finding: dict):
    """(code, explicit) for a finding.

    A finding from `list_findings` has no `code`, so the code is recovered
    from the key by trying the codes this module knows. `explicit` says the
    caller passed a code, which lets an unrecognised explicit code fall to
    PH-FINDING instead of the kind's default rule.
    """
    raw = finding.get("code")
    if raw is not None:
        return str(raw), True
    kind = str(finding.get("kind") or "")
    target = str(finding.get("target") or "")
    key = str(finding.get("key") or "")
    if key:
        for candidate in _CANDIDATE_CODES.get(kind, ()):
            if key_for(kind, target, candidate) == key:
                return candidate, False
    return None, False


def rule_for(finding: dict) -> str:
    """Return the rule id that owns this finding."""
    kind = str(finding.get("kind") or "")
    code, explicit = _code(finding)

    if kind == "ai.exposure":
        if code and code.startswith("flag:"):
            return "PH-AI-FLAG"
        if code == "no-auth":
            return "PH-EXPOSED-NOAUTH"
        if code == "mcp-no-auth":
            return "PH-MCP-NOAUTH"
        # An unlabelled ai.exposure finding is a scanner flag we could not
        # name; an explicit unknown code is a rule gap.
        return "PH-FINDING" if explicit else "PH-AI-FLAG"
    if kind == "scan.diff":
        mapping = {
            "auth-lost": "PH-AUTH-LOST",
            "mcp-tools-changed": "PH-MCP-TOOLS-CHANGED",
            "model-digest-changed": "PH-MODEL-DIGEST-CHANGED",
            "port-open": "PH-PORT-OPEN",
            "no-auth": "PH-EXPOSED-NOAUTH",
        }
        return mapping.get(code, "PH-FINDING")
    if kind == "vuln.match":
        return "PH-VULN-MATCH"
    if kind == "pot.hit":
        return "PH-DECOY-HIT"
    if kind == "host.exposure":
        return "PH-HOST-EXPOSURE"
    if kind == "ext":
        return "PH-EXT-FINDING"
    return "PH-FINDING"


def level_for(severity: str) -> str:
    return LEVELS.get(str(severity or ""), "note")


def _message(finding: dict) -> str:
    title = str(finding.get("title") or "").strip() or "Finding"
    if not title.endswith("."):
        title += "."
    fix = str(finding.get("fix") or "").strip()
    return f"{title} Fix: {fix}" if fix else title


def _rule_descriptor(rule_id: str) -> dict:
    """The SARIF shape of one rule: defaultConfiguration, not defaultLevel."""
    rule = RULES[rule_id]
    descriptor = {key: value for key, value in rule.items() if key != "defaultLevel"}
    descriptor["defaultConfiguration"] = {"level": rule["defaultLevel"]}
    return descriptor


def to_sarif(findings, version: str = VERSION) -> dict:
    """Build a SARIF 2.1.0 log with one run for a list of findings."""
    rules = []
    rule_index = {}
    results = []
    for finding in findings:
        rule_id = rule_for(finding)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append(_rule_descriptor(rule_id))
        evidence = finding.get("evidence") or []
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": level_for(finding.get("severity")),
            "message": {"text": _message(finding)},
            "partialFingerprints": {
                "photophoreFindingKey/v1": str(finding.get("key") or ""),
            },
            "properties": {
                "target": finding.get("target", ""),
                "severity": finding.get("severity", ""),
                "state": finding.get("state", ""),
                "fix": finding.get("fix", ""),
                "firstSeen": finding.get("first_seen", ""),
                "lastSeen": finding.get("last_seen", ""),
                "evidenceEventIds": list(evidence),
            },
        })
    return {
        "$schema": SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": version,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                },
            },
            "automationDetails": {"id": AUTOMATION_ID},
            "invocations": [{"executionSuccessful": True}],
            "results": results,
        }],
    }
