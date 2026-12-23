"""AI service checks: fingerprint a port, then read version, models, auth and flags."""
import hashlib
import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .probe import MAX_BODY

_MISSING = object()


def json_get(data, dotted: str):
    cur = data
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


@dataclass
class Finding:
    severity: str
    summary: str
    code: str  # stable id for diffing, e.g. "no-auth" or "flag:features.auth"


@dataclass
class AIService:
    ip: str
    port: int
    scheme: str
    service: str
    version: str = ""
    auth: str = "unknown"  # none, required, unknown
    models: list = field(default_factory=list)
    model_digests: dict = field(default_factory=dict)
    mcp_tools: dict = field(default_factory=dict)
    mcp_tool_fields: dict = field(default_factory=dict)
    mcp_protocol: str = ""
    findings: list = field(default_factory=list)

    def key(self) -> str:
        return f"{self.ip}:{self.port}"


def load_checks(checks_dir: Path) -> list[dict]:
    """AI service checks. checks/web.toml holds the web exposure rules."""
    checks = []
    for path in sorted(Path(checks_dir).glob("*.toml")):
        if path.name == "web.toml":
            continue
        for check in tomllib.loads(path.read_text()).get("check", []):
            if "name" not in check or "identify" not in check:
                raise ValueError(f"{path.name}: every check needs name and identify")
            checks.append(check)
    return checks


def _identified(rule: dict, resp) -> bool:
    """Match one identify (or confirm) rule against a response.

    Default is a 200 JSON object with the named keys. Two optional extensions
    let a rule match without a JSON body:
      status                 an HTTP status, or a list of them, instead of 200
      content_type_contains  a substring that must appear in Content-Type
      header_contains        header name -> substring that must appear in it
    A rule with no json_keys, json_equals, status or content_type_contains
    still never matches, so existing checks behave as before.
    """
    if resp is None:
        return False
    wanted = rule.get("status", 200)
    allowed = wanted if isinstance(wanted, (list, tuple, set)) else [wanted]
    if resp.status not in allowed:
        return False
    for name, needle in (rule.get("header_contains") or {}).items():
        got = (resp.headers or {}).get(name.lower(), "")
        if str(needle).lower() not in str(got).lower():
            return False
    ct_rule = rule.get("content_type_contains")
    if ct_rule is not None and ct_rule.lower() not in (resp.content_type or "").lower():
        return False
    if "json_keys" in rule:
        data = resp.json()
        return isinstance(data, dict) and all(k in data for k in rule["json_keys"])
    if "json_equals" in rule:
        data = resp.json()
        return isinstance(data, dict) and all(json_get(data, k) == v for k, v in rule["json_equals"].items())
    return "status" in rule or ct_rule is not None


MCP_VERSION = "2026-07-28"
MCP_INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "protocolVersion": "2026-07-28",
        "capabilities": {},
        "clientInfo": {"name": "photophore-scanner", "version": "0.1"},
    },
}
MCP_LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
# 2026-07-28 retired initialize and Mcp-Session-Id. The client identity and
# protocol version travel in the request _meta and the headers.
MCP_LIST_NEW = {
    "jsonrpc": "2.0", "id": 2, "method": "tools/list",
    "params": {"_meta": {"io.modelcontextprotocol/clientInfo": {
        "name": "photophore-scanner", "version": "0.1"}}},
}
MCP_HEADERS = {
    "MCP-Protocol-Version": MCP_VERSION,
    "Mcp-Method": "tools/list",
    "Accept": "application/json, text/event-stream",
}
# Fields that make up the canonical tool object, in hash and diff order.
MCP_TOOL_FIELDS = ("title", "description", "inputSchema", "outputSchema", "annotations")
_SNAKE_FIELDS = {"inputSchema": "input_schema", "outputSchema": "output_schema"}


def _rpc_result(resp):
    """The result object from a JSON or SSE JSON-RPC response, or None."""
    if resp is None or resp.status != 200:
        return None
    data = resp.json()
    if data is None and "event-stream" in (resp.content_type or ""):
        for line in resp.body.decode("utf-8", "replace").splitlines():
            if line.startswith("data:"):
                try:
                    data = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if isinstance(data, dict) and "result" in data:
                    break
    return data.get("result") if isinstance(data, dict) else None


def _tool_field(tool: dict, field: str):
    if field in tool:
        return tool[field]
    snake = _SNAKE_FIELDS.get(field)
    return tool.get(snake) if snake else None


def _sha256(value) -> str:
    text = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def _tool_record(tool: dict) -> tuple[str, dict]:
    """The full-object hash and a hash per field. Nothing is truncated."""
    fields = {f: _sha256(_tool_field(tool, f)) for f in MCP_TOOL_FIELDS}
    canonical = {"name": str(tool["name"]), **{f: _tool_field(tool, f) for f in MCP_TOOL_FIELDS}}
    return _sha256(canonical), fields


def mcp_tools(prober, scheme: str, ip: str, port: int) -> tuple[dict, dict, str]:
    """Read tools/list once. No initialize and no tool is called on the
    2026-07-28 path; the older initialize then tools/list path is a fallback.

    Returns (tool hashes by name, per-field hashes by name, protocol).
    """
    listing = prober.post_json(scheme, ip, port, "/mcp", MCP_LIST_NEW, MCP_HEADERS)
    result = _rpc_result(listing)
    tools = result.get("tools") if isinstance(result, dict) else None
    protocol = MCP_VERSION
    if not isinstance(tools, list):
        init = prober.post_json(scheme, ip, port, "/mcp", MCP_INIT)
        result = _rpc_result(init)
        if not isinstance(result, dict):
            return {}, {}, ""
        session = (init.headers or {}).get("mcp-session-id", "")
        headers = {"Mcp-Session-Id": session} if session else {}
        listing = prober.post_json(scheme, ip, port, "/mcp", MCP_LIST, headers)
        result = _rpc_result(listing)
        tools = result.get("tools") if isinstance(result, dict) else None
        protocol = "initialize"
    if not isinstance(tools, list):
        return {}, {}, ""
    found, fields = {}, {}
    for tool in tools[:200]:
        if not isinstance(tool, dict) or "name" not in tool:
            continue
        name = str(tool.get("name"))[:64]
        found[name], fields[name] = _tool_record(tool)
    return dict(sorted(found.items())), {k: fields[k] for k in sorted(fields)}, protocol


# A busy or restarting service gives these. They say nothing about its settings.
NO_ANSWER_STATUSES = (429, 500, 502, 503, 504)


class _Recorder:
    """Passes requests to the prober and notes one that got no usable answer."""

    def __init__(self, prober):
        self.prober = prober
        self.missed = False
        self.refused = False

    def note(self, resp):
        stream = resp is not None and "event-stream" in (resp.content_type or "")
        if resp is None or resp.status in NO_ANSWER_STATUSES or (resp.cut and not stream) \
                or len(resp.body or b"") >= MAX_BODY:
            self.missed = True
        elif resp.status in (401, 403):
            self.refused = True
        return resp

    def post_json(self, *args, **kwargs):
        return self.note(self.prober.post_json(*args, **kwargs))


class Checker:
    """`complete` maps each port that answered every request of a run to the
    codes that stay open there. A port that is not in it was not checked in
    full, so nobody may read a missing finding on it as a fix."""

    def __init__(self, prober, checks: list[dict]):
        self.prober = prober
        self.checks = checks
        self.complete: dict[str, list[str]] = {}
        self._cache: dict = {}
        self._seen = _Recorder(prober)

    def _get(self, scheme, ip, port, path):
        key = (scheme, ip, port, path)
        if key not in self._cache:
            self._cache[key] = self.prober.get(scheme, ip, port, path)
        return self._seen.note(self._cache[key])

    def inspect(self, ip: str, port: int, tunnel: str = "") -> AIService | None:
        self._seen = _Recorder(self.prober)
        self._undecided: set[str] = set()
        self.complete.pop(f"{ip}:{port}", None)
        self._spoke_http = False
        svc = self._inspect(ip, port, tunnel)
        if self._spoke_http and not self._seen.missed:
            found = {f.code for f in svc.findings} if svc else set()
            self.complete[f"{ip}:{port}"] = sorted(found | self._undecided)
        return svc

    def _inspect(self, ip: str, port: int, tunnel: str) -> AIService | None:
        scheme = self.prober.scheme_for(ip, port, tunnel)
        if scheme is None:
            return None
        self._spoke_http = True
        for check in self.checks:
            ident = check["identify"]
            if not _identified(ident, self._get(scheme, ip, port, ident["path"])):
                continue
            confirm = ident.get("confirm")
            if confirm and not self._confirmed(confirm, scheme, ip, port):
                continue
            return self._describe(check, scheme, ip, port)
        return None

    def _confirmed(self, rule: dict, scheme: str, ip: str, port: int) -> bool:
        """A second endpoint that must also match, so a common path such as
        /version cannot name the service alone."""
        r = self._get(scheme, ip, port, rule["path"])
        if r is None:
            return False
        if r.status in rule.get("statuses", []):
            return True
        return _identified(rule, r)

    def _describe(self, check: dict, scheme: str, ip: str, port: int) -> AIService:
        svc = AIService(ip=ip, port=port, scheme=scheme, service=check["name"])
        if "version" in check:
            r = self._get(scheme, ip, port, check["version"]["path"])
            value = json_get(r.json(), check["version"]["json_path"]) if r is not None and r.status == 200 else _MISSING
            if value is not _MISSING and isinstance(value, (str, int, float)):
                svc.version = str(value)[:64]
        if "auth" in check:
            r = self._get(scheme, ip, port, check["auth"]["path"])
            flag = check["auth"].get("json_path")
            protected = json_get(r.json(), flag) if flag and r is not None and r.status == 200 else False
            if protected is True:
                svc.auth = "required"
            elif r is not None and r.status == 200 and protected is False:
                svc.auth = "none"
                svc.findings.append(Finding(
                    "medium", f"{check['name']} answers {check['auth']['path']} without authentication", "no-auth"))
            elif r is not None and r.status in (401, 403):
                svc.auth = "required"
            else:
                self._undecided.add("no-auth")
        if svc.auth != "required":
            self._undecided.add("auth-lost")
        if "models" in check and svc.auth != "required":
            m = check["models"]
            r = self._get(scheme, ip, port, m["path"])
            items = json_get(r.json(), m["list"]) if r is not None and r.status == 200 else _MISSING
            if isinstance(items, list):
                names = [str(i.get(m["field"]))[:128] for i in items if isinstance(i, dict) and m["field"] in i]
                svc.models = sorted(set(names))[:500]
        if "digests" in check and svc.auth != "required":
            d = check["digests"]
            r = self._get(scheme, ip, port, d["path"])
            items = json_get(r.json(), d["list"]) if r is not None and r.status == 200 else _MISSING
            if isinstance(items, list):
                found = {}
                for item in items[:500]:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get(d["name"], ""))[:128]
                    digest = str(item.get(d["digest"], ""))[:128]
                    if name and digest:
                        found[name] = digest
                svc.model_digests = dict(sorted(found.items()))
        for flag in check.get("flags", []):
            r = self._get(scheme, ip, port, flag["path"])
            if r is None or r.status != 200:
                continue
            value = json_get(r.json(), flag["json_path"])
            hit = (value is not _MISSING) if flag.get("exists") else (value is not _MISSING and value == flag.get("equals"))
            if hit:
                svc.findings.append(Finding(flag["severity"], flag["summary"], f"flag:{flag['json_path']}"))
        if check["name"] == "mcp-http" and svc.auth != "required":
            self._seen.refused = False
            svc.mcp_tools, svc.mcp_tool_fields, svc.mcp_protocol = mcp_tools(
                self._seen, scheme, ip, port)
            if not svc.mcp_tools and not self._seen.refused:
                self._undecided.add("mcp-no-auth")
            if svc.mcp_tools:
                svc.findings.append(Finding(
                    "high",
                    f"{check['name']} answered tools/list without authentication",
                    "mcp-no-auth"))
        if check["name"] == "mcp-http" and not svc.mcp_tools:
            self._undecided.add("mcp-tools-empty")
        return svc
