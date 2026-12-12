"""AI service checks: fingerprint a port, then read version, models, auth and flags."""
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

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
    findings: list = field(default_factory=list)

    def key(self) -> str:
        return f"{self.ip}:{self.port}"


def load_checks(checks_dir: Path) -> list[dict]:
    checks = []
    for path in sorted(Path(checks_dir).glob("*.toml")):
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


class Checker:
    def __init__(self, prober, checks: list[dict]):
        self.prober = prober
        self.checks = checks
        self._cache: dict = {}

    def _get(self, scheme, ip, port, path):
        key = (scheme, ip, port, path)
        if key not in self._cache:
            self._cache[key] = self.prober.get(scheme, ip, port, path)
        return self._cache[key]

    def inspect(self, ip: str, port: int, tunnel: str = "") -> AIService | None:
        scheme = self.prober.scheme_for(ip, port, tunnel)
        if scheme is None:
            return None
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
            if r is not None and r.status == 200:
                svc.auth = "none"
                svc.findings.append(Finding(
                    "medium", f"{check['name']} answers {check['auth']['path']} without authentication", "no-auth"))
            elif r is not None and r.status in (401, 403):
                svc.auth = "required"
        if "models" in check and svc.auth != "required":
            m = check["models"]
            r = self._get(scheme, ip, port, m["path"])
            items = json_get(r.json(), m["list"]) if r is not None and r.status == 200 else _MISSING
            if isinstance(items, list):
                names = [str(i.get(m["field"]))[:128] for i in items if isinstance(i, dict) and m["field"] in i]
                svc.models = sorted(set(names))[:500]
        for flag in check.get("flags", []):
            r = self._get(scheme, ip, port, flag["path"])
            if r is None or r.status != 200:
                continue
            value = json_get(r.json(), flag["json_path"])
            hit = (value is not _MISSING) if flag.get("exists") else (value is not _MISSING and value == flag.get("equals"))
            if hit:
                svc.findings.append(Finding(flag["severity"], flag["summary"], f"flag:{flag['json_path']}"))
        return svc
