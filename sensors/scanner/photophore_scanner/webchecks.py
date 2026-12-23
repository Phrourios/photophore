"""Web exposure checks: read-only GET proofs against HTTP and HTTPS services.

The rules live in ``checks/web.toml``. Every check confirms a hit from the
response content, never from the status code alone. The engine makes at most
two requests per check, plus one shared random-path probe per service that
detects SPA catch-all responses and debug pages. Each host is limited to 4
requests per second and a total request cap per scan.

Evidence is short and redacted: never more than 200 bytes of proof, never a
file body, and for .env only the variable names.
"""
import re
import secrets
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

EVIDENCE_LIMIT = 200
DEFAULT_RATE = 4
DEFAULT_MAX_REQUESTS = 60
MAX_BODY_SMALL = 16384


@dataclass
class WebFinding:
    severity: str
    summary: str
    code: str
    path: str
    evidence: str
    fix: str


@dataclass
class WebResult:
    scheme: str
    product: str = ""
    version: str = ""
    findings: list = field(default_factory=list)
    complete: bool = True  # every check request got an answer
    not_checked: set = field(default_factory=set)  # codes this run could not check


def redact(value, limit: int = EVIDENCE_LIMIT) -> str:
    """Printable, single-line text, capped to `limit` UTF-8 bytes."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    text = " ".join(text.split())
    raw = text.encode("utf-8")
    if len(raw) > limit:
        text = raw[:limit].decode("utf-8", "ignore")
    return text


def load_web_checks(checks_dir) -> dict:
    """Read checks/web.toml. Returns {"checks": [...], "versions": [...]}."""
    path = Path(checks_dir)
    if path.is_dir():
        path = path / "web.toml"
    data = tomllib.loads(Path(path).read_text())
    checks = data.get("check", [])
    for check in checks:
        if "name" not in check or "type" not in check:
            raise ValueError(f"{path.name}: every web check needs name and type")
        if check["type"] == "content" and "code" not in check:
            raise ValueError(f"{path.name}: {check['name']} needs code")
    return {"checks": checks, "versions": data.get("version", [])}


def _dotted(data, path: str):
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class HostBudget:
    """Per-host request count and rate. At most `rate` requests per second."""

    def __init__(self, rate: int = DEFAULT_RATE, max_requests: int = DEFAULT_MAX_REQUESTS,
                 throttle: bool = True, sleep=time.sleep, now=time.monotonic):
        self.rate = max(1, min(int(rate), 4))
        self.max_requests = int(max_requests)
        self.throttle = throttle
        self._sleep = sleep
        self._now = now
        self.count = 0
        self._last = 0.0
        self._interval = 1.0 / self.rate

    def take(self) -> bool:
        if self.count >= self.max_requests:
            return False
        if self.throttle and self.count:
            wait = self._last + self._interval - self._now()
            if wait > 0:
                self._sleep(wait)
        self._last = self._now()
        self.count += 1
        return True


class WebChecker:
    def __init__(self, prober, rules: dict, scope=None, opt_out=(),
                 rate_per_host: int = DEFAULT_RATE, max_requests_per_host: int = DEFAULT_MAX_REQUESTS,
                 throttle: bool = True, sleep=time.sleep, now=time.monotonic):
        self.prober = prober
        self.checks = rules.get("checks", rules if isinstance(rules, list) else [])
        self.versions = rules.get("versions", []) if isinstance(rules, dict) else []
        self.scope = scope
        self.opt_out = set(str(x) for x in opt_out)
        self._budgets: dict = {}
        self._cache: dict = {}
        self._rate = rate_per_host
        self._max = max_requests_per_host
        self._throttle = throttle
        self._sleep = sleep
        self._now = now

    def _budget(self, ip: str) -> HostBudget:
        if ip not in self._budgets:
            self._budgets[ip] = HostBudget(
                self._rate, self._max, self._throttle, self._sleep, self._now)
        return self._budgets[ip]

    def _fetch(self, ip: str, port: int, scheme: str, path: str,
               headers: dict | None = None, max_bytes: int | None = None):
        key = (ip, port, scheme, path, tuple(sorted((headers or {}).items())), max_bytes)
        if key in self._cache:
            return self._cache[key]
        if not self._budget(ip).take():
            self._cache[key] = None
            return None
        resp = self.prober.get(scheme, ip, port, path, headers=headers, max_bytes=max_bytes)
        self._cache[key] = resp
        return resp

    def _get(self, result, *args, **kwargs):
        """One check request. No answer (a timeout, a stalled body, a busy
        server or the request cap) means that this service was not fully checked."""
        resp = self._fetch(*args, **kwargs)
        if resp is None or resp.status in (429, 502, 503, 504) or resp.cut:
            result.complete = False
        return resp

    def inspect(self, ip: str, port: int, tunnel: str = "", tls: dict | None = None) -> WebResult | None:
        if ip in self.opt_out or f"{ip}:{port}" in self.opt_out:
            return None
        if self.scope is not None and not self.scope.may_probe(ip, port):
            return None
        probe_path = "/.photophore-probe-" + secrets.token_hex(8)
        order = ("https", "http") if tunnel == "ssl" else ("http", "https")
        scheme = ""
        probe_resp = None
        for candidate in order:
            resp = self._fetch(ip, port, candidate, probe_path, max_bytes=65536)
            if resp is not None:
                scheme, probe_resp = candidate, resp
                break
        if not scheme:
            return None
        result = WebResult(scheme=scheme)
        self._detect_version(result, ip, port, scheme)
        for check in self.checks:
            kind = check["type"]
            if kind == "content":
                self._run_content(check, result, ip, port, scheme, probe_resp, probe_path)
            elif kind == "admin":
                self._run_admin(check, result, ip, port, scheme, probe_resp)
            elif kind == "cors":
                self._run_cors(check, result, ip, port, scheme)
            elif kind == "headers":
                self._run_headers(check, result, ip, port, scheme)
            elif kind == "tls":
                self._run_tls(check, result, tls)
        return result

    # ------------------------------------------------------------------ version

    def _detect_version(self, result: WebResult, ip: str, port: int, scheme: str) -> None:
        for rule in self.versions:
            resp = self._fetch(ip, port, scheme, rule["path"])
            if resp is None or resp.status != 200:
                continue
            text = resp.body.decode("utf-8", "replace")
            markers = rule.get("match_body", [])
            if isinstance(markers, str):
                markers = [markers]
            lower = text.lower()
            if markers and not any(str(m).lower() in lower for m in markers):
                continue
            where = rule.get("where", "server")
            source = (resp.headers or {}).get("server", "") if where == "server" else text
            match = re.search(rule["regex"], source, re.I)
            if not match:
                continue
            try:
                version = match.group("version")
            except IndexError:
                version = ""
            result.product = str(rule.get("product", ""))[:64]
            result.version = str(version or "")[:64]
            return

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _catch_all(resp, probe_resp) -> bool:
        if resp is None or probe_resp is None:
            return False
        if resp.status != probe_resp.status:
            return False
        return bool(resp.body) and resp.body == probe_resp.body

    @staticmethod
    def _format(template: str, **values) -> str:
        text = str(template)
        for key, value in values.items():
            text = text.replace("{" + key + "}", str(value))
        return text[:512]

    def _add(self, result: WebResult, check: dict, path: str, evidence: str, **summary_values):
        summary = self._format(check.get("summary", "{path}"), path=path, **summary_values)
        result.findings.append(WebFinding(
            severity=str(check.get("severity", "info")),
            summary=summary,
            code=str(check.get("code", "web-exposure")),
            path=path,
            evidence=redact(evidence),
            fix=str(check.get("fix", ""))[:512],
        ))

    # ------------------------------------------------------------------ content

    def _run_content(self, check: dict, result: WebResult, ip: str, port: int,
                     scheme: str, probe_resp, probe_path: str) -> None:
        headers = {}
        max_bytes = check.get("max_bytes")
        if check.get("ranged"):
            headers["Range"] = "bytes=0-511"
            max_bytes = 512
        for path in check.get("paths", []):
            resp = self._get(result, ip, port, scheme, path, headers=headers, max_bytes=max_bytes)
            if resp is None:
                continue
            if self._catch_all(resp, probe_resp):
                continue
            ok, evidence = self._proof(check, path, resp)
            if ok:
                self._add(result, check, path, evidence)
                return
        if check.get("include_probe") and probe_resp is not None:
            ok, evidence = self._proof(check, probe_path, probe_resp)
            if ok:
                self._add(result, check, probe_path, evidence)

    def _proof(self, check: dict, path: str, resp) -> tuple[bool, str]:
        proof = check.get("proof", "")
        body = resp.body or b""
        text = body.decode("utf-8", "replace")
        lower = text.lower()
        if proof == "git_head":
            head = text.lstrip()
            first = head.splitlines()[0].strip() if head.splitlines() else ""
            if re.match(r"^ref:\s+refs/", first) or re.match(r"^[0-9a-fA-F]{40}$", first):
                return True, f"git HEAD file: {first[:100]}"
            return False, ""
        if proof == "env_file":
            return _proof_env(resp)
        if proof == "backup":
            return _proof_backup(path, body)
        if proof == "directory_listing":
            if resp.status != 200:
                return False, ""
            if "index of /" in lower or "directory listing for /" in lower:
                if "href=" in lower or "<a " in lower:
                    return True, "directory listing marker present"
            return False, ""
        if proof == "openapi":
            return _proof_openapi(path, resp, text, lower)
        if proof == "actuator_links":
            data = resp.json()
            if resp.status != 200 or not isinstance(data, dict):
                return False, ""
            links = data.get("_links")
            if not isinstance(links, dict):
                return False, ""
            keys = {str(k).lower() for k in links}
            wanted = {str(x).lower() for x in check.get("links", [])}
            found = sorted(wanted & keys)
            if found:
                return True, "actuator exposes: " + ", ".join(found)
            return False, ""
        if proof == "django_debug":
            if "debug = true" in lower and any(
                    marker in lower for marker in (
                        "django", "traceback", "exception value", "you're seeing this error",
                        "you\u2019re seeing this error")):
                return True, "Django debug page marker present"
            return False, ""
        if proof == "phpinfo":
            if "phpinfo()" in lower and ("php version" in lower or "php credits" in lower):
                return True, "phpinfo() page marker present"
            return False, ""
        if proof == "werkzeug":
            if "werkzeug debugger" in lower and any(
                    marker in lower for marker in (
                        "__debugger__", "console locked", "interactive console",
                        "the debugger caught an exception")):
                return True, "Werkzeug debugger marker present"
            return False, ""
        return False, ""

    # ------------------------------------------------------------------ admin

    def _run_admin(self, check: dict, result: WebResult, ip: str, port: int,
                   scheme: str, probe_resp) -> None:
        app = check.get("app", "")
        if "steps" in check:
            first_path = ""
            for step in check.get("steps", []):
                resp = self._get(result, ip, port, scheme, step["path"])
                if resp is None or not self._step_match(step, resp, step["path"]):
                    return
                first_path = first_path or step["path"]
            if first_path:
                self._add(result, check, first_path,
                          f"{app} endpoints answered without authentication", app=app)
            return
        max_bytes = check.get("max_bytes")
        for path in check.get("paths", []):
            resp = self._get(result, ip, port, scheme, path, max_bytes=max_bytes)
            if resp is None:
                continue
            if self._catch_all(resp, probe_resp):
                continue
            if self._step_match(check, resp, path):
                self._add(result, check, path,
                          f"{app or 'Admin page'} marker present without a login form", app=app)
                return

    def _step_match(self, rule: dict, resp, path: str) -> bool:
        proof = rule.get("proof", "")
        if proof == "json_keys":
            data = resp.json()
            want = rule.get("keys", [])
            return resp.status == 200 and isinstance(data, dict) and all(k in data for k in want)
        if proof == "json_list":
            data = resp.json()
            return resp.status == 200 and isinstance(data, list)
        if proof == "json_match":
            data = resp.json()
            if resp.status != 200 or not isinstance(data, dict):
                return False
            if not all(k in data for k in rule.get("keys", [])):
                return False
            return all(_dotted(data, k) == v for k, v in (rule.get("equals") or {}).items())
        if proof == "json_status":
            allowed = rule.get("status", 200)
            return resp.status == allowed
        if proof == "html_marker":
            if resp.status != 200:
                return False
            lower = (resp.body or b"").decode("utf-8", "replace").lower()
            if str(rule.get("marker", "")).lower() not in lower:
                return False
            if rule.get("require_no_password") and _has_password_input(lower):
                return False
            return True
        return False

    # ------------------------------------------------------------------ cors

    def _run_cors(self, check: dict, result: WebResult, ip: str, port: int, scheme: str) -> None:
        origin = check.get("origin", "https://photophore.invalid")
        path = check.get("path", "/")
        resp = self._get(result, ip, port, scheme, path, headers={"Origin": origin})
        if resp is None:
            return
        headers = resp.headers or {}
        allow = str(headers.get("access-control-allow-origin", "")).strip()
        creds = str(headers.get("access-control-allow-credentials", "")).strip().lower()
        if allow == origin and creds == "true":
            self._add(result, check, path, f"origin {origin} echoed with credentials true")

    # ------------------------------------------------------------------ headers

    def _run_headers(self, check: dict, result: WebResult, ip: str, port: int, scheme: str) -> None:
        proof = check.get("proof", "")
        max_bytes = check.get("max_bytes")
        if proof == "login_headers":
            for path in check.get("paths", []):
                resp = self._get(result, ip, port, scheme, path, max_bytes=max_bytes or 65536)
                if resp is None or resp.status != 200:
                    continue
                lower = (resp.body or b"").decode("utf-8", "replace").lower()
                if not _has_password_input(lower):
                    continue
                headers = resp.headers or {}
                if not headers.get("x-frame-options") and not headers.get("content-security-policy"):
                    self._add(result, check, path,
                              "login page without X-Frame-Options or Content-Security-Policy")
                return

    # ------------------------------------------------------------------ tls

    def _run_tls(self, check: dict, result: WebResult, tls: dict | None) -> None:
        cert = tls.get("certificate") if isinstance(tls, dict) else None
        if not isinstance(cert, dict):
            result.not_checked |= {str(check.get("code_expired", "tls-expired")),
                                   str(check.get("code_selfsigned", "tls-self-signed"))}
            return
        path = check.get("path", "/")
        if cert.get("expired"):
            summary = self._format(check.get("summary_expired", "TLS certificate is expired at {path}"),
                                   path=path)
            result.findings.append(WebFinding(
                severity=str(check.get("severity_expired", "low")), summary=summary,
                code=str(check.get("code_expired", "tls-expired")), path=path,
                evidence=redact("certificate not_after is in the past"),
                fix=str(check.get("fix_expired", ""))[:512]))
        subject = str(cert.get("subject", ""))
        issuer = str(cert.get("issuer", ""))
        if subject and subject == issuer:
            summary = self._format(check.get("summary_selfsigned", "TLS certificate is self-signed at {path}"),
                                   path=path)
            result.findings.append(WebFinding(
                severity=str(check.get("severity_selfsigned", "info")), summary=summary,
                code=str(check.get("code_selfsigned", "tls-self-signed")), path=path,
                evidence=redact("certificate subject equals issuer"),
                fix=str(check.get("fix_selfsigned", ""))[:512]))


def _has_password_input(lower: str) -> bool:
    return re.search(r"type\s*=\s*[\"']?password", lower) is not None


_PLACEHOLDER_RE = re.compile(r"^(?:your[-_].*|<.*>|\.\.\.|changeme|example|xxx+|replace[-_].*)$", re.I)


def _proof_env(resp) -> tuple[bool, str]:
    if resp.status != 200:
        return False, ""
    content_type = (resp.content_type or "").lower()
    if "html" in content_type:
        return False, ""
    text = (resp.body or b"").decode("utf-8", "replace")
    lower = text.lower()
    if any(tag in lower for tag in ("<html", "<!doctype", "<body", "<pre", "<code")):
        return False, ""
    names: list[str] = []
    real_value = False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Z][A-Z0-9_]{0,64})=(.*)$", line)
        if not match:
            continue
        name, value = match.group(1), match.group(2).strip()
        if name not in names:
            names.append(name)
        if value and not _PLACEHOLDER_RE.match(value[:64]):
            real_value = True
    if len(names) < 2 or not real_value:
        return False, ""
    return True, "variable names: " + ", ".join(names[:20])


def _proof_backup(path: str, body: bytes) -> tuple[bool, str]:
    if not body:
        return False, ""
    lower_path = path.lower()
    if lower_path.endswith(".zip"):
        if body.startswith(b"PK\x03\x04") or body.startswith(b"PK\x05\x06"):
            return True, "zip archive magic bytes"
        return False, ""
    if lower_path.endswith(".ds_store"):
        if body.startswith(b"\x00\x00\x00\x01Bud1") or body[4:8] == b"Bud1":
            return True, ".DS_Store magic bytes"
        return False, ""
    if lower_path.endswith(".sql"):
        head = body[:512].lower()
        patterns = (
            (rb"(?m)^create\s+table\s+\S+", "create table"),
            (rb"(?m)^insert\s+into\s+\S+", "insert into"),
            (rb"(?m)^drop\s+table\s+\S+", "drop table"),
            (rb"--\s*mysql dump", "-- mysql dump"),
            (rb"postgresql database dump", "postgresql database dump"),
            (rb"sqlite format 3", "sqlite format 3"),
        )
        for pattern, label in patterns:
            if re.search(pattern, head):
                return True, f"SQL marker: {label}"
        return False, ""
    return False, ""


def _proof_openapi(path: str, resp, text: str, lower: str) -> tuple[bool, str]:
    if resp.status != 200:
        return False, ""
    if path.lower().endswith("/swagger-ui/"):
        if "swagger-ui" in lower and "swagger" in lower:
            return True, "Swagger UI page marker present"
        return False, ""
    data = resp.json()
    if not isinstance(data, dict):
        return False, ""
    version = data.get("openapi") or data.get("swagger")
    paths = data.get("paths")
    if isinstance(version, str) and isinstance(paths, dict):
        return True, f"OpenAPI {redact(version, 20)} with {len(paths)} paths"
    return False, ""
