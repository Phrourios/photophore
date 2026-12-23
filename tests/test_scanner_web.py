"""Web exposure checks: fixtures, SPA catch-all, redaction, caps and findings."""
import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.probe import Prober, Response  # noqa: E402
from photophore_scanner.run import scan  # noqa: E402
from photophore_scanner.scope import Scope  # noqa: E402
from photophore_scanner.webchecks import (  # noqa: E402
    HostBudget,
    WebChecker,
    load_web_checks,
)

CHECKS = ROOT / "sensors" / "scanner" / "checks"
FIXTURES = ROOT / "tests" / "fixtures" / "web"


def _route(route: dict) -> dict:
    headers = {str(k).lower(): str(v) for k, v in (route.get("headers") or {}).items()}
    content_type = route.get("content_type", "text/plain")
    if "json" in route:
        body = json.dumps(route["json"]).encode("utf-8")
        content_type = route.get("content_type", "application/json")
    elif "body_b64" in route:
        body = base64.b64decode(route["body_b64"])
    else:
        raw = route.get("body", "")
        body = raw.encode("utf-8") if isinstance(raw, str) else raw
    return {
        "method": str(route.get("method", "GET")).upper(),
        "path": route["path"],
        "status": int(route.get("status", 200)),
        "body": body,
        "content_type": content_type,
        "headers": headers,
    }


class WebFixtureProber:
    """Offline prober: exact routes, optional catch-all, records every call."""

    def __init__(self, routes=None, catch_all=None, scheme="http"):
        self.routes = [_route(r) for r in (routes or [])]
        self.catch_all = _route(catch_all) if catch_all else None
        self.scheme = scheme
        self.calls = []

    def _match(self, method, path):
        for route in self.routes:
            if route["method"] == method and route["path"] == path:
                return route
        return self.catch_all

    def get(self, scheme, ip, port, path, headers=None, method="GET", max_bytes=None):
        self.calls.append({"scheme": scheme, "path": path, "headers": dict(headers or {}),
                           "method": method, "max_bytes": max_bytes})
        if scheme != self.scheme:
            return None
        route = self._match(method, path)
        if route is None:
            return Response(404, b"not found", "text/plain")
        return Response(route["status"], route["body"], route["content_type"], dict(route["headers"]))


def _fixture_names() -> list[str]:
    return sorted(p.stem for p in FIXTURES.glob("*.json"))


def test_every_web_check_and_version_has_a_fixture():
    rules = load_web_checks(CHECKS)
    names = {c["name"] for c in rules["checks"]} | {v["name"] for v in rules["versions"]}
    have = set(_fixture_names())
    assert names - have == set(), f"missing fixtures: {sorted(names - have)}"
    assert have - names == set(), f"orphan fixtures: {sorted(have - names)}"


def test_every_check_uses_at_most_two_requests():
    rules = load_web_checks(CHECKS)
    for check in rules["checks"]:
        if "paths" in check:
            assert len(check["paths"]) <= 2, check["name"]
        if "steps" in check:
            assert len(check["steps"]) <= 2, check["name"]


@pytest.mark.parametrize("name", _fixture_names())
def test_fixture_positive_and_negative(name):
    fixture = json.loads((FIXTURES / f"{name}.json").read_text())
    rules = load_web_checks(CHECKS)
    for case_name in ("positive", "negative"):
        case = fixture[case_name]
        scheme = case.get("scheme", fixture.get("scheme", "http"))
        tls = case.get("tls", fixture.get("tls"))
        prober = WebFixtureProber(case.get("routes", []), case.get("catch_all"), scheme=scheme)
        checker = WebChecker(prober, rules, throttle=False)
        result = checker.inspect("192.168.1.10", 8080, tls=tls)
        want = case["expect"]
        if result is None:
            assert want["findings"] == [], f"{name} {case_name}: no result"
            assert not want.get("product")
            continue
        got = [{"code": f.code, "severity": f.severity} for f in result.findings]
        got_codes = sorted((f["code"], f["severity"]) for f in got)
        want_codes = sorted((f["code"], f["severity"]) for f in want["findings"])
        assert got_codes == want_codes, f"{name} {case_name}"
        if "path" in (want["findings"][0] if want["findings"] else {}):
            want_paths = sorted(f["path"] for f in want["findings"])
            assert sorted(f.path for f in result.findings) == want_paths
        assert result.product == want.get("product", ""), f"{name} {case_name} product"
        assert result.version == want.get("version", ""), f"{name} {case_name} version"
        for finding in result.findings:
            assert len(finding.evidence.encode("utf-8")) <= 200


def test_spa_catch_all_is_not_a_finding():
    index = "<html><head><title>App</title></head><body>spa</body></html>"
    prober = WebFixtureProber([], catch_all={"path": "/", "body": index, "content_type": "text/html"})
    checker = WebChecker(prober, load_web_checks(CHECKS), throttle=False)
    result = checker.inspect("192.168.1.10", 8080)
    assert result is not None and result.findings == []
    assert prober.calls[0]["path"].startswith("/.photophore-probe-")


def test_env_help_page_and_placeholders_are_not_findings():
    rules = load_web_checks(CHECKS)
    env_check = [c for c in rules["checks"] if c["name"] == "env-file"]
    help_page = "Example environment file:\nDB_HOST=your-db-host\nAPI_KEY=your-key-here\n"
    prober = WebFixtureProber([{"path": "/.env", "body": help_page, "content_type": "text/plain"}])
    result = WebChecker(prober, {"checks": env_check, "versions": []}, throttle=False).inspect(
        "192.168.1.10", 8080)
    assert result.findings == []


def test_secret_value_never_reaches_an_event(tmp_path):
    secret = "-".join(("tok", "very", "private", "998877"))
    body = f"DB_HOST=db.local\nSECRET_KEY={secret}\nDEBUG=true\n".encode()

    def opener(url, timeout):
        path = "/" + url.split("://", 1)[1].partition("/")[2]
        if path == "/.env":
            return Response(200, body, "text/plain")
        return Response(404, b"not found", "text/plain")

    def fake_nmap(cmd):
        if "-sV" in cmd:
            return '<nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/>' \
                   '<ports><port protocol="tcp" portid="80"><state state="open"/>' \
                   '<service name="http" product="nginx"/></port></ports></host></nmaprun>'
        return '<nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/>' \
               '<ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>'

    lb = tmp_path / "nmap-services"
    lb.write_text("http\t80/tcp\t0.48\n")
    from photophore_scanner.config import Config

    cfg = Config(sensor_name="scanner-1", hub_url="http://hub", key="k" * 20,
                 state_dir=tmp_path / "state",
                 scope=Scope.from_dict({"include": ["192.168.1.0/24"]}),
                 top_ports=1, extra_ports=[], nmap_services=lb, checks_dir=CHECKS,
                 web_checks=True, web_rate_per_host=4, web_max_requests_per_host=60,
                 web_opt_out=[])
    events, snap = scan(cfg, run_nmap=fake_nmap,
                        prober=Prober(cfg.scope, opener=opener), log=lambda *_: None)
    web = [e for e in events if e["kind"] == "web.exposure"]
    assert len(web) == 1
    ev = web[0]
    assert ev["data"]["code"] == "env-exposed"
    assert ev["data"]["path"] == "/.env"
    assert "DB_HOST" in ev["data"]["evidence"] and "SECRET_KEY" in ev["data"]["evidence"]
    assert secret not in json.dumps(ev)
    assert set(ev["data"]) >= {"code", "path", "evidence", "severity", "fix"}
    assert snap["hosts"]["192.168.1.5"]["ports"]["80"]["service"] == "http"


def test_scope_deny_and_opt_out_make_no_requests():
    rules = load_web_checks(CHECKS)
    scope = Scope.from_dict({"include": ["192.168.1.0/24"], "deny": ["192.168.1.66"],
                             "no_probe": [{"target": "192.168.1.20", "ports": [80]}]})
    prober = WebFixtureProber([], catch_all={"path": "/", "body": "ok"})
    checker = WebChecker(prober, rules, scope=scope, opt_out=["192.168.1.30"],
                         throttle=False)
    assert checker.inspect("192.168.1.66", 80) is None
    assert checker.inspect("192.168.1.20", 80) is None
    assert checker.inspect("192.168.1.30", 80) is None
    assert checker.inspect("192.168.1.30", 8080) is None
    assert prober.calls == []


def test_request_cap_and_rate_limit():
    budget = HostBudget(rate=4, max_requests=2, throttle=False)
    assert budget.take() and budget.take() and not budget.take()
    clock = {"t": 0.0}
    sleeps = []

    def fake_now():
        return clock["t"]

    def fake_sleep(seconds):
        sleeps.append(round(seconds, 3))
        clock["t"] += seconds

    limited = HostBudget(rate=4, max_requests=10, throttle=True, sleep=fake_sleep, now=fake_now)
    for _ in range(5):
        assert limited.take()
    assert sleeps == [0.25, 0.25, 0.25, 0.25]

    prober = WebFixtureProber([], catch_all={"path": "/", "body": "ok"})
    checker = WebChecker(prober, load_web_checks(CHECKS), max_requests_per_host=2, throttle=False)
    checker.inspect("192.168.1.10", 8080)
    assert len(prober.calls) == 2


def test_no_hsts_check_because_browsers_ignore_it_on_an_ip_address():
    # The scanner reaches services by IP address (RFC 6797 section 8.1.1).
    assert "missing-hsts" not in {c["code"] for c in load_web_checks(CHECKS)["checks"] if "code" in c}


def test_nginx_and_python_directory_listing_markers():
    rules = load_web_checks(CHECKS)
    check = [c for c in rules["checks"] if c["name"] == "directory-listing"]
    for body in (
        "<html><title>Index of /files</title><a href=\"a\">a</a></html>",
        "<!DOCTYPE HTML><html><title>Directory listing for /</title><a href=\"x\">x</a></html>",
    ):
        prober = WebFixtureProber([{"path": "/", "body": body, "content_type": "text/html"}])
        result = WebChecker(prober, {"checks": check, "versions": []}, throttle=False).inspect(
            "192.168.1.10", 8080)
        assert [f.code for f in result.findings] == ["directory-listing"]


def test_web_checks_never_touch_write_or_heapdump_paths():
    rules = load_web_checks(CHECKS)
    banned = ("heapdump", "generate", "delete", "exec", "shutdown", "restart", "upload")
    for check in rules["checks"]:
        paths = list(check.get("paths", []))
        if "path" in check:
            paths.append(check["path"])
        paths.extend(s.get("path", "") for s in check.get("steps", []))
        for path in paths:
            assert path.startswith("/")
            assert "/actuator/heapdump" not in path and "/actuator/env" not in path
            assert not any(word in path.lower() for word in banned), path


def test_web_exposure_event_becomes_a_finding(admin_client):
    from app import db as dbmod
    from app import findings
    from app import platform_store as store
    from tests.test_platform_admin import add, make_sensor

    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    assert "web.exposure" in store.EVENT_KINDS
    assert "web.exposure" in store.KINDS_BY_SENSOR["scanner"]
    event_id = add(conn, scanner, "web.exposure", "high", "192.168.1.10:80",
                   "Git metadata is readable at /.git/HEAD",
                   {"code": "git-exposed", "path": "/.git/HEAD", "url_path": "/.git/HEAD",
                    "evidence": "git HEAD file: ref: refs/heads/main", "severity": "high",
                    "fix": "Block /.git at the web server."})
    findings.derive(conn)
    rows = [f for f in findings.list_findings(conn) if f["kind"] == "web.exposure"]
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert rows[0]["evidence"] == [event_id]
    assert "Block /.git" in rows[0]["fix"]


def test_a_fixed_web_problem_closes_its_finding(admin_client):
    from app import db as dbmod
    from app import findings
    from tests.test_platform_admin import add, make_sensor

    conn = dbmod.get_conn()
    scanner = make_sensor(conn)

    def found(target, code):
        add(conn, scanner, "web.exposure", "medium", target, f"{code} on {target}", {"code": code})

    def checked(state):
        add(conn, scanner, "scan.run", "info", "2 services", "web exposure checks",
            {"check": "web-exposure", "target": "2 services", "ports": "80", "started_at": "2026-12-23T10:00:00Z",
             "ended_at": "2026-12-23T10:01:00Z", "result_count": 2, "web_state": state})
        findings.derive(conn)
        return {(f["target"], f["title"].split()[0]) for f in findings.list_findings(conn)
                if f["kind"] == "web.exposure" and f["state"] == "open"}

    found("192.168.1.10:80", "cors-credentials")
    found("192.168.1.10:80", "git-exposed")
    found("192.168.1.11:80", "git-exposed")
    # A run that checked nothing in full, or an older scanner, closes nothing.
    assert len(checked({})) == 3
    assert len(checked(None)) == 3
    # .10 was checked in full and only Git is still open. .11 did not answer in full.
    assert checked({"192.168.1.10:80": ["git-exposed"]}) == {
        ("192.168.1.10:80", "git-exposed"), ("192.168.1.11:80", "git-exposed")}
    # The problem comes back: the finding opens again.
    found("192.168.1.10:80", "cors-credentials")
    assert ("192.168.1.10:80", "cors-credentials") in checked(
        {"192.168.1.10:80": ["cors-credentials", "git-exposed"]})


def test_an_unanswered_request_is_not_a_clean_check():
    rules = load_web_checks(CHECKS)
    scope = Scope.from_dict({"include": ["192.168.1.0/24"]})

    def answers(url, timeout):
        return None if url.endswith("/.git/HEAD") else Response(404, b"no", "text/plain", {})

    def inspect(opener):
        return WebChecker(Prober(scope, opener=opener), rules, scope=scope, throttle=False).inspect("192.168.1.10", 80)

    assert inspect(answers).complete is False
    clean = inspect(lambda url, timeout: Response(404, b"no", "text/plain", {}))
    assert clean.complete is True
    assert clean.not_checked == {"tls-expired", "tls-self-signed"}  # no TLS data on this run
