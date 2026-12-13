"""Offline fixture verifier for the AI service checks.

Every check in ``checks/*.toml`` names a fixture with its ``fixture`` key.
A fixture file holds one positive and one negative case: a set of routes
that a :class:`FixtureProber` serves, and the service the check must
describe from them. ``verify`` runs both cases for every check and reports
which check is covered, which passes, and which fails.

No network access: routes are local data and the prober never opens a
socket.
"""
import json
from pathlib import Path

from .checks import Checker, load_checks
from .probe import Response

_PART_PATHS = ("version", "models", "digests", "auth")


def _normalise_route(route: dict) -> dict:
    """Turn a fixture route into the shape the prober matches on."""
    if "json" in route:
        body = json.dumps(route["json"], sort_keys=True).encode("utf-8")
        content_type = route.get("content_type", "application/json")
    else:
        raw = route.get("body", "")
        body = raw.encode("utf-8") if isinstance(raw, str) else raw
        content_type = route.get("content_type", "text/plain")
    headers = {str(k).lower(): str(v) for k, v in (route.get("headers") or {}).items()}
    return {
        "method": str(route.get("method", "GET")).upper(),
        "path": route["path"],
        "status": int(route.get("status", 200)),
        "body": body,
        "content_type": content_type,
        "headers": headers,
        "rpc": route.get("rpc"),
    }


class FixtureProber:
    """A prober that answers from fixture routes instead of a network."""

    def __init__(self, routes: list[dict]):
        self.routes = [_normalise_route(r) for r in routes]
        self.requests = 0

    def scheme_for(self, ip: str, port: int, hint_tunnel: str = "") -> str:
        return "http"

    def _match(self, method: str, path: str, rpc=None):
        for route in self.routes:
            if route["method"] != method or route["path"] != path:
                continue
            if rpc is not None and route["rpc"] != rpc:
                continue
            return route
        return None

    def get(self, scheme: str, ip: str, port: int, path: str):
        self.requests += 1
        route = self._match("GET", path)
        if route is None:
            return Response(404, b"not found", "text/plain")
        return Response(route["status"], route["body"], route["content_type"], dict(route["headers"]))

    def post_json(self, scheme: str, ip: str, port: int, path: str, payload: dict,
                  headers: dict | None = None):
        self.requests += 1
        route = self._match("POST", path, (payload or {}).get("method"))
        if route is None:
            return None
        return Response(route["status"], route["body"], route["content_type"], dict(route["headers"]))


def _check_paths(check: dict) -> set[str]:
    """Every GET path the check reads, so a fixture must serve each one."""
    ident = check["identify"]
    paths = {ident["path"]}
    if "confirm" in ident:
        paths.add(ident["confirm"]["path"])
    for part in _PART_PATHS:
        if part in check:
            paths.add(check[part]["path"])
    for flag in check.get("flags", []):
        paths.add(flag["path"])
    return paths


def _evaluate(check: dict, routes: list[dict], expect) -> tuple[bool, list[str]]:
    prober = FixtureProber(routes)
    svc = Checker(prober, [check]).inspect("127.0.0.1", 8080)
    if expect is None:
        if svc is None:
            return True, []
        return False, [f"expected no service, got {svc.service!r}"]
    if svc is None:
        return False, ["expected a service, got none"]

    errors = []
    for field, got, want in (
        ("service", svc.service, expect.get("service")),
        ("version", svc.version, expect.get("version", "")),
        ("auth", svc.auth, expect.get("auth", "unknown")),
    ):
        if got != want:
            errors.append(f"{field}: got {got!r}, want {want!r}")

    want_models = list(expect.get("models", []))
    if list(svc.models) != want_models:
        errors.append(f"models: got {list(svc.models)!r}, want {want_models!r}")

    want_findings = set(expect.get("findings", []))
    got_findings = {f.code for f in svc.findings}
    if got_findings != want_findings:
        errors.append(f"findings: got {sorted(got_findings)!r}, want {sorted(want_findings)!r}")

    want_tools = set(expect.get("mcp_tools", []))
    got_tools = set(svc.mcp_tools)
    if got_tools != want_tools:
        errors.append(f"mcp_tools: got {sorted(got_tools)!r}, want {sorted(want_tools)!r}")

    return not errors, errors


def verify(checks_dir, fixtures_dir) -> list[dict]:
    """Run the positive and negative fixture case for every check.

    Returns one dict per check with ``check`` (the fixture key), the
    ``positive``, ``negative`` and ``coverage`` results (``pass`` or
    ``fail``), an ``errors`` list, and ``ok`` when all three pass.
    """
    checks_dir = Path(checks_dir)
    fixtures_dir = Path(fixtures_dir)
    results = []
    for check in load_checks(checks_dir):
        key = check.get("fixture")
        result = {
            "check": key or check.get("name", "?"),
            "positive": "fail",
            "negative": "fail",
            "coverage": "fail",
            "errors": [],
            "ok": False,
        }
        if not key:
            result["errors"].append("check has no fixture key")
            results.append(result)
            continue

        path = fixtures_dir / f"{key}.json"
        if not path.is_file():
            result["errors"].append(f"missing fixture file {path.name}")
            results.append(result)
            continue
        try:
            fixture = json.loads(path.read_text())
        except ValueError as exc:
            result["errors"].append(f"{path.name} is not valid JSON: {exc}")
            results.append(result)
            continue
        if fixture.get("check") != key:
            result["errors"].append(f"{path.name}: check is {fixture.get('check')!r}, want {key!r}")
            results.append(result)
            continue

        positive = fixture.get("positive") or {}
        negative = fixture.get("negative") or {}

        # Coverage: every GET path the check reads must be served positively.
        served = {r["path"] for r in positive.get("routes", [])
                  if str(r.get("method", "GET")).upper() == "GET"}
        missing = sorted(_check_paths(check) - served)
        if missing:
            result["errors"].append(f"positive routes miss {', '.join(missing)}")
        else:
            result["coverage"] = "pass"

        ok, errors = _evaluate(check, positive.get("routes", []), positive.get("expect"))
        result["positive"] = "pass" if ok else "fail"
        result["errors"].extend(f"positive: {e}" for e in errors)

        ok, errors = _evaluate(check, negative.get("routes", []), negative.get("expect"))
        result["negative"] = "pass" if ok else "fail"
        result["errors"].extend(f"negative: {e}" for e in errors)

        result["ok"] = (result["coverage"] == "pass" and result["positive"] == "pass"
                        and result["negative"] == "pass")
        results.append(result)
    return results
