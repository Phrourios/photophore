"""The scanner fixture verifier: real fixtures pass, and each kind of mistake fails."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.fixtures import FixtureProber, verify  # noqa: E402

CHECKS = ROOT / "sensors" / "scanner" / "checks"
FIXTURES = ROOT / "sensors" / "scanner" / "fixtures"


def one_check(tmp_path, body: str, name="x"):
    checks = tmp_path / "checks"
    checks.mkdir()
    (checks / "one.toml").write_text(body)
    return checks


def one_fixture(tmp_path, payload: dict):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "x.json").write_text(json.dumps(payload))
    return fixtures


def fixture_data(**overrides):
    data = {
        "check": "x",
        "positive": {
            "routes": [{"method": "GET", "path": "/x", "json": {"a": 1}}],
            "expect": {"service": "x", "version": "", "auth": "unknown",
                       "models": [], "findings": [], "mcp_tools": []},
        },
        "negative": {"routes": [], "expect": None},
    }
    data.update(overrides)
    return data


def test_the_real_checks_all_have_passing_fixtures():
    results = verify(CHECKS, FIXTURES)
    assert len(results) == 14
    assert all(r["ok"] for r in results), [r for r in results if not r["ok"]]


def test_a_check_without_a_fixture_fails(tmp_path):
    checks = one_check(tmp_path, '[[check]]\nname = "x"\nidentify = { path = "/x", json_keys = ["a"] }\n')
    results = verify(checks, tmp_path / "fixtures")
    assert len(results) == 1 and not results[0]["ok"]
    assert "fixture" in " ".join(results[0]["errors"])


def test_a_wrong_expected_service_fails(tmp_path):
    checks = one_check(tmp_path, '[[check]]\nname = "x"\nfixture = "x"\nidentify = { path = "/x", json_keys = ["a"] }\n')
    data = fixture_data()
    data["positive"]["expect"]["service"] = "not-x"
    fixtures = one_fixture(tmp_path, data)
    result, = verify(checks, fixtures)
    assert result["coverage"] == "pass" and result["positive"] == "fail" and not result["ok"]
    assert any("service" in e for e in result["errors"])


def test_a_check_path_missing_from_the_fixture_fails(tmp_path):
    checks = one_check(
        tmp_path,
        '[[check]]\nname = "x"\nfixture = "x"\nidentify = { path = "/x", json_keys = ["a"] }\n'
        'version = { path = "/y", json_path = "version" }\n')
    fixtures = one_fixture(tmp_path, fixture_data())
    result, = verify(checks, fixtures)
    assert result["coverage"] == "fail" and not result["ok"]
    assert any("/y" in e for e in result["errors"])


def test_post_routes_match_the_jsonrpc_method():
    prober = FixtureProber([
        {"method": "POST", "path": "/mcp", "rpc": "initialize",
         "json": {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2026-07-28"}}},
        {"method": "POST", "path": "/mcp", "rpc": "tools/list",
         "json": {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "echo"}]}}},
    ])
    init = prober.post_json("http", "127.0.0.1", 8080, "/mcp", {"method": "initialize"})
    listing = prober.post_json("http", "127.0.0.1", 8080, "/mcp", {"method": "tools/list"})
    assert init.json()["id"] == 1
    assert listing.json()["id"] == 2
    assert prober.post_json("http", "127.0.0.1", 8080, "/mcp", {"method": "unknown"}) is None
    assert prober.requests == 3
