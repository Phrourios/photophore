"""Our Sigma rules have the right form, and each finding points at the right one."""
import json
import re
import uuid

import pytest

from app import config, db as dbmod, detections, findings, tools
from app import platform_store as store
from tests.test_finding_groups import match

FILES = sorted((config.BASE_DIR / "detections").glob("*.yml"))
KEYS = ["title", "id", "status", "description", "license", "references", "author", "date", "tags", "logsource",
        "detection", "falsepositives", "level"]


def test_every_rule_file_is_used_and_every_mapped_rule_exists():
    used = {name for names in detections.RULES.values() for name in names}
    assert used == {p.stem for p in FILES} and len(FILES) == 10


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_a_rule_has_the_sigma_form(path):
    text = path.read_text(encoding="utf-8")
    assert "\t" not in text and "\r" not in text and text.endswith("\n")
    top = re.findall(r"^([a-z]+):", text, re.M)
    assert top == [k for k in KEYS if k in top] and set(KEYS) - set(top) <= {"tags"}
    assert all((len(line) - len(line.lstrip())) % 4 == 0 for line in text.splitlines()), "indent is 4 spaces"
    rule = detections.parse_rule(text)
    assert uuid.UUID(rule["id"]).version == 4
    assert rule["status"] == "experimental" and rule["license"] == "Apache-2.0"
    assert rule["level"] in ("informational", "low", "medium", "high", "critical")
    assert 10 < len(rule["title"]) <= 256 and rule["description"] and rule["falsepositives"]
    assert rule["logsource"].get("category") and len(rule["logsource"]["definition"]) > 20
    for tag in rule["tags"]:
        assert re.fullmatch(r"attack\.(t\d{4}(\.\d{3})?|[a-z-]+)", tag), tag
    # Every name in the condition is a selection of this rule, and the reverse.
    block = text.split("\ndetection:\n")[1].split("\nfalsepositives:")[0]
    names = [n for n in re.findall(r"^ {4}([a-z_]+):", block, re.M) if n != "condition"]
    condition = re.search(r"^ {4}condition: (.+)$", block, re.M).group(1)
    words = [w for w in condition.split() if w not in ("and", "or", "not", "all", "of", "1", "them")]
    assert names and words
    for word in words:
        assert any(re.fullmatch(word.replace("*", ".*"), n) for n in names), word
    for name in names:
        assert any(re.fullmatch(w.replace("*", ".*"), name) for w in words), name


def test_ids_are_unique():
    ids = [detections.parse_rule(p.read_text())["id"] for p in FILES]
    assert len(set(ids)) == len(ids)


@pytest.mark.parametrize("kind, code, first", [
    ("host.exposure", "wildcard-bind", "ai_server_wildcard_bind"),
    ("ai.exposure", "no-auth", "ai_api_management_from_network"),
    ("hv.posture", "token-privsep-off", "proxmox_token_without_privsep"),
    ("host.exposure", "agent-config-changed-0123456789ab", "agent_config_file_written"),
    ("pot.hit", "pot-hit", "decoy_address_contacted"),
    ("scan.diff", "mcp-tools-changed", "mcp_server_package_runner"),
    ("ai.request", "origin-new\x1fcaller|model", "ai_api_unknown_caller"),
    ("web.exposure", "admin-no-auth", "web_admin_page_opened"),
])
def test_each_kind_with_a_log_source_has_a_rule(kind, code, first):
    found = detections.for_finding(kind, code)
    assert found[0]["file"] == f"detections/{first}.yml"
    assert found[0]["needs"] and found[0]["falsepositives"] and found[0]["text"].startswith("title: ")


@pytest.mark.parametrize("kind, code", [("hub.tls", "ca-expired"), ("hv.posture", "backup-stale"), ("x", ""),
                                        ("host.exposure", "../../etc/passwd")])
def test_no_log_source_is_an_empty_list(kind, code):
    assert detections.for_finding(kind, code) == []


def test_the_codes_in_the_map_are_codes_the_hub_knows():
    named = {(k, c) for k, c in detections.RULES if (k, c) in findings.FIXES}
    others = {c for k, c in detections.RULES if (k, c) not in named}
    assert others == {"wildcard-bind", "docker-wildcard-publish", "ufw-ai-allow", "agent-config-changed",
                      "agent-config-removed", "mcp-no-auth", "package\x1fgithub.com/ollama/ollama",
                      "package\x1fvllm"}


def _finding(conn, kind, code, target="192.168.1.20:11434", title="t"):
    findings._upsert(conn, kind, target, code, "medium", title, "f", 1, store.now_iso(), notify=False, emit=False)
    conn.commit()
    return conn.execute("SELECT * FROM findings WHERE key=?", (findings.key_for(kind, target, code),)).fetchone()


def test_the_page_and_the_tool_show_the_rule_or_say_there_is_none(admin_client):
    conn = dbmod.get_conn()
    with_rule = _finding(conn, "web.exposure", "admin-no-auth")
    without = _finding(conn, "web.exposure", "missing-hsts")
    page = admin_client.get(f"/findings/{with_rule['id']}").text
    assert "Web Admin Page Served To Another Device" in page and "/phpmyadmin/" in page and "T1190" in page
    assert detections.NONE in admin_client.get(f"/findings/{without['id']}").text
    answer = tools.TOOL_FUNCS["get_finding"](conn, {"id": with_rule["id"]})["structuredContent"]
    assert answer["detections"][0]["file"] == "detections/web_admin_page_opened.yml"
    assert "text" not in answer["detections"][0] and answer["detection_note"] == ""
    answer = tools.TOOL_FUNCS["get_finding"](conn, {"id": without["id"]})["structuredContent"]
    assert answer["detections"] == [] and answer["detection_note"] == detections.NONE


def test_a_row_finds_its_code_again(client):
    conn = dbmod.get_conn()
    for kind, code in detections.RULES:
        if kind in ("ai.request", "ai.model_event", "vuln.match"):
            continue
        assert detections.code_of(_finding(conn, kind, code)) == code
    match(conn, "GO-1")
    findings.derive(conn)
    row = conn.execute("SELECT * FROM findings WHERE kind='vuln.match'").fetchone()
    assert [r["file"] for r in detections.for_row(row)][0] == "detections/ai_api_management_from_network.yml"
    swap = _finding(conn, "ai.model_event", "swap-during-active\x1fx", title="a displaced b")
    load = _finding(conn, "ai.model_event", "unattributed-load\x1fm", title="m loaded and no caller was found")
    assert detections.for_row(swap) == [] and detections.for_row(load)
    assert json.dumps(detections.for_row(load))
