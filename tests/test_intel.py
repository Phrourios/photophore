"""Which CVE first, what moves a severity, and what "not checked" may not say."""
import json
import os
import time

import pytest

from app import db as dbmod, findings, intel, knowledge, learning, mcp_profiles, tools
from app import platform_store as store
from tests.test_finding_groups import OLLAMA, match, rows
from tests.test_knowledge import CONTEXT, CVE as RECORD, write_ledger

A, B, C = "CVE-2024-37032", "CVE-2026-7482", "CVE-2026-103663"
KEV_ROW = {"date_added": "2026-12-22", "due_date": "2026-12-25", "ransomware": True, "name": "Ollama RCE"}


@pytest.fixture(autouse=True)
def one_data_folder(tmp_path, monkeypatch):
    """The tools read PHOTOPHORE_DATA, the hub reads config.DATA_DIR."""
    monkeypatch.setenv("PHOTOPHORE_DATA", str(tmp_path))


def iso(age_days=0.0):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age_days * 86400))


def put(base, name, entries, age_days=0.0, **head):
    folder = base / "intel"
    folder.mkdir(exist_ok=True)
    doc = {"schema": f"photophore.intel.{name}", "schema_version": "1.0", "generated_at": iso(age_days),
           "source": {"data_date": iso(age_days), "attribution": "by <b>them</b>"}, **head, "entries": entries}
    tmp = folder / "x.tmp"
    tmp.write_text(json.dumps(doc))
    os.replace(tmp, folder / f"{name}.json")


def template(cve, *tags, path=None):
    return {"severity": "critical", "path": path or f"http/cves/2024/{cve}.yaml", "tags": list(tags)}


def note(base, *records, **kw):
    """A ledger written now, so its age does not depend on the day of the test."""
    return write_ledger(base, *records, **{"generated_at": iso(), **kw})


def verdict(cve=A, value="vetted", **more):
    return {**RECORD, "cve": cve, "verdict": value, **more}


def members(*pairs):
    return [{"member": m, "severity": s, "detail": {"aliases": list(a)}} for m, s, *a in pairs]


def one(conn):
    found = rows(conn)
    assert len(found) == 1
    return found[0]


def detail(conn):
    row = one(conn)
    return intel.enrich(conn, row, row["members"])


# ---------------------------------------------------------------- files that cannot be trusted

def test_no_files_change_nothing_and_say_not_checked(admin_client):
    conn = dbmod.get_conn()
    match(conn, A, "GO-2")
    findings.derive(conn)
    assert one(conn)["title"] == f"{OLLAMA} 0.12.6 matches 2 known advisories"
    assert detail(conn) == {}
    assert "not checked" in admin_client.get(f"/findings/{one(conn)['id']}").text
    answer = tools.TOOL_FUNCS["get_finding"](conn, {"id": one(conn)["id"]})["structuredContent"]
    assert any("KEV, EPSS" in n for n in answer["not_checked"])


@pytest.mark.parametrize("name", ["kev", "epss", "templates"])
@pytest.mark.parametrize("body, why", [
    (b"", ""), (b"{", ""), (b"[]", ""), (b'{"schema":"other","schema_version":"1.0","entries":{"a":[0,0]}}', "not a photophore"),
])
def test_a_broken_public_file_is_refused(client, tmp_path, name, body, why):
    (tmp_path / "intel").mkdir()
    (tmp_path / "intel" / f"{name}.json").write_bytes(body)
    source = getattr(intel.snapshot(), name)
    assert source.state == "refused" and source.why and why in source.why
    assert not source.entries and not source.raw


@pytest.mark.parametrize("name", ["kev", "epss", "templates"])
def test_an_unknown_major_version_and_a_future_date_are_refused(client, tmp_path, name):
    entries = {A: [0.5, 0.5]} if name == "epss" else {A: KEV_ROW}
    put(tmp_path, name, entries, schema_version="2.0")
    assert "reads 1.x" in getattr(intel.snapshot(), name).why
    put(tmp_path, name, entries, age_days=-30)
    assert "future" in getattr(intel.snapshot(), name).why


def test_a_cut_epss_file_and_a_bad_score_give_no_score(client, tmp_path):
    put(tmp_path, "epss", {A: [0.5, 0.5], B: [7, 0.5], C: ["x", 1]})
    snap = intel.snapshot()
    assert intel._epss(snap, A)["score"] == 0.5
    assert intel._epss(snap, B) is None and intel._epss(snap, C) is None
    path = tmp_path / "intel" / "epss.json"
    path.write_bytes(path.read_bytes()[:-20])
    assert intel.snapshot().epss.state == "refused"


def test_an_old_file_never_says_not_listed(client, tmp_path):
    conn = dbmod.get_conn()
    put(tmp_path, "kev", {A: KEV_ROW}, age_days=8)
    match(conn, A, B)
    findings.derive(conn)
    states = {i["cve"]: i["kev_state"] for i in detail(conn)["items"]}
    assert states == {A: "listed", B: "not checked"}
    assert one(conn)["severity"] == "high"  # what the old list says about A is still true
    put(tmp_path, "kev", {A: KEV_ROW})
    assert {i["kev_state"] for i in detail(conn)["items"]} == {"listed", "not listed"}


# ---------------------------------------------------------------- the severity rule

def judged(base, *pairs):
    return intel.judge_members(members(*pairs))


def test_kev_makes_it_high_and_nothing_lowers_it(client, tmp_path):
    put(tmp_path, "kev", {A: KEV_ROW})
    note(tmp_path, verdict(A, "dropped"))
    severity, title = judged(tmp_path, (A, "low"), ("GO-9", "medium"))
    assert severity == ["high", "medium"]
    assert title == f"; most urgent: {A} (in CISA KEV)"


def test_vetted_raises_one_step_only_when_epss_agrees(client, tmp_path):
    put(tmp_path, "kev", {B: KEV_ROW})
    note(tmp_path, verdict(A))
    assert judged(tmp_path, (A, "low"))[0] == ["low"]          # EPSS was not checked
    put(tmp_path, "epss", {A: [0.0999, 0.9]})
    assert judged(tmp_path, (A, "low"))[0] == ["low"]
    put(tmp_path, "epss", {A: [0.10, 0.9]})
    assert judged(tmp_path, (A, "low"))[0] == ["medium"]
    note(tmp_path, verdict(A, "unvetted"))
    assert judged(tmp_path, (A, "low"))[0] == ["low"]          # EPSS alone moves nothing


def test_dropped_lowers_one_step_only_when_kev_was_checked(client, tmp_path):
    note(tmp_path, verdict(A, "dropped"))
    assert judged(tmp_path, (A, "medium"))[0] == ["medium"]    # no KEV file
    put(tmp_path, "kev", {B: KEV_ROW}, age_days=8)
    assert judged(tmp_path, (A, "medium"))[0] == ["medium"]    # an old one
    put(tmp_path, "kev", {B: KEV_ROW})
    assert judged(tmp_path, (A, "medium"), ("GO-2", "medium"))[0] == ["low", "medium"]
    assert judged(tmp_path, (A, "info"))[0] == ["info"]
    assert judged(tmp_path, ("GHSA-1", "medium", A, C))[0] == ["medium"]  # C was not dropped


def test_an_old_export_moves_no_severity(client, tmp_path):
    put(tmp_path, "kev", {B: KEV_ROW})
    note(tmp_path, verdict(A, "dropped"), generated_at=iso(91))
    assert judged(tmp_path, (A, "medium"))[0] == ["medium"]
    assert intel.status()["ledgers"][0]["state"] == "old"


def test_aliases_find_the_cve_through_another_advisory(client, tmp_path):
    put(tmp_path, "kev", {A: KEV_ROW})
    pairs = [("GO-1", "medium", "GHSA-1"), ("GO-2", "low"), ("GHSA-1", "low", A)]
    assert judged(tmp_path, *pairs)[0] == ["high", "low", "high"]


# ---------------------------------------------------------------- the stored finding

def test_the_order_is_kev_then_vetted_then_epss_then_severity(client, tmp_path):
    conn = dbmod.get_conn()
    put(tmp_path, "kev", {A: KEV_ROW})
    put(tmp_path, "epss", {A: [0.01, 0.1], B: [0.02, 0.2], C: [0.9, 0.99]})
    note(tmp_path, verdict(B))
    match(conn, "GO-high", sev="high")
    match(conn, "GO-c", aliases=[C])
    match(conn, "GHSA-b", sev="low", aliases=[B])
    match(conn, A, sev="low")
    findings.derive(conn)
    found = detail(conn)
    assert [i["cve"] or i["advisories"][0] for i in found["items"]] == [A, B, C, "GO-high"]
    assert [i["priority"]["rank"] for i in found["items"]] == [1, 2, 3, 4]
    assert "due date 2026-12-25" in found["items"][0]["priority"]["reason"]
    assert "ransomware" in found["items"][0]["priority"]["reason"]
    assert found["items"][3]["kev_state"] == "no CVE id"


@pytest.mark.parametrize("before_kev", ["medium", "high"])
def test_a_cve_that_enters_kev_raises_an_open_finding_and_alerts_once(client, tmp_path, before_kev):
    conn = dbmod.get_conn()
    match(conn, "GO-1", sev=before_kev, aliases=[A])
    findings.derive(conn)
    learning.end_early(conn, "admin")
    learning.start_production(conn, "admin")
    findings.derive(conn)
    before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    put(tmp_path, "kev", {A: KEV_ROW})
    findings.derive(conn)
    found = one(conn)
    assert found["severity"] == "high" and found["title"].endswith(f"most urgent: {A} (in CISA KEV)")
    alert = conn.execute("SELECT severity, title FROM alerts ORDER BY id DESC").fetchone()
    assert alert["severity"] == "high" and found["title"] in alert["title"]
    findings.derive(conn)
    put(tmp_path, "epss", {A: [0.5, 0.9]})
    findings.derive(conn)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == before + 1


def test_a_rebuild_and_a_file_change_agree(client, tmp_path):
    conn = dbmod.get_conn()
    match(conn, A, B)
    match(conn, C, target="http://192.168.1.21:11434")
    findings.derive(conn)
    put(tmp_path, "kev", {A: KEV_ROW})
    note(tmp_path, verdict(C, "dropped"))
    findings.derive(conn)

    def view():
        return sorted((r["target"], r["severity"], r["title"], r["last_seen"]) for r in rows(conn))
    after_change = view()
    assert [v[1] for v in after_change] == ["high", "low"]
    findings.rebuild(conn)
    assert view() == after_change


def test_a_file_change_opens_no_closed_or_suppressed_finding(client, tmp_path):
    conn = dbmod.get_conn()
    match(conn, A)
    match(conn, A, target="http://192.168.1.21:11434")
    findings.derive(conn)
    first, second = rows(conn)
    findings.set_state(conn, first["id"], findings.STATE_RESOLVED)
    findings.suppress(conn, second["id"])
    put(tmp_path, "kev", {A: KEV_ROW})
    findings.derive(conn)
    assert rows(conn) == []
    assert rows(conn, "resolved")[0]["severity"] == "medium"
    assert rows(conn, "suppressed")[0]["severity"] == "high"  # the KEV mark stays in view


def test_an_advisory_without_a_package_and_a_validated_one_follow_kev(client, tmp_path):
    conn = dbmod.get_conn()
    store.record_integration_events(conn, "repograph", [
        ("vuln.match", "medium", f"vulnerability:{A}", "advisory linked", {"raw_name": A})])
    findings.derive(conn)
    assert one(conn)["severity"] == "medium"
    put(tmp_path, "kev", {A: KEV_ROW})
    findings.derive(conn)
    assert one(conn)["severity"] == "high"
    findings.rebuild(conn)
    assert one(conn)["severity"] == "high"
    assert detail(conn)["items"][0]["cve"] == A


def test_a_decoy_stays_information_with_no_command(client, tmp_path):
    conn = dbmod.get_conn()
    store.register_sensor(conn, "pot-1", "honeypot", "", ["192.168.1.20"], 900)
    put(tmp_path, "kev", {A: KEV_ROW})
    put(tmp_path, "templates", {A: template(A, "rce")})
    match(conn, A, B, sev="high")
    findings.derive(conn)
    found = one(conn)
    assert found["severity"] == "info" and found["title"].startswith("Decoy") and "KEV" not in found["title"]
    item = detail(conn)["items"][0]
    assert item["severity"] == "info" and item["kev"] and item["verify"]["command"] == ""


def test_two_exports_that_disagree_show_both(client, tmp_path):
    conn = dbmod.get_conn()
    put(tmp_path, "kev", {B: KEV_ROW})
    note(tmp_path, verdict(A, "vetted"), name="one")
    note(tmp_path, verdict(A, "dropped", updated_at="2026-12-21T00:00:00Z"), name="two")
    match(conn, A)
    findings.derive(conn)
    local = detail(conn)["items"][0]["local"]
    assert local["source"] == "two" and local["disagree"] == [{"source": "one", "verdict": "vetted"}]
    assert one(conn)["severity"] == "low"


@pytest.mark.parametrize("record, text", [
    (verdict(value="unvetted"), "Read the source before you run it"),
    (verdict(scanner={"path": "checks/o.py", "safe": True}), "Safe verify: checks/o.py"),
    (verdict(scanner={"path": "checks/o.py", "safe": False}), "not marked safe"),
    (verdict(exploit={"ref": "notes/7"}), "Local exploit at notes/7. Read it before you run it."),
    (verdict(value="dropped"), "Dropped by sam on 2026-12-20: works"),
])
def test_each_verdict_gives_its_advice(record, text):
    assert text in intel._advice(record)


def test_context_records_carry_source_and_expiry(client, tmp_path):
    note(tmp_path, CONTEXT, {**CONTEXT, "target": "NAS.example", "expires_at": "2026-01-01"},
         {**CONTEXT, "target": "192.168.1.9", "reason": ""})
    write_ledger(tmp_path, CONTEXT, name="broken", sha256="0" * 64)
    found = {r["target"]: r for r in intel.context_records(dbmod.get_conn())}
    assert set(found) == {"192.168.1.13", "nas.example"}
    assert found["192.168.1.13"]["source"] == "my-notes" and not found["192.168.1.13"]["expired"]
    assert found["nas.example"]["expired"] is True
    assert {led["folder"]: led["state"] for led in intel.status()["ledgers"]} == {"broken": "refused", "my-notes": "ok"}


# ---------------------------------------------------------------- the verify command

@pytest.mark.parametrize("target, safe", [
    ("http://192.168.1.20:11434", "http://192.168.1.20:11434"),
    ("https://nas.example:8443/admin?x=1", "https://nas.example:8443"),
    ("192.168.1.20:11434", "192.168.1.20:11434"),
    ("192.168.1.20", "192.168.1.20"),
    ("http://[2001:db8::1]:80", "http://[2001:db8::1]:80"),
    ("ollama", ""), ("github.com/ollama/ollama", ""), ("", ""),
    ("http://a;rm -rf ~:80", ""), ("http://$(id):80", ""), ("http://-oProxy:80", ""), ("-u:80", ""),
    ("http://user:pw@192.168.1.20", ""), ("file:///etc/passwd", ""), ("http://192.168.1.20:99999", ""),
    ("http://192.168.1.20\n--code", ""), ("http://a`id`.example", ""),
])
def test_only_a_plain_target_reaches_the_command(target, safe):
    assert intel.verify_target(target) == safe


def test_an_ipv6_target_is_quoted():
    out = intel._verify({"id": A, "tags": ["rce"]}, "http://[2001:db8::1]:80", False)
    assert out["command"] == f"nuclei -id {A} -u 'http://[2001:db8::1]:80'"


@pytest.mark.parametrize("tags", [["intrusive"], ["intrusive.vkev"], ["dos"], ["fuzz"], ["file-upload"], None])
def test_a_template_that_can_do_harm_or_is_unknown_gets_no_command(tags):
    out = intel._verify({"id": A, "tags": tags}, "http://192.168.1.20:11434", False)
    assert out["command"] == "" and "no command" in out["note"].lower()


def test_a_template_path_from_the_file_is_checked(client, tmp_path):
    put(tmp_path, "templates", {A: template(A, path="../../etc/x.yaml"), B: template(B, path="http/a/../b.yaml"),
                                C: template(C)})
    snap = intel.snapshot()
    assert intel._template(snap, A)["path"] == "" and intel._template(snap, B)["path"] == ""
    assert intel._template(snap, C)["path"] == f"http/cves/2024/{C}.yaml"


# ---------------------------------------------------------------- the page, the tool and the profiles

def test_the_page_and_the_tool_show_the_ranked_list_and_escape_it(admin_client, tmp_path):
    conn = dbmod.get_conn()
    put(tmp_path, "kev", {A: {**KEV_ROW, "name": "<script>alert(2)</script>"}})
    put(tmp_path, "epss", {A: [0.89633, 0.99794]})
    put(tmp_path, "templates", {A: template(A, "rce", "oast"), B: template(B, "intrusive")})
    note(tmp_path, verdict(A, summary="<script>alert(3)</script>", scanner={"path": "checks/<i>.py", "safe": True}))
    match(conn, A, B, *[f"GO-{i}" for i in range(20)], fixed="0.13.0")
    findings.derive(conn)
    pk = one(conn)["id"]
    page = admin_client.get(f"/findings/{pk}").text
    assert "<script>alert(" not in page and "<b>them</b>" not in page and "<i>.py" not in page
    assert f"nuclei -id {A} -u http://192.168.1.20:11434" in page and intel.WARNING in page
    assert f"nuclei -id {B}" not in page and "marked intrusive" in page
    assert "89.6 percent" in page and "due 2026-12-25" in page and "secret-host" not in page
    answer = tools.TOOL_FUNCS["get_finding"](conn, {"id": pk})["structuredContent"]
    assert len(answer["intel"]["items"]) == tools.MAX_RANKED
    assert answer["intel"]["items"][0]["verify"]["command"].endswith("http://192.168.1.20:11434")
    assert any("12 less urgent" in n for n in answer["not_checked"])


@pytest.mark.parametrize("profile", ["observer", "cloud-need-to-know"])
def test_a_limited_profile_gets_no_target_and_no_command(client, tmp_path, profile):
    conn = dbmod.get_conn()
    put(tmp_path, "templates", {A: template(A, "rce")})
    match(conn, A)
    findings.derive(conn)
    full = tools.TOOL_FUNCS["get_finding"](conn, {"id": one(conn)["id"]})
    assert "192.168.1.20" in json.dumps(full["structuredContent"]["intel"])
    text = json.dumps(mcp_profiles.apply_profile(profile, "get_finding", full, conn, key=b"k"))
    assert "192.168.1.20" not in text and "nuclei" not in text


def test_large_evidence_still_gives_the_finding(client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    put(tmp_path, "kev", {A: KEV_ROW})
    match(conn, A)
    findings.derive(conn)
    real, calls = tools._result, []

    def tight(payload, **kw):
        calls.append(payload)
        if "intel" in payload:
            raise tools.ToolError("over the byte cap")
        return real(payload, **kw)
    monkeypatch.setattr(tools, "_result", tight)
    answer = tools.TOOL_FUNCS["get_finding"](conn, {"id": one(conn)["id"]})["structuredContent"]
    assert len(calls) == 2 and answer["finding"]["severity"] == "high"
    assert any("did not fit" in n for n in answer["not_checked"])


def test_files_are_read_once_until_they_change(client, tmp_path, monkeypatch):
    put(tmp_path, "kev", {A: KEV_ROW})
    before = intel.signature()
    reads = []
    real = knowledge.read_capped
    monkeypatch.setattr(knowledge, "read_capped", lambda *a: reads.append(a[0].name) or real(*a))
    assert intel.signature() == before and reads == []
    put(tmp_path, "kev", {B: KEV_ROW})
    assert intel.signature() != before and reads == ["kev.json"]
