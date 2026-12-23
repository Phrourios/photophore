"""Decisions: one per finding, remembered, ended by time or by new evidence."""
import json
import re
from datetime import datetime, timezone

import pytest

from app import alerts, audit, db as dbmod, decisions, findings, learning, tools
from app import platform_store as store
from tests.conftest import csrf_of
from tests.helpers import make_user
from tests.test_platform_admin import add, make_sensor

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc).timestamp()
HOUR, DAY = 3600, 86400


@pytest.fixture()
def clock(monkeypatch):
    state = {"now": NOW}
    monkeypatch.setattr(learning, "_CLOCK", lambda: state["now"])
    monkeypatch.setattr(alerts, "now_iso", lambda: learning._iso(state["now"]))
    return state


@pytest.fixture()
def conn(admin_client, clock):
    # The hub's own certificate check is not part of these counts.
    return dbmod.get_conn()


def iso(epoch):
    return learning._iso(epoch)


def expose(conn, target="192.168.1.10:9090", severity="high", at=None, code="no-auth", kind="ai.exposure"):
    sensor = store.active_sensor(conn, "scanner-1") or make_sensor(conn)
    data = {"finding": code, "service": "ollama"} if kind == "ai.exposure" else {"code": code}
    add(conn, sensor, kind, severity, target, f"{code} on {target}", data,
        ts=iso(at if at is not None else learning._now()))
    findings.derive(conn)
    return row(conn, target)


def row(conn, target="192.168.1.10:9090"):
    return conn.execute("SELECT * FROM findings WHERE target=?", (target,)).fetchone()


def audits(conn, key):
    return [(r["action"], json.loads(r["detail"])) for r in conn.execute(
        "SELECT action, detail FROM audit_log WHERE target=? ORDER BY id", (key,))]


def record(**change):
    out = {"type": "context", "target": "192.168.1.10", "declaration": "decoy", "reason": "Placed on purpose",
           "author": "alice", "declared_at": "2026-12-01T00:00:00Z", "expires_at": None, "source": "my-notes"}
    out.update(change)
    return out


# ---------------------------------------------------------------- one finding

def test_a_decision_needs_a_reason_a_known_word_and_an_open_finding(conn):
    f = expose(conn)
    for decision, reason in (("accepted", ""), ("accepted", " \n\t"), ("ignore", "x"), ("open", "x"), ("", "x")):
        with pytest.raises(ValueError):
            decisions.decide(conn, f["id"], decision, reason, "admin")
    for end in ("tomorrow", "2026-12-01", "2026-12-20T11:59:59Z"):
        with pytest.raises(ValueError):
            decisions.decide(conn, f["id"], "accepted", "x", "admin", end)
    with pytest.raises(LookupError):
        decisions.decide(conn, 999, "accepted", "x", "admin")
    assert row(conn)["state"] == "open" and decisions.get(conn, [f["key"]]) == {}
    findings.set_state(conn, f["id"], "resolved")
    with pytest.raises(ValueError):
        decisions.decide(conn, f["id"], "accepted", "x", "admin")


def test_reviewed_stays_open_and_leaves_the_queue(conn):
    f = expose(conn)
    assert [q["id"] for q in decisions.queue(conn)] == [f["id"]]
    decisions.decide(conn, f["id"], "reviewed", "On the list for Friday", "admin")
    assert row(conn)["state"] == "open" and decisions.queue(conn) == []
    action, detail = audits(conn, f["key"])[-1]
    assert action == "finding.reviewed" and detail["reason"] == "On the list for Friday"


def test_an_accepted_finding_opens_again_when_the_decision_ends_and_says_why(conn, clock):
    f = expose(conn)
    decisions.decide(conn, f["id"], "accepted", "Behind the proxy", "admin", iso(NOW + 30 * DAY))
    assert row(conn)["state"] == "suppressed"
    clock["now"] = NOW + 30 * DAY - 1
    findings.derive(conn)
    assert row(conn)["state"] == "suppressed"
    clock["now"] = NOW + 30 * DAY
    findings.derive(conn)
    assert row(conn)["state"] == "open"
    waiting = decisions.queue(conn)
    # It waits from the end of the decision, not from its first sighting.
    assert waiting[0]["age_hours"] == 0 and not waiting[0]["overdue"]
    assert "ended on 2027-01-19" in waiting[0]["decision_note"] and "Behind the proxy" in waiting[0]["decision_note"]
    assert audits(conn, f["key"])[-1][0] == "finding.decision_ended"
    count = len(audits(conn, f["key"]))
    findings.derive(conn)
    assert len(audits(conn, f["key"])) == count


def test_a_reviewed_finding_returns_to_the_queue_when_the_review_ends(conn, clock):
    f = expose(conn)
    decisions.decide(conn, f["id"], "reviewed", "Look again next week", "admin", iso(NOW + 7 * DAY))
    clock["now"] = NOW + 8 * DAY
    # Also before any derive: the agent tool only reads.
    assert "Look again next week" in decisions.queue(conn)[0]["decision_note"]
    findings.derive(conn)
    assert "Look again next week" in decisions.queue(conn)[0]["decision_note"]


def test_a_bare_end_date_includes_that_day():
    assert decisions.expiry("2027-01-31") == "2027-01-31T23:59:59Z"
    assert decisions.expiry("2027-01-31T01:00:00+02:00") == "2027-01-30T23:00:00Z"


def test_a_decision_survives_a_rebuild(conn):
    f = expose(conn)
    g = expose(conn, "192.168.1.11:9090")
    decisions.decide(conn, f["id"], "accepted", "Behind the proxy", "admin")
    decisions.decide(conn, g["id"], "reviewed", "Seen", "admin")
    findings.rebuild(conn)
    findings.derive(conn)
    assert row(conn)["state"] == "suppressed" and row(conn, "192.168.1.11:9090")["id"] != g["id"]
    assert decisions.queue(conn) == []


def test_a_higher_severity_ends_a_review_and_not_an_acceptance(conn, clock):
    f = expose(conn, severity="medium")
    g = expose(conn, "192.168.1.11:9090", severity="medium")
    decisions.decide(conn, f["id"], "reviewed", "Only a test box", "admin")
    decisions.decide(conn, g["id"], "accepted", "Wanted", "admin")
    clock["now"] += HOUR
    expose(conn, severity="medium")
    assert decisions.queue(conn) == []
    expose(conn, severity="high")
    expose(conn, "192.168.1.11:9090", severity="high")
    assert row(conn, "192.168.1.11:9090")["state"] == "suppressed"
    assert [q["id"] for q in decisions.queue(conn)] == [f["id"]]
    note = decisions.queue(conn)[0]["decision_note"]
    assert "severity went from medium to high" in note and "Only a test box" in note


def advisory(conn, name, severity="high"):
    store.record_integration_events(conn, "exploitgraph", [(
        "vuln.match", severity, "192.168.1.10:8000", f"{name} matches", {
            "raw_vuln_id": name, "raw_package": "vllm", "raw_version": "0.10.1"})])
    findings.derive(conn)


@pytest.mark.parametrize("decision", ["reviewed", "accepted"])
def test_a_new_advisory_in_a_group_ends_the_decision(conn, decision):
    advisory(conn, "CVE-2026-0001")
    f = row(conn, "192.168.1.10:8000")
    decisions.decide(conn, f["id"], decision, "One known advisory", "admin")
    advisory(conn, "CVE-2026-0001")
    assert decisions.queue(conn) == []
    advisory(conn, "CVE-2026-0002")
    assert row(conn, "192.168.1.10:8000")["state"] == "open"
    assert "CVE-2026-0002" in decisions.queue(conn)[0]["decision_note"]


def test_an_accepted_finding_that_closed_and_came_back_is_not_asked_again(conn, clock):
    f = expose(conn)
    decisions.decide(conn, f["id"], "accepted", "Wanted", "admin")
    conn.execute("UPDATE findings SET state='resolved'")
    conn.commit()
    clock["now"] += HOUR
    expose(conn)
    assert row(conn)["state"] == "suppressed"


def test_old_suppressed_rows_stay_suppressed_and_can_be_opened(conn, admin_client):
    f = expose(conn)
    findings.suppress(conn, f["id"])
    findings.derive(conn)
    assert row(conn)["state"] == "suppressed"
    page = admin_client.get(f"/findings/{f['id']}").text
    assert "Suppressed with no reason on record" in page and "Unsuppress" in page
    admin_client.post("/findings/unsuppress", data={"csrf": csrf_of(admin_client), "finding_pk": f["id"]})
    assert row(conn)["state"] == "open" and decisions.queue(conn)[0]["id"] == f["id"]


def test_the_learning_review_counts_as_a_decision(conn):
    f, g = expose(conn), expose(conn, "192.168.1.11:9090")
    learning.decide(conn, f["key"], "accept", "Normal here", "admin")
    learning.decide(conn, g["key"], "later", "", "admin")
    assert decisions.queue(conn) == []
    found = decisions.get(conn, [f["key"], g["key"]])
    assert found[f["key"]]["decision"] == "accepted" and found[f["key"]]["reason"] == "Normal here"
    assert found[g["key"]]["decision"] == "reviewed" and found[g["key"]]["reason"]


# ---------------------------------------------------------------- one address

def test_known_device_covers_an_address_but_not_a_later_high(conn, clock):
    f = expose(conn)
    other = expose(conn, "192.168.1.10:8080", "medium", code="directory-listing", kind="web.exposure")
    apart = expose(conn, "192.168.1.101:8080", "medium", code="directory-listing", kind="web.exposure")
    out = decisions.decide(conn, f["id"], "known-device", "My laptop", "admin", iso(NOW + 30 * DAY),
                           whole_address=True)
    assert out == {"covered": 2, "address": "192.168.1.10"}
    assert row(conn, other["target"])["state"] == "suppressed" and row(conn, apart["target"])["state"] == "open"
    assert decisions.get(conn, [other["key"]])[other["key"]]["scope"] == "192.168.1.10"
    learning._put(conn, learning.SET_MODE, "production")
    findings.derive(conn)
    clock["now"] += DAY
    before = len(alerts.list_alerts(conn))
    expose(conn, "192.168.1.10:8081", "medium", code="directory-listing", kind="web.exposure")
    assert row(conn, "192.168.1.10:8081")["state"] == "suppressed"
    assert len(alerts.list_alerts(conn)) == before
    # "My laptop" says nothing about a new service without a login, or a public .git at medium.
    expose(conn, "192.168.1.10:11434")
    expose(conn, "192.168.1.10:8082", "medium", code="git-exposed", kind="web.exposure")
    assert row(conn, "192.168.1.10:11434")["state"] == "open"
    assert row(conn, "192.168.1.10:8082")["state"] == "open"
    clock["now"] = NOW + 31 * DAY
    findings.derive(conn)
    assert {r["state"] for r in conn.execute("SELECT state FROM findings")} == {"open"}
    assert decisions.address_rules(conn) == []


def test_ending_an_address_opens_only_what_it_covered(conn):
    f, g = expose(conn), expose(conn, "192.168.1.10:9091")
    h = expose(conn, "192.168.1.10:9092")
    decisions.decide(conn, g["id"], "accepted", "Wanted", "admin")
    findings.suppress(conn, h["id"])
    decisions.decide(conn, f["id"], "known-device", "My laptop", "admin", whole_address=True)
    assert decisions.end_address(conn, "192.168.1.10", "admin") == 1
    assert [row(conn, x["target"])["state"] for x in (f, g, h)] == ["open", "suppressed", "suppressed"]


def test_a_person_can_open_one_finding_of_a_known_device(conn, admin_client):
    f = expose(conn, severity="medium", code="directory-listing", kind="web.exposure")
    decisions.decide(conn, f["id"], "known-device", "My laptop", "admin", whole_address=True)
    admin_client.post("/findings/unsuppress", data={"csrf": csrf_of(admin_client), "finding_pk": f["id"]})
    findings.derive(conn)
    assert row(conn)["state"] == "open" and "opened this finding again" in decisions.queue(conn)[0]["decision_note"]


def test_a_host_finding_maps_to_the_address_of_its_sensor(conn):
    host = make_sensor(conn, "host-1", "host")
    add(conn, host, "host.exposure", "medium", ":::9090", "wildcard bind", {"code": "wildcard-bind"})
    findings.derive(conn)
    f = row(conn, "host-1 :::9090")
    assert decisions.hosts_of(conn, [f])[f["key"]] == ["192.168.1.40", "host-1"]


# ---------------------------------------------------------------- queue and reminders

def reminders(conn):
    return [a for a in alerts.list_alerts(conn, limit=500) if "for a decision" in a["title"]]


def seed(conn, count, severity="high", age=30 * DAY, start=0):
    for i in range(start, start + count):
        conn.execute(
            "INSERT INTO findings (key, kind, severity, target, title, fix, state, first_seen, last_seen) "
            "VALUES (?,?,?,?,?,?,'open',?,?)",
            (f"k{severity}{i}", "ext", severity, f"192.168.1.{i % 250}:{i}", f"finding {i}", "fix",
             iso(learning._now() - age), iso(learning._now())))
    conn.commit()


@pytest.mark.parametrize("mode", ["learning", "production"])
def test_100_old_findings_after_an_upgrade_send_one_digest(conn, clock, mode):
    learning._put(conn, learning.SET_MODE, mode)
    conn.execute("DELETE FROM alerts")
    seed(conn, 100)
    decisions.settle(conn, records=[])
    for _ in range(20):
        findings.derive(conn)
        clock["now"] += HOUR
    sent = reminders(conn)
    assert len(sent) == 1 and sent[0]["title"].startswith("100 high findings wait")
    assert sent[0]["delivery"] != "learning"
    clock["now"] = NOW + 7 * DAY - 60
    findings.derive(conn)
    assert len(reminders(conn)) == 1
    clock["now"] = NOW + 7 * DAY
    findings.derive(conn)
    findings.derive(conn)
    assert len(reminders(conn)) == 2


def test_findings_that_come_due_one_by_one_send_at_most_one_a_day(conn, clock):
    learning.state(conn)
    for i in range(48):
        seed(conn, 1, age=24 * HOUR, start=i)
        decisions.settle(conn, records=[])
        clock["now"] += HOUR
    assert len(reminders(conn)) == 2


def test_one_high_finding_alerts_once_after_the_limit_and_medium_never(conn, clock):
    f = expose(conn)
    seed(conn, 5, "medium")
    clock["now"] = NOW + 24 * HOUR - 1
    findings.derive(conn)
    assert reminders(conn) == []
    clock["now"] = NOW + 24 * HOUR
    findings.derive(conn)
    sent = reminders(conn)
    assert len(sent) == 1 and sent[0]["finding_id"] == f["id"]
    decisions.decide(conn, f["id"], "reviewed", "Seen", "admin")
    clock["now"] = NOW + 30 * DAY
    findings.derive(conn)
    assert len(reminders(conn)) == 1


def test_a_late_event_does_not_alert_and_remind_at_once(conn, clock):
    expose(conn, at=NOW - 5 * DAY)
    findings.derive(conn)
    assert reminders(conn) == [] and len(alerts.list_alerts(conn)) == 1
    clock["now"] += 24 * HOUR
    findings.derive(conn)
    assert len(reminders(conn)) == 1


def test_a_rebuild_sends_no_reminder(conn, clock):
    expose(conn)
    clock["now"] += 3 * DAY
    findings.rebuild(conn)
    assert reminders(conn) == []


def test_the_queue_shows_high_first_then_the_longest_wait(conn):
    learning.state(conn)
    seed(conn, 1, "medium", 9 * DAY)
    seed(conn, 1, "medium", 6 * DAY, 1)
    seed(conn, 1, "high", HOUR)
    seed(conn, 1, "high", 2 * DAY, 1)
    seed(conn, 1, "low", 90 * DAY)
    waiting = decisions.queue(conn)
    assert [(f["severity"], f["age_hours"], f["overdue"]) for f in waiting] == [
        ("high", 48, True), ("high", 1, False), ("medium", 216, True), ("medium", 144, False)]


# ---------------------------------------------------------------- ledgers

def test_a_ledger_never_suppresses_by_itself(conn):
    expose(conn)
    decisions.settle(conn, records=[record()])
    assert row(conn)["state"] == "open"
    f = decisions.queue(conn)[0]
    p = decisions.proposals(conn, [f], [record()])[f["key"]]
    assert (p["decision"], p["label"], p["source"], p["reason"]) == (
        "accepted", "decoy", "my-notes", "Placed on purpose")


@pytest.mark.parametrize("change", [
    {"reason": ""}, {"author": " "}, {"declaration": "safe"}, {"target": "192.168.1.1"}, {"expired": True},
    {"expires_at": "2026-12-19"}, {"expires_at": "soon"}, {"applies_to": ["web.exposure"]}, {"applies_to": []},
    {"applies_to": "ai.exposure"}, {"target": ""}])
def test_a_record_that_does_not_fit_proposes_nothing(conn, change):
    f = expose(conn)
    assert decisions.proposals(conn, [f], [record(**change), None, "x"]) == {}


def test_targets_can_be_an_address_a_mac_or_a_host_name(conn, monkeypatch):
    f = expose(conn)
    monkeypatch.setattr(store, "current_inventory", lambda conn: [
        {"address": "192.168.1.10", "mac": "AA:BB:CC:DD:EE:01"}, {"address": "192.168.1.9", "mac": ""}])
    for target in ("aa-bb-cc-dd-ee-01", "AA:BB:CC:DD:EE:01"):
        assert decisions.proposals(conn, [f], [record(target=target)])
    assert not decisions.proposals(conn, [f], [record(target="aa:bb:cc:dd:ee:02")])
    g = expose(conn, "Decoy.Example.net:80")
    assert decisions.proposals(conn, [g], [record(target="decoy.example.net.", applies_to=["ai.exposure"])])


def test_the_newer_of_two_ledgers_wins_and_the_conflict_shows(conn):
    f = expose(conn)
    newer = record(source="wiki", declaration="known_device", declared_at="2026-12-02T00:00:00Z")
    for records in ([record(), newer], [newer, record()]):
        p = decisions.proposals(conn, [f], records)[f["key"]]
        assert p["source"] == "wiki" and p["disagrees"] == ["my-notes says decoy"]


def accept(conn, f, records):
    token = decisions.proposals(conn, [f], records)[f["key"]]["token"]
    return decisions.accept(conn, {f["id"]: token}, "admin", records)


def test_an_accepted_proposal_names_its_source_and_a_person(conn):
    f = expose(conn)
    accept(conn, f, [record(expires_at="2027-01-31")])
    assert row(conn)["state"] == "suppressed"
    d = decisions.get(conn, [f["key"]])[f["key"]]
    assert d["author"] == "admin" and d["source"] == "my-notes" and d["expires_at"] == "2027-01-31T23:59:59Z"
    assert d["reason"] == "Decoy, declared by alice: Placed on purpose"
    action, detail = audits(conn, f["key"])[-1]
    assert action == "finding.suppressed" and detail["source"] == "my-notes"


@pytest.mark.parametrize("after,word", [
    ([], "withdrawn"), ([record(target="192.168.1.99")], "withdrawn"),
    ([record(applies_to=["web.exposure"])], "withdrawn"), ([record(source="wiki")], "withdrawn"),
    ([record(expired=True)], "expired"), ([record(expires_at="2026-12-19")], "expired")])
def test_a_record_that_ends_opens_the_finding(conn, after, word):
    f = expose(conn)
    accept(conn, f, [record()])
    decisions.settle(conn, records=after)
    assert row(conn)["state"] == "open"
    assert f"Context {word}" in decisions.queue(conn)[0]["decision_note"]


def test_a_ledger_that_was_not_read_withdraws_nothing(conn, monkeypatch):
    f = expose(conn)
    accept(conn, f, [record()])
    monkeypatch.setattr(decisions, "ledger_records", lambda conn: None)
    decisions.settle(conn)
    assert row(conn)["state"] == "suppressed"
    for unread in ({"my-notes"}, {""}):
        decisions.settle(conn, records=[], unread=unread)
        assert row(conn)["state"] == "suppressed"
    # The text of a record can change, and a MAC can leave the inventory.
    decisions.settle(conn, records=[record(reason="Same decoy, new words", author="bob")])
    assert row(conn)["state"] == "suppressed"


def test_another_refused_ledger_does_not_hold_a_withdrawal(conn):
    f = expose(conn)
    accept(conn, f, [record()])
    decisions.settle(conn, records=[], unread={"wiki"})
    assert row(conn)["state"] == "open"


def test_a_longer_date_in_the_ledger_does_not_extend_what_a_person_accepted(conn, clock):
    f = expose(conn)
    accept(conn, f, [record(expires_at="2026-12-25")])
    clock["now"] = NOW + 7 * DAY
    decisions.settle(conn, records=[record(expires_at="2030-01-01")])
    assert row(conn)["state"] == "open"
    assert "Context expired" in decisions.queue(conn)[0]["decision_note"]


def test_a_person_wins_over_a_ledger(conn):
    f = expose(conn)
    decisions.decide(conn, f["id"], "reviewed", "This is not a decoy", "admin")
    assert decisions.proposals(conn, [row(conn)], [record()]) == {}
    out = decisions.accept(conn, {f["id"]: "x"}, "admin", [record()])
    assert out == {"accepted": [], "changed": [f["id"]]} and row(conn)["state"] == "open"


# ---------------------------------------------------------------- pages

def use(monkeypatch, records):
    monkeypatch.setattr(decisions, "ledger_records", lambda conn: records)


def test_the_page_accepts_what_it_listed_and_nothing_that_changed(conn, admin_client, monkeypatch):
    f, g = expose(conn), expose(conn, "192.168.1.11:9090")
    use(monkeypatch, [record(), record(target="192.168.1.11")])
    page = admin_client.get("/decisions").text
    assert "my-notes proposes 2 decisions" in page and "Placed on purpose" in page
    items = re.findall(r'name="item" value="([^"]+)"', page)
    assert len(items) == 2
    use(monkeypatch, [record(), record(target="192.168.1.11", reason="Other words")])
    assert admin_client.post("/decisions/accept-ledger", data={"csrf": "no", "item": items}).status_code == 403
    r = admin_client.post("/decisions/accept-ledger", data={"csrf": csrf_of(admin_client), "item": items})
    assert r.status_code == 409 and "1 accepted. 1 changed" in r.text
    assert row(conn)["state"] == "suppressed" and row(conn, g["target"])["state"] == "open"
    page = admin_client.get(f"/findings/{g['id']}").text
    assert "Proposed: decoy" in page and "Other words" in page
    token = re.search(r'name="token" value="([^"]+)"', page).group(1)
    data = {"csrf": csrf_of(admin_client), "finding_pk": g["id"], "token": "old"}
    assert admin_client.post("/findings/accept-proposal", data=data).status_code == 409
    data["token"] = token
    assert admin_client.post("/findings/accept-proposal", data=data, follow_redirects=False).status_code == 303
    assert row(conn, g["target"])["state"] == "suppressed"
    assert "my-notes" in admin_client.get(f"/findings/{f['id']}").text


POSTS = (("/findings/decide", {"finding_pk": 1, "decision": "accepted", "reason": "x"}),
         ("/findings/suppress", {"finding_pk": 1, "reason": "x"}),
         ("/findings/accept-proposal", {"finding_pk": 1, "token": "x"}),
         ("/decisions/accept-ledger", {"item": "1:x"}), ("/decisions/end-address", {"address": "192.168.1.10"}),
         ("/decisions/hours", {"high": 1, "medium": 1}))
GETS = ("/decisions", "/engagements", "/engagements/scope.json", "/findings/1/appendix.md")


def test_every_route_needs_an_admin_session_and_csrf(conn, admin_client):
    f = expose(conn)
    for url, data in POSTS:
        assert admin_client.post(url, data=dict(data, csrf="nope")).status_code == 403, url
    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    for url in GETS:
        assert admin_client.get(url, follow_redirects=False).headers["location"] == "/login", url
    for url, data in POSTS:
        assert admin_client.post(url, data=data, follow_redirects=False).headers["location"] == "/login", url
    admin_client.post("/login", data={"username": "member", "password": "member password 1"})
    for url in GETS:
        assert admin_client.get(url).status_code == 404, url
    for url, data in POSTS:
        assert admin_client.post(url, data=data).status_code == 404, url
    assert row(conn)["state"] == "open" and decisions.get(conn, [f["key"]]) == {}


def test_suppress_without_a_reason_changes_nothing_and_says_so(conn, admin_client):
    f = expose(conn)
    r = admin_client.post("/findings/suppress", data={"csrf": csrf_of(admin_client), "finding_pk": f["id"]})
    assert r.status_code == 400 and "a decision needs a reason" in r.text
    assert row(conn)["state"] == "open"


def test_the_decide_form_escapes_covers_an_address_and_shows_the_queue(conn, admin_client):
    f = expose(conn)
    assert "Waits for a decision" in admin_client.get("/dashboard").text
    assert "1 finding waits for a decision" in admin_client.get("/findings").text
    data = {"csrf": csrf_of(admin_client), "finding_pk": f["id"], "decision": "known-address",
            "reason": "<script>alert(1)</script>", "expires_days": "30"}
    assert admin_client.post("/findings/decide", data=dict(data, expires_days="-1")).status_code == 400
    assert admin_client.post("/findings/decide", data=dict(data, expires_days="99999")).status_code == 400
    assert admin_client.post("/findings/decide", data=data, follow_redirects=False).status_code == 303
    for url in ("/decisions", f"/findings/{f['id']}", "/findings?state=suppressed"):
        page = admin_client.get(url).text
        assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)" in page, url
    r = admin_client.post("/decisions/end-address", data={"csrf": csrf_of(admin_client), "address": "192.168.1.10"},
                          follow_redirects=False)
    assert r.status_code == 303 and row(conn)["state"] == "open"
    assert audit.verify(conn) is None


def test_the_hours_setting_has_limits(conn, admin_client):
    csrf = csrf_of(admin_client)
    assert admin_client.post("/decisions/hours", data={"csrf": csrf, "high": 0, "medium": 5}).status_code == 400
    admin_client.post("/decisions/hours", data={"csrf": csrf, "high": 48, "medium": 100})
    assert decisions.hours(conn) == {"high": 48, "medium": 100}
    learning._put(conn, "decisions.high_hours", "-3")
    assert decisions.hours(conn)["high"] == 24


# ---------------------------------------------------------------- agents

def test_agents_see_the_decision_and_the_queue(conn):
    f, g = expose(conn), expose(conn, "192.168.1.11:9090")
    decisions.decide(conn, f["id"], "reviewed", "Known and planned", "admin")
    rows = {r["id"]: r for r in tools.tool_list_findings(conn, {})["structuredContent"]["findings"]}
    assert rows[f["id"]]["decision"]["reason"] == "Known and planned" and rows[g["id"]]["decision"] is None
    one = tools.tool_get_finding(conn, {"id": f["id"]})["structuredContent"]["finding"]
    assert one["decision"]["decision"] == "reviewed"
    out = tools.tool_decision_queue(conn, {"limit": 1})["structuredContent"]
    assert [x["id"] for x in out["findings"]] == [g["id"]] and out["total"] == 1
    assert out["counts"] == {"by_severity": {"high": 1, "medium": 0}, "overdue": 0}


def test_a_new_finding_key_takes_the_decision_that_ends_first(conn):
    decisions.note(conn, "a", "accepted", "first", "admin", NOW)
    decisions.move(conn, "a", "new")
    conn.execute("INSERT INTO finding_decisions VALUES ('b','accepted','second','admin',?,?)",
                 (iso(NOW), iso(NOW + DAY)))
    decisions.move(conn, "b", "new")
    decisions.note(conn, "c", "accepted", "third", "admin", NOW)
    decisions.move(conn, "c", "new")
    found = decisions.get(conn, ["a", "b", "c", "new"])
    assert list(found) == ["new"] and found["new"]["reason"] == "second"
