"""Ownership, review dates and the CSV report for automation jobs."""
import csv
import io
import json
from datetime import datetime, timezone

import pytest

from app import audit, automations, decisions, db as dbmod, findings, learning
from app import platform_store as store
from tests.conftest import csrf_of
from tests.helpers import make_user
from tests.test_platform_admin import add

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


@pytest.fixture()
def hub(admin_client, monkeypatch):
    monkeypatch.setattr(learning, "_CLOCK", lambda: NOW.timestamp())
    conn = dbmod.get_conn()
    store.register_sensor(conn, "host-1", "host", "", [], 900)
    return conn, store.active_sensor(conn, "host-1")


def push_jobs(conn, sensor, jobs):
    """jobs: [(id, name, target, use)] -> host.automation, exposure and inventory."""
    ids, exposures = [], []
    for job_id, name, target, use in jobs:
        ids.append(job_id)
        exposures.append(target)
        add(conn, sensor, "host.automation", "info", target, name, {
            "id": job_id, "name": name, "ai_use": use, "trigger": "timer",
            "schedule": "0 3 * * *", "enabled": True, "routes": ["openai"],
            "source": "/home/dana/job.py", "program": "python3", "files_read": 1,
        })
        add(conn, sensor, "host.exposure", "medium" if use == "calls" else "high", target,
            f"{name} can call a model" if use == "calls" else f"{name} starts an agent",
            {"code": "ai-automation"})
    add(conn, sensor, "host.inventory", "info", "host-1", "host", {
        "automations": {"ids": ids, "checked": ["systemd"], "capped": False, "not_checked": []},
        "exposures": {"ai-automation": exposures},
    })
    findings.derive(conn)


def test_ownership_routes_need_a_signed_in_admin(client):
    r = client.get("/automations/report.csv", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    r = client.post("/automations/ownership", data={"target": "host-1 job", "owner": "Dana"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_ownership_routes_refuse_a_member(admin_client):
    conn = dbmod.get_conn()
    make_user(conn, "member", "member password 1")
    admin_client.cookies.clear()
    admin_client.post("/login", data={"username": "member", "password": "member password 1"})
    assert admin_client.get("/automations").status_code == 404
    assert admin_client.get("/automations/report.csv").status_code == 404
    assert admin_client.post("/automations/ownership", data={
        "csrf": "x", "target": "host-1 job", "owner": "Dana"}).status_code == 404


def test_owner_review_budget_saved_shown_and_audited(admin_client, hub):
    conn, sensor = hub
    push_jobs(conn, sensor, [("job-1", "nightly", "job-1", "calls")])
    state = automations.register(conn)
    job = state["jobs"][0]
    assert job["ownership_target"] == "host-1 job-1"
    assert job["finding"]["state"] == "open"
    target = conn.execute("SELECT target FROM findings WHERE id=?", (job["finding"]["id"],)).fetchone()[0]
    assert target == job["ownership_target"]

    csrf = csrf_of(admin_client)
    r = admin_client.post("/automations/ownership", data={
        "csrf": csrf, "target": "host-1 job-1", "owner": "Dana",
        "review_at": "2027-02-01", "budget": "$20 a month"}, follow_redirects=False)
    assert r.status_code == 303
    row = conn.execute("SELECT * FROM automation_ownership WHERE target='host-1 job-1'").fetchone()
    assert (row["owner"], row["review_at"], row["budget"], row["updated_by"]) == (
        "Dana", "2027-02-01", "$20 a month", "admin")
    assert row["updated_at"]
    changed = [dict(a) for a in conn.execute(
        "SELECT * FROM audit_log WHERE action='automation.ownership_changed' ORDER BY id")]
    assert len(changed) == 1
    assert changed[0]["target"] == "host-1 job-1" and changed[0]["actor"] == "admin"
    assert json.loads(changed[0]["detail"]) == {
        "owner": "Dana", "review_at": "2027-02-01", "budget": "$20 a month", "cleared": False}
    assert audit.verify(conn) is None

    page = admin_client.get("/automations").text
    assert "Dana" in page and "2027-02-01" in page and "$20 a month" in page
    assert "current" in page and "/automations/report.csv" in page
    job = automations.register(conn)["jobs"][0]
    assert (job["assigned_owner"], job["review_at"], job["budget"], job["review_state"]) == (
        "Dana", "2027-02-01", "$20 a month", "current")
    # The existing finding decision flow still works beside ownership.
    decisions.decide(conn, job["finding"]["id"], "accepted", "Dana owns it", "admin")
    page = admin_client.get("/automations").text
    assert "Dana owns it" in page and "accepted" in page


def test_review_states_on_the_page(admin_client, hub):
    conn, sensor = hub
    assert automations.review_state("", "2026-12-01") == automations.NO_OWNER
    assert automations.review_state("Dana", "2026-12-27") == automations.OVERDUE
    assert automations.review_state("Dana", "") == automations.OVERDUE
    assert automations.review_state("Dana", "2026-12-28") == automations.DUE_SOON
    assert automations.review_state("Dana", "2027-01-27") == automations.DUE_SOON
    assert automations.review_state("Dana", "2027-01-28") == automations.CURRENT
    push_jobs(conn, sensor, [("a", "a", "a", "calls"), ("b", "b", "b", "calls"),
                             ("c", "c", "c", "calls")])
    automations.set_ownership(conn, "host-1 a", "Dana", "2026-12-01", "old", "admin")
    automations.set_ownership(conn, "host-1 b", "Dana", "2027-01-10", "", "admin")
    states = {j["target"]: j["review_state"] for j in automations.register(conn)["jobs"]}
    assert states == {"a": "overdue", "b": "due soon", "c": "no owner"}
    page = admin_client.get("/automations").text
    assert "overdue" in page and "due soon" in page and "no owner" in page
    assert "2026-12-01" in page and "2027-01-10" in page


def test_clear_removes_the_row_and_audits(admin_client, hub):
    conn, sensor = hub
    push_jobs(conn, sensor, [("job-1", "nightly", "job-1", "calls")])
    csrf = csrf_of(admin_client)
    r = admin_client.post("/automations/ownership", data={
        "csrf": csrf, "target": "host-1 job-1", "owner": "Dana",
        "review_at": "2027-02-01", "budget": "capped"}, follow_redirects=False)
    assert r.status_code == 303
    r = admin_client.post("/automations/ownership", data={
        "csrf": csrf, "target": "host-1 job-1", "action": "clear"}, follow_redirects=False)
    assert r.status_code == 303
    assert conn.execute("SELECT 1 FROM automation_ownership WHERE target='host-1 job-1'").fetchone() is None
    audits = [dict(a) for a in conn.execute(
        "SELECT target, actor, detail FROM audit_log WHERE action='automation.ownership_changed' ORDER BY id")]
    assert len(audits) == 2
    assert json.loads(audits[1]["detail"])["cleared"] is True
    assert audit.verify(conn) is None
    job = automations.register(conn)["jobs"][0]
    assert (job["assigned_owner"], job["review_at"], job["budget"], job["review_state"]) == (
        "", "", "", "no owner")
    page = admin_client.get("/automations").text
    assert "no owner" in page and "capped" not in page


def test_csv_report_headers_escaping_and_no_secrets(admin_client, hub):
    conn, sensor = hub
    secret_key = store.register_sensor(conn, "scanner-secret", "scanner", "", ["192.168.1.40"], 900)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('report-secret', 'do-not-leak-value')")
    conn.commit()
    push_jobs(conn, sensor, [("job-csv", 'nightly, "quoted"', "job-csv", "calls")])
    automations.set_ownership(conn, "host-1 job-csv", 'Dana "Ops", team', "2027-01-10",
                              '20 a month, "cap"', "admin")
    r = admin_client.get("/automations/report.csv")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"] == 'attachment; filename="automations-report.csv"'
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0] == ["Group", "Name", "Host or server", "Schedule", "Model route", "Finding status",
                       "Owner", "Review date", "Review state", "Budget note"]
    assert len(rows) == 2
    assert rows[1] == ["Can call a model", 'nightly, "quoted"', "host-1", "0 3 * * *", "openai",
                       "needs an owner", 'Dana "Ops", team', "2027-01-10", "due soon",
                       '20 a month, "cap"']
    assert '"nightly, ""quoted"""' in r.text
    assert '"Dana ""Ops"", team"' in r.text
    assert secret_key not in r.text
    assert "do-not-leak-value" not in r.text


def test_repository_ownership_is_shown_and_reported(admin_client, monkeypatch):
    monkeypatch.setattr(learning, "_CLOCK", lambda: NOW.timestamp())
    conn = dbmod.get_conn()
    out = store.record_integration_events(conn, "git", [(
        "git.repo", "info", "acme/empty", "New repository acme/empty has no owner yet", {
            "server": "forgejo", "repository": "acme/empty", "ref": "main",
            "created_at": "2026-12-20T00:00:00Z", "removed": False})])
    assert out["accepted"] == 1
    findings.derive(conn)
    automations.set_ownership(conn, "acme/empty", "Dana", "2027-02-01", "10 GB", "admin")
    state = automations.register(conn)
    repo = state["git_repositories"][0]
    assert repo["ownership_target"] == "acme/empty"
    assert (repo["assigned_owner"], repo["review_at"], repo["review_state"]) == ("Dana", "2027-02-01", "current")
    page = admin_client.get("/automations").text
    assert "Git server repositories" in page and "Dana" in page and "10 GB" in page
    rows = list(csv.reader(io.StringIO(admin_client.get("/automations/report.csv").text)))
    repo_row = next(row for row in rows[1:] if row[0] == "Git server repositories")
    assert repo_row == ["Git server repositories", "acme/empty", "forgejo", "", "",
                        "needs an owner", "Dana", "2027-02-01", "current", "10 GB"]


def test_page_escapes_text_and_refuses_a_bad_date_or_csrf(admin_client, hub):
    conn, sensor = hub
    push_jobs(conn, sensor, [("job-1", "nightly", "job-1", "calls")])
    csrf = csrf_of(admin_client)
    r = admin_client.post("/automations/ownership", data={
        "csrf": csrf, "target": "host-1 job-1", "owner": "<script>alert(1)</script>",
        "review_at": "2027-02-01", "budget": "<b>note</b>"}, follow_redirects=False)
    assert r.status_code == 303
    page = admin_client.get("/automations").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<b>note</b>" not in page
    r = admin_client.post("/automations/ownership", data={
        "csrf": csrf, "target": "host-1 job-1", "owner": "Dana",
        "review_at": "12/28/2026"}, follow_redirects=False)
    assert r.status_code == 400 and "ISO date" in r.text
    row = conn.execute("SELECT owner, review_at FROM automation_ownership WHERE target='host-1 job-1'").fetchone()
    assert (row["owner"], row["review_at"]) == ("<script>alert(1)</script>", "2027-02-01")
    r = admin_client.post("/automations/ownership", data={
        "csrf": "bad", "target": "host-1 job-1", "owner": "Mallory"})
    assert r.status_code == 403
    assert conn.execute("SELECT owner FROM automation_ownership WHERE target='host-1 job-1'").fetchone()["owner"] == \
        "<script>alert(1)</script>"
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='automation.ownership_changed'").fetchone()[0] == 1
