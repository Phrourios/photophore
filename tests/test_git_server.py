"""Git server integration: clients, workflows, repositories, signs, page."""
import base64
import json
import uuid

import httpx
import pytest

from app import automations, decisions, findings
from app import db as dbmod
from app import integrations as integ
from app import platform_store as store
from app.integrations import git_server as git_mod

TOKEN_GH = "ghp_test_secret_token_1234567890"
TOKEN_FJ = "forgejo_test_secret_token_1234567890"

NIGHTLY = """name: nightly
on:
  schedule:
    - cron: '0 3 * * *'
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          python3 - <<'EOF'
          import anthropic
          EOF
"""

NIGHTLY_LATER = NIGHTLY.replace("0 3 * * *", "0 4 * * *")
NIGHTLY_NO_SCHEDULE = """name: nightly
on:
  push:
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: |
          python3 - <<'EOF'
          import anthropic
          EOF
"""


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


class FakeGit:
    """In-process fake GitHub or Forgejo API served through httpx MockTransport."""

    def __init__(self, prefix: str = "", token: str = TOKEN_GH, expect: str = "Bearer"):
        self.prefix = prefix
        self.token = token
        self.expect = expect
        self.json: dict[str, object] = {}
        self.etags: dict[str, str] = {}
        self.responses: dict[str, object] = {}
        self.calls: list[httpx.Request] = []
        self._next = 0

    def set_json(self, path: str, body, *, etag=None) -> None:
        self.json[path] = body
        if etag is None:
            self._next += 1
            etag = f'"v{self._next}"'
        self.etags[path] = etag

    def set_response(self, path: str, status: int, body=None, headers=None) -> None:
        self.responses[path] = (status, body, headers or {})

    def update_json(self, path: str, body, *, new_etag=True) -> None:
        self.json[path] = body
        if new_etag:
            self._next += 1
            self.etags[path] = f'"v{self._next}"'

    def factory(self, **kwargs):
        return httpx.Client(transport=httpx.MockTransport(self.dispatch), **kwargs)

    def dispatch(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        if self.prefix and path.startswith(self.prefix):
            path = path[len(self.prefix):]
        expected = f"{self.expect} {self.token}"
        if request.headers.get("authorization") != expected:
            return httpx.Response(401, json={"message": "bad credentials"})
        if path in self.responses:
            status, body, headers = self.responses[path]
            if isinstance(body, (dict, list)):
                return httpx.Response(status, json=body, headers=headers)
            return httpx.Response(status, content=body or b"", headers=headers)
        if path in self.json:
            etag = self.etags.get(path)
            if etag and request.headers.get("if-none-match") == etag:
                return httpx.Response(304, headers={"etag": etag})
            headers = {"etag": etag} if etag else {}
            body = self.json[path]
            if isinstance(body, (dict, list)):
                return httpx.Response(200, json=body, headers=headers)
            if isinstance(body, str):
                return httpx.Response(200, text=body, headers=headers)
            return httpx.Response(200, content=body, headers=headers)
        return httpx.Response(404, json={"message": "not found"})

    def paths(self) -> list[str]:
        out = []
        for request in self.calls:
            path = request.url.path
            if self.prefix and path.startswith(self.prefix):
                path = path[len(self.prefix):]
            out.append(path)
        return out


def reset_git_env(monkeypatch):
    for name in ("GITHUB_OWNER", "GITHUB_TOKEN", "FORGEJO_URL", "FORGEJO_OWNER", "FORGEJO_TOKEN"):
        monkeypatch.delenv(f"PHOTOPHORE_GIT_{name}", raising=False)
    monkeypatch.setattr(git_mod, "MAX_WORKFLOW_FILES_PER_REPO", 8)
    monkeypatch.setattr(git_mod, "MAX_FILE_READS_PER_PASS", 24)
    monkeypatch.setattr(git_mod, "MAX_REQUESTS_PER_PASS", 80)


@pytest.fixture()
def github_env(monkeypatch):
    reset_git_env(monkeypatch)
    monkeypatch.setenv("PHOTOPHORE_GIT_GITHUB_OWNER", "acme")
    monkeypatch.setenv("PHOTOPHORE_GIT_GITHUB_TOKEN", TOKEN_GH)
    return monkeypatch


@pytest.fixture()
def forgejo_env(monkeypatch):
    reset_git_env(monkeypatch)
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_URL", "https://forgejo.example.test:8443")
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_OWNER", "acme")
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_TOKEN", TOKEN_FJ)
    return monkeypatch


def seed_repo(fake: FakeGit, repo="acme/nightly", *, ref="main", workflow_file=".github/workflows/nightly.yml",
              yaml_text=NIGHTLY, blob="blob1", dir_path=None):
    if dir_path is None:
        dir_path = workflow_file.rsplit("/", 1)[0]
    fake.set_json(f"/repos/{repo}/contents/{dir_path}", [
        {"name": workflow_file.rsplit("/", 1)[1], "path": workflow_file, "type": "file", "sha": blob}])
    raw = yaml_text.encode()
    fake.set_json(f"/repos/{repo}/contents/{workflow_file}", {
        "type": "file", "encoding": "base64", "size": len(raw), "sha": blob, "content": b64(yaml_text)})


def seed_github(fake: FakeGit, repos=("acme/nightly",), workflows=True):
    fake.set_json("/orgs/acme/repos", [
        {"full_name": name, "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"} for name in repos])
    if workflows:
        seed_repo(fake)
    fake.set_json("/repos/acme/nightly/commits", [])
    fake.set_json("/repos/acme/nightly/collaborators", [])


def cfg(conn):
    return integ.settings_for(conn, "git")


def sync(conn, fake: FakeGit, **kwargs):
    out = git_mod.sync(conn, cfg(conn), client_factory=fake.factory, **kwargs)
    findings.derive(conn)
    return out


def event_rows(conn, kind=None):
    sql = ("SELECT e.id, e.kind, e.severity, e.target, e.summary, e.data FROM events e "
           "JOIN sensors s ON s.id=e.sensor_pk WHERE s.name='integ-git'")
    args = []
    if kind:
        sql += " AND e.kind=?"
        args.append(kind)
    sql += " ORDER BY e.id"
    return conn.execute(sql, args).fetchall()


def data_of(row):
    return json.loads(row["data"])


# ------------------------------------------------------------------ client and token

def test_github_client_and_token_never_leaks(client, github_env, capsys):
    conn = dbmod.get_conn()
    fake = FakeGit()
    seed_github(fake)
    out = sync(conn, fake)
    assert out["events"] >= 1
    paths = fake.paths()
    assert "/orgs/acme/repos" in paths
    assert "/repos/acme/nightly/contents/.github/workflows/nightly.yml" in paths
    assert all(request.headers.get("authorization") == f"Bearer {TOKEN_GH}" for request in fake.calls)
    assert all(TOKEN_GH not in str(request.url) for request in fake.calls)
    # Ledger rows name the hosts and paths, never the credential.
    ledger = conn.execute("SELECT * FROM ledger").fetchall()
    assert ledger and all(e["host"] == "api.github.com" for e in ledger)
    ledger_text = json.dumps([dict(row) for row in ledger], default=str)
    assert TOKEN_GH not in ledger_text
    # No database table or setting holds the token.
    settings_text = json.dumps([dict(r) for r in conn.execute("SELECT key, value FROM settings")])
    event_text = json.dumps([dict(r) for r in event_rows(conn)], default=str)
    assert TOKEN_GH not in settings_text and TOKEN_GH not in event_text
    assert TOKEN_GH not in capsys.readouterr().out
    assert TOKEN_GH not in json.dumps(git_mod.status(conn, cfg(conn)))
    assert "servers" in git_mod.status(conn, cfg(conn))


def test_forgejo_client_uses_its_origin_and_bearer_style_token(client, forgejo_env):
    conn = dbmod.get_conn()
    fake = FakeGit(prefix="/api/v1", token=TOKEN_FJ, expect="token")
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/nightly", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "updated_at": "2026-12-26T00:00:00Z"}])
    seed_repo(fake, workflow_file=".forgejo/workflows/nightly.yml", dir_path=".forgejo/workflows")
    fake.set_json("/repos/acme/nightly/commits", [])
    fake.set_json("/repos/acme/nightly/collaborators", [])
    fake.set_json("/repos/acme/nightly/actions/runs", {"workflow_runs": [
        {"path": ".forgejo/workflows/nightly.yml", "status": "success", "conclusion": "success",
         "run_started_at": "2026-12-26T03:00:00Z"}]})
    sync(conn, fake)
    assert "/api/v1" not in " ".join(fake.paths())
    assert fake.paths()[0] == "/orgs/acme/repos"
    assert all(TOKEN_FJ not in str(r.url) for r in fake.calls)
    assert "forgejo.example.test:8443" in __import__("app.config", fromlist=["EGRESS_ALLOWLIST"]).EGRESS_ALLOWLIST
    row = event_rows(conn, "git.workflow")[-1]
    data = data_of(row)
    assert data["server"].startswith("forgejo:") and data["repository"] == "acme/nightly"
    assert data["file"] == ".forgejo/workflows/nightly.yml"
    job = git_mod.jobs(conn)[0]
    assert job["last_run"]["status"] == "success"
    ledger_hosts = {r["host"] for r in conn.execute("SELECT host FROM ledger")}
    assert "forgejo.example.test:8443" in ledger_hosts


def test_refused_origin_and_bad_config_do_not_echo_tokens(client, monkeypatch):
    reset_git_env(monkeypatch)
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_URL", "http://forgejo.example.test")
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_OWNER", "acme")
    monkeypatch.setenv("PHOTOPHORE_GIT_FORGEJO_TOKEN", TOKEN_FJ)
    conn = dbmod.get_conn()
    status = git_mod.status(conn, cfg(conn))
    assert status["available"] is False and "https" in status["reason"]
    assert TOKEN_FJ not in json.dumps(status)
    out = git_mod.sync(conn, cfg(conn))
    assert out["_status"] == "unavailable" and TOKEN_FJ not in json.dumps(out)


def test_rate_limit_header_stops_the_pass_and_resumes(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    fake.set_response("/orgs/acme/repos", 200, [
        {"full_name": "acme/nightly", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}], {"x-ratelimit-remaining": "0"})
    seed_repo(fake)
    fake.set_json("/repos/acme/nightly/commits", [])
    fake.set_json("/repos/acme/nightly/collaborators", [])
    out = sync(conn, fake)
    assert out["servers"]["github"]["paused"] == "rate limit"
    assert len(fake.calls) == 1
    assert event_rows(conn, "git.workflow") == []
    # Next tick has budget again and reads the workflow.
    fake.responses.pop("/orgs/acme/repos")
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/nightly", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    out = sync(conn, fake)
    assert out["events"] >= 1 and event_rows(conn, "git.workflow")


def test_connectors_page_hides_the_token(admin_client, github_env):
    page = admin_client.get("/integrations")
    assert page.status_code == 200
    assert "Git server" in page.text
    assert TOKEN_GH not in page.text
    assert "PHOTOPHORE_GIT_GITHUB_TOKEN" in page.text


# ------------------------------------------------------------------ workflows

def test_scheduled_workflow_opens_finding_and_changed_workflow_emits_one_event(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    seed_github(fake)
    out = sync(conn, fake)
    rows = event_rows(conn, "git.workflow")
    assert len(rows) == 1
    data = data_of(rows[0])
    assert data["server"] == "github" and data["repository"] == "acme/nightly" and data["ref"] == "main"
    assert data["file"] == ".github/workflows/nightly.yml"
    assert data["schedule"] == "0 3 * * *" and data["scheduled"] is True
    assert data["ai_use"] == "calls"
    assert data["signs"][0]["name"] == "anthropic" and data["signs"][0]["line"] == 11
    assert data["signs"][0]["file"] == ".github/workflows/nightly.yml"
    finding = conn.execute("SELECT * FROM findings").fetchone()
    assert finding["kind"] == "git.exposure" and finding["severity"] == "medium"
    assert finding["target"] == "acme/nightly:nightly"
    assert "can call a model" in finding["title"]
    assert finding["state"] == "open"

    # An unchanged response is a 304 and sends no event.
    out = sync(conn, fake)
    assert len(event_rows(conn, "git.workflow")) == 1
    assert any(request.headers.get("if-none-match") for request in fake.calls)

    # A changed schedule emits one event for the workflow.
    seed_repo(fake, yaml_text=NIGHTLY_LATER, blob="blob2")
    out = sync(conn, fake)
    rows = event_rows(conn, "git.workflow")
    assert len(rows) == 2
    assert data_of(rows[-1])["schedule"] == "0 4 * * *"
    assert data_of(rows[-1])["code_changed"] is True
    assert conn.execute("SELECT COUNT(*) FROM findings WHERE kind='git.exposure'").fetchone()[0] == 1

    # A comment-only edit is not a sign or schedule change, so it sends nothing.
    seed_repo(fake, yaml_text="# note\n" + NIGHTLY_LATER, blob="blob3")
    sync(conn, fake)
    assert len(event_rows(conn, "git.workflow")) == 2


def test_removed_schedule_closes_the_finding(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    seed_github(fake)
    sync(conn, fake)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "open"
    seed_repo(fake, yaml_text=NIGHTLY_NO_SCHEDULE, blob="blob2")
    sync(conn, fake)
    rows = event_rows(conn, "git.workflow")
    assert len(rows) == 2
    assert data_of(rows[-1])["schedule"] == "" and data_of(rows[-1])["scheduled"] is False
    row = conn.execute("SELECT state, resolved_reason FROM findings").fetchone()
    assert row["state"] == "resolved" and "schedule is removed" in row["resolved_reason"]
    assert git_mod.jobs(conn) == []


def test_bounded_workflow_file_reads(client, github_env, monkeypatch):
    conn = dbmod.get_conn()
    monkeypatch.setattr(git_mod, "MAX_WORKFLOW_FILES_PER_REPO", 2)
    fake = FakeGit()
    seed_github(fake, workflows=False)
    entries = []
    for index in range(6):
        file = f".github/workflows/job{index}.yml"
        entries.append({"name": f"job{index}.yml", "path": file, "type": "file", "sha": f"blob{index}"})
        text = NIGHTLY.replace("nightly", f"job{index}")
        fake.set_json(f"/repos/acme/nightly/contents/{file}", {
            "type": "file", "encoding": "base64", "size": len(text.encode()), "sha": f"blob{index}",
            "content": b64(text)})
    fake.set_json("/repos/acme/nightly/contents/.github/workflows", entries)
    fake.set_json("/repos/acme/nightly/commits", [])
    fake.set_json("/repos/acme/nightly/collaborators", [])
    out = sync(conn, fake)
    content_calls = [p for p in fake.paths() if "/contents/.github/workflows/" in p]
    assert len(content_calls) == 2
    assert out["servers"]["github"]["workflows_capped"] is True
    assert len(event_rows(conn, "git.workflow")) == 2
    # A file larger than the limit is refused, not parsed.
    monkeypatch.setattr(git_mod, "MAX_WORKFLOW_BYTES", 16)
    fake2 = FakeGit()
    seed_github(fake2, workflows=False)
    fake2.set_json("/repos/acme/nightly/contents/.github/workflows", [
        {"name": "big.yml", "path": ".github/workflows/big.yml", "type": "file", "sha": "big"}])
    big = NIGHTLY + "\n# " + "x" * 200
    fake2.set_json("/repos/acme/nightly/contents/.github/workflows/big.yml", {
        "type": "file", "encoding": "base64", "size": len(big), "sha": "big", "content": b64(big)})
    fake2.set_json("/repos/acme/nightly/commits", [])
    fake2.set_json("/repos/acme/nightly/collaborators", [])
    sync(conn, fake2)
    assert len(event_rows(conn, "git.workflow")) == 2


def test_workflow_with_no_sign_is_a_job_but_no_finding(client, github_env):
    conn = dbmod.get_conn()
    plain = """name: nightly
on:
  schedule:
    - cron: '0 3 * * *'
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: make docs
"""
    fake = FakeGit()
    seed_github(fake)
    seed_repo(fake, yaml_text=plain, blob="plain1")
    sync(conn, fake)
    data = data_of(event_rows(conn, "git.workflow")[0])
    assert data["ai_use"] == "none" and data["scheduled"] is True
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    job = git_mod.jobs(conn)[0]
    assert job["use"] == "none"
    reg = automations.register(conn)
    assert reg["git_jobs"][0]["label"] == "No sign found"


# ------------------------------------------------------------------ repositories

def test_repository_baseline_new_and_removed(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/alpha", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    fake.set_json("/repos/acme/alpha/commits", [])
    fake.set_json("/repos/acme/alpha/collaborators", [])
    fake.set_response("/repos/acme/alpha/contents/.github/workflows", 404, {"message": "not found"})
    out = sync(conn, fake)
    assert event_rows(conn, "git.repo") == []  # first pass records the baseline
    assert out["events"] == 0
    state = json.loads(conn.execute(
        "SELECT value FROM settings WHERE key='git.state.github'").fetchone()[0])
    assert state["baseline"] == ["acme/alpha"]

    # A new repository opens one low finding.
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/new-repo", "default_branch": "main", "created_at": "2026-12-27T00:00:00Z",
         "pushed_at": "2026-12-27T00:00:00Z"},
        {"full_name": "acme/alpha", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    fake.set_json("/repos/acme/new-repo/commits", [])
    fake.set_json("/repos/acme/new-repo/collaborators", [])
    fake.set_response("/repos/acme/new-repo/contents/.github/workflows", 404, {"message": "not found"})
    sync(conn, fake)
    rows = event_rows(conn, "git.repo")
    assert len(rows) == 1 and data_of(rows[0])["repository"] == "acme/new-repo"
    assert data_of(rows[0])["removed"] is False
    finding = conn.execute("SELECT * FROM findings WHERE target='acme/new-repo'").fetchone()
    assert finding["kind"] == "git.exposure" and finding["severity"] == "low" and finding["state"] == "open"

    # Accepting the finding with a decision closes it from the queue.
    decisions.decide(conn, finding["id"], "accepted", "Team owns this repository", "admin")
    row = conn.execute("SELECT state FROM findings WHERE id=?", (finding["id"],)).fetchone()
    assert row["state"] == "suppressed"

    # A repository removed from the server resolves its open finding.
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/another", "default_branch": "main", "created_at": "2026-12-27T01:00:00Z",
         "pushed_at": "2026-12-27T01:00:00Z"},
        {"full_name": "acme/alpha", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    fake.set_json("/repos/acme/another/commits", [])
    fake.set_json("/repos/acme/another/collaborators", [])
    fake.set_response("/repos/acme/another/contents/.github/workflows", 404, {"message": "not found"})
    sync(conn, fake)
    other = conn.execute("SELECT * FROM findings WHERE target='acme/another'").fetchone()
    assert other["state"] == "open"
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/alpha", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    sync(conn, fake)
    removed = conn.execute("SELECT state, resolved_reason FROM findings WHERE id=?", (other["id"],)).fetchone()
    assert removed["state"] == "resolved" and "repository is gone" in removed["resolved_reason"]
    assert {r["repository"] for r in git_mod.repositories(conn)} == {"acme/alpha"}


# ------------------------------------------------------------------ commits and bots

@pytest.mark.parametrize("message,name,email,login,expected", [
    ("Fix build\n\nCo-authored-by: Claude <noreply@anthropic.com>", "Jane", "jane@example.com", "", ["Co-authored-by: Claude <noreply@anthropic.com>"]),
    ("Fix\n\nCo-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>", "Jane", "jane@example.com", "", ["Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>"]),
    ("Fix\n\nCo-authored-By: Cursor Agent <cursoragent@cursor.com>", "Jane", "jane@example.com", "", ["Co-authored-By: Cursor Agent <cursoragent@cursor.com>"]),
    ("Fix\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)", "Jane", "jane@example.com", "", ["🤖 Generated with [Claude Code](https://claude.com/claude-code)"]),
    ("Ask Claude to review this later", "Jane", "jane@example.com", "", []),
    ("The script mentions codex and claude in prose only", "Jane", "jane@example.com", "", []),
    ("Co-authored-by: Jane Doe <jane@example.com>", "Jane", "jane@example.com", "", []),
    ("Update deps", "dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", "", ["dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"]),
    ("Plain message", "Jane", "jane@example.com", "copilot-swe-agent[bot]", ["Jane <jane@example.com>"]),
])
def test_commit_signs_are_recorded_strings_only(message, name, email, login, expected):
    signs = git_mod.commit_signs(message, name, email, login)
    if expected == ["Jane <jane@example.com>"]:
        # The login alone makes this author a known bot identity.
        assert signs == expected or signs == ["copilot-swe-agent[bot]"]
    else:
        assert signs == expected


def test_commit_and_bot_events_are_recorded_not_message_content(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    secret_prose = "a unique prose sentence that must not be stored"
    seed_github(fake)
    fake.set_json("/repos/acme/nightly/commits", [
        {"sha": "a" * 40, "commit": {
            "message": f"Nightly fix\n\n{secret_prose}\n\nCo-authored-by: Claude <noreply@anthropic.com>",
            "author": {"name": "Jane", "email": "jane@example.com"}}},
        {"sha": "b" * 40, "commit": {
            "message": f"{secret_prose} mentions Claude in prose only",
            "author": {"name": "Jane", "email": "jane@example.com"}}},
        {"sha": "c" * 40, "commit": {
            "message": "Update dependencies",
            "author": {"name": "dependabot[bot]",
                       "email": "49699333+dependabot[bot]@users.noreply.github.com"}}},
    ])
    fake.set_json("/repos/acme/nightly/collaborators", [
        {"login": "dependabot[bot]", "type": "Bot", "permissions": {"admin": False, "push": True, "pull": True}},
        {"login": "release-bot", "type": "User", "permissions": {"admin": False, "push": True}},
        {"login": "alice", "type": "User", "permissions": {"admin": True, "push": True}},
    ])
    sync(conn, fake)
    commits = event_rows(conn, "git.commit")
    assert len(commits) == 2
    signs = [s for row in commits for s in data_of(row)["signs"]]
    assert "Co-authored-by: Claude <noreply@anthropic.com>" in signs
    assert "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>" in signs
    assert not any("b" * 40 == data_of(row)["commit"] for row in commits)
    all_event_text = json.dumps([dict(row) for row in event_rows(conn)], default=str)
    assert secret_prose not in all_event_text
    commit_targets = [data_of(row)["commit"] for row in commits]
    for finding in conn.execute("SELECT target FROM findings WHERE kind='git.exposure'"):
        assert not any(sha[:12] in finding["target"] for sha in commit_targets)
    bots = event_rows(conn, "git.bot")
    assert {data_of(row)["account"] for row in bots} == {"dependabot[bot]", "release-bot"}
    assert all(data_of(row)["access"] == "write" for row in bots)
    bot_finding = conn.execute("SELECT * FROM findings WHERE target LIKE '%dependabot%'").fetchone()
    assert bot_finding["severity"] == "low" and "dependabot[bot]" in bot_finding["title"]
    # A second pass does not record the same commits or bots twice.
    sync(conn, fake)
    assert len(event_rows(conn, "git.commit")) == 2 and len(event_rows(conn, "git.bot")) == 2


# ------------------------------------------------------------------ register and page

def test_register_and_automations_page_share_vocabulary(admin_client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    seed_github(fake)
    seed_repo(fake, repo="acme/empty", workflow_file=".github/workflows/unused.yml")  # replaced below
    # acme/empty has no workflow directory at all.
    fake.json.pop("/repos/acme/empty/contents/.github/workflows/unused.yml", None)
    fake.json.pop("/repos/acme/empty/contents/.github/workflows", None)
    fake.set_response("/repos/acme/empty/contents/.github/workflows", 404, {"message": "not found"})
    seed_repo(fake)  # acme/nightly workflow
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/nightly", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"},
        {"full_name": "acme/empty", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    fake.set_json("/repos/acme/nightly/commits", [])
    fake.set_json("/repos/acme/nightly/collaborators", [])
    fake.set_json("/repos/acme/empty/commits", [])
    fake.set_json("/repos/acme/empty/collaborators", [])
    fake.set_json("/repos/acme/nightly/actions/workflows/nightly.yml/runs", {
        "workflow_runs": [{"path": ".github/workflows/nightly.yml", "status": "completed",
                           "conclusion": "success", "run_started_at": "2026-12-26T03:00:00Z"}]})
    sync(conn, fake)
    state = automations.register(conn)
    assert len(state["git_jobs"]) == 1
    job = state["git_jobs"][0]
    assert job["use"] == "calls" and job["label"] == "Can call a model"
    assert job["why"] == automations.USES["calls"][1]
    assert job["schedule"] == "0 3 * * *" and job["name"] == "acme/nightly:nightly"
    assert job["last_run"]["at"] == "2026-12-26T03:00:00Z"
    assert job["finding"] and job["finding"]["state"] == "open"
    repos = {r["repository"]: r for r in state["git_repositories"]}
    assert set(repos) == {"acme/nightly", "acme/empty"}
    assert repos["acme/empty"]["workflows"] == 0 and repos["acme/empty"]["finding"] is None
    assert repos["acme/nightly"]["workflows"] == 1
    assert state["git"]["configured"] is True
    assert state["counts"]["needs"] == 1
    page = admin_client.get("/automations")
    assert page.status_code == 200
    text = page.text
    assert "Git server workflows" in text
    assert "acme/nightly:nightly" in text
    assert "0 3 * * *" in text
    assert "Can call a model" in text
    assert "2026-12-26 03:00:00" in text
    assert "Git server repositories" in text
    assert "acme/empty" in text and "no workflow" in text
    assert TOKEN_GH not in text
    assert "No git server is configured" not in text


def test_removed_repository_finding_closes_and_page_drops_it(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/base", "default_branch": "main", "created_at": "2026-12-19T00:00:00Z",
         "pushed_at": "2026-12-19T00:00:00Z"}])
    fake.set_json("/repos/acme/base/commits", [])
    fake.set_json("/repos/acme/base/collaborators", [])
    fake.set_response("/repos/acme/base/contents/.github/workflows", 404, {"message": "not found"})
    sync(conn, fake)
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/base", "default_branch": "main", "created_at": "2026-12-19T00:00:00Z",
         "pushed_at": "2026-12-19T00:00:00Z"},
        {"full_name": "acme/temp", "default_branch": "main", "created_at": "2026-12-20T00:00:00Z",
         "pushed_at": "2026-12-26T00:00:00Z"}])
    fake.set_json("/repos/acme/temp/commits", [])
    fake.set_json("/repos/acme/temp/collaborators", [])
    fake.set_response("/repos/acme/temp/contents/.github/workflows", 404, {"message": "not found"})
    sync(conn, fake)
    row = conn.execute("SELECT id, state FROM findings WHERE target='acme/temp'").fetchone()
    assert row["state"] == "open"
    fake.set_json("/orgs/acme/repos", [
        {"full_name": "acme/base", "default_branch": "main", "created_at": "2026-12-19T00:00:00Z",
         "pushed_at": "2026-12-19T00:00:00Z"}])
    sync(conn, fake)
    row = conn.execute("SELECT state FROM findings WHERE id=?", (row["id"],)).fetchone()
    assert row["state"] == "resolved"
    assert [r["repository"] for r in automations.register(conn)["git_repositories"]] == ["acme/base"]


def test_git_kinds_are_integration_only_and_match_the_contract(client):
    from sdk.photophore_sdk import contract

    assert set(git_mod.EVENTS) == {"git.workflow", "git.repo", "git.commit", "git.bot"}
    assert set(git_mod.EVENTS) <= set(store.INTEGRATION_EVENT_KINDS)
    assert set(git_mod.EVENTS) <= set(contract.INTEGRATION_EVENTS)
    assert not set(git_mod.EVENTS) & set(store.EVENT_KINDS)
    conn = dbmod.get_conn()
    store.register_sensor(conn, "scanner-1", "scanner", "", ["192.168.1.40"], 900)
    scanner = store.active_sensor(conn, "scanner-1")
    event = {"v": 1, "sensor_id": "scanner-1", "event_id": str(uuid.uuid4()),
             "ts": store.now_iso(), "kind": "git.workflow", "severity": "info", "target": "x",
             "summary": "x", "data": {"server": "github", "repository": "a/b", "ref": "main"}}
    out = store.ingest_batch(conn, scanner, [event])
    assert out["rejected"] and out["rejected"][0]["reason"] == "unknown kind"


def test_agent_workflow_uses_the_page_vocabulary_and_high_severity(client, github_env):
    conn = dbmod.get_conn()
    agent = """name: review
on:
  schedule:
    - cron: '15 2 * * *'
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - run: claude --dangerously-skip-permissions -p "review the diff"
"""
    fake = FakeGit()
    seed_github(fake)
    seed_repo(fake, yaml_text=agent, blob="agent1")
    sync(conn, fake)
    data = data_of(event_rows(conn, "git.workflow")[0])
    assert data["ai_use"] == "agent" and data["open_permissions"] is True
    assert data["signs"][0]["name"] == "Claude Code"
    finding = conn.execute("SELECT severity, title FROM findings").fetchone()
    assert finding["severity"] == "high" and "starts an agent" in finding["title"]
    job = automations.register(conn)["git_jobs"][0]
    assert job["use"] == "agent" and job["label"] == automations.USES["agent"][0]
    # The inline python -c form uses the same code signs as the host sensor.
    parsed = git_mod.parse_workflow(
        "name: x\non:\n  schedule:\n    - cron: '0 1 * * *'\njobs:\n  a:\n    steps:\n"
        "      - run: python3 -c \"import openai\"\n",
        ".github/workflows/x.yml", "h")
    assert parsed["ai_use"] == "calls" and parsed["signs"][0]["name"] == "openai"


def test_removed_workflow_file_closes_the_finding(client, github_env):
    conn = dbmod.get_conn()
    fake = FakeGit()
    seed_github(fake)
    sync(conn, fake)
    assert conn.execute("SELECT state FROM findings").fetchone()[0] == "open"
    fake.update_json("/repos/acme/nightly/contents/.github/workflows", [])
    sync(conn, fake)
    rows = event_rows(conn, "git.workflow")
    assert len(rows) == 2 and data_of(rows[-1])["removed"] is True
    row = conn.execute("SELECT state, resolved_reason FROM findings").fetchone()
    assert row["state"] == "resolved" and "gone" in row["resolved_reason"]
    assert git_mod.jobs(conn) == []
