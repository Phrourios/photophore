"""Git server integration: read-only GitHub and Forgejo reads.

One read-only credential per server sits in the hub unit's environment, never
in the database. Every HTTPS GET goes through app/egress.py and its ledger;
only api.github.com and each configured Forgejo origin are allowlisted.

The integration reads scheduled workflows from the default branch with the
same code signs as the host sensor (sensors/host/photophore_host/aisigns.py),
records new and removed repositories, extracts agent signs from the newest
commit messages, and lists bot accounts in collaborator lists. Responses are
bounded, repositories are newest first, each endpoint has an ETag, and rate
limit headers or the request cap stop the pass early. It never clones a
repository or writes to one, and stores no commit, file content or diff.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

from .. import config, db as dbmod, egress
from .. import platform_store as store

_HOST_SENSOR = Path(__file__).resolve().parents[2] / "sensors" / "host"
if str(_HOST_SENSOR) not in sys.path:
    sys.path.append(str(_HOST_SENSOR))
from photophore_host import aisigns  # noqa: E402

NAME = "git"
TITLE = "Git server"
LICENSE = "Apache-2.0"
DESCRIPTION = ("Reads repositories on GitHub and Forgejo with a read-only token. It finds scheduled workflows "
               "that can call a model, records new repositories and commit signs, and lists bot accounts. "
               "It never clones or writes to a repository.")
EVENTS = ("git.workflow", "git.repo", "git.commit", "git.bot")
# Web settings: none. Server URLs, owners and tokens are host environment
# settings only, so a web session cannot point the hub at another server.
SETTINGS: dict = {}
HOST_SETTINGS = {
    "github_owner": ("", "GitHub organization or user whose repositories are read."),
    "github_token": ("", "Read-only GitHub fine-grained token with Metadata and Contents read."),
    "forgejo_url": ("", "Forgejo origin URL, https only, such as https://forgejo.example."),
    "forgejo_owner": ("", "Forgejo organization or user whose repositories are read."),
    "forgejo_token": ("", "Read-only Forgejo token with read:repository."),
}
SECRET_SETTINGS = frozenset(("github_token", "forgejo_token"))
NO_CONFIG = ("no git server configured: set PHOTOPHORE_GIT_GITHUB_TOKEN and PHOTOPHORE_GIT_GITHUB_OWNER, "
             "or PHOTOPHORE_GIT_FORGEJO_URL, PHOTOPHORE_GIT_FORGEJO_TOKEN and PHOTOPHORE_GIT_FORGEJO_OWNER")

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_WORKFLOW_BYTES = 256 * 1024
MAX_REPOS_PER_LIST = 50
MAX_WORKFLOW_FILES_PER_REPO = 8
MAX_FILE_READS_PER_PASS = 24
MAX_REQUESTS_PER_PASS = 80
MAX_COMMITS = 20
MAX_COMMITS_SEEN = 200
MAX_BOTS = 50
MAX_BOTS_SEEN = 200
MAX_SIGNS = 12
MAX_SIGN_TEXT = 300
MAX_DESCRIPTION_TEXT = 120
MAX_STATE_BYTES = 512 * 1024
MAX_EVENTS_PER_PASS = 200

WORKFLOW_DIRS = {
    "github": (".github/workflows",),
    "forgejo": (".forgejo/workflows", ".gitea/workflows"),
}
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_WORKFLOW_NAME_RE = re.compile(r"^name\s*:\s*(.+?)\s*$", re.M)
_ON_RE = re.compile(r"""^(?:"on"|'on'|on)\s*:\s*(.*)$""")
_CRON_RE = re.compile(r"""cron\s*:\s*(?:'([^']*)'|"([^"]*)"|([^\s,\]\}#]+))""")
_RUN_RE = re.compile(r"^([ \t]*)(?:-\s+)?run\s*:\s*(.*)$")
_USES_RE = re.compile(r"""^[ \t]*(?:-\s+)?uses\s*:\s*['"]?([^'"\s#]+)""")
_TRAILER_RE = re.compile(
    r"^\s*(co-authored-by|co-committed-by|assisted-by|signed-off-by|generated-by)\s*:\s*(.+?)\s*$", re.I)
_GENERATED_RE = re.compile(r"^\s*(?:\S{1,4}\s+)?generated with\b", re.I)

_GENERIC_AGENT_WORDS = frozenset(("code", "cli", "agent", "ai", "app", "actions", "action"))
_AGENT_TOKENS = set()
for _key in (*aisigns.COMMANDS, *aisigns.SHORT_COMMANDS):
    for _part in re.split(r"[^a-z0-9]+", _key.lower()):
        if len(_part) >= 2 and _part not in _GENERIC_AGENT_WORDS:
            _AGENT_TOKENS.add(_part)
_AGENT_TOKENS.update(("anthropic", "openai", "chatgpt", "claude", "codex", "copilot", "cursor", "gemini",
                      "windsurf", "codeium", "devin", "aider", "opencode", "openclaw", "kiro", "qwen",
                      "goose", "droid", "crush", "cognition"))
_BOT_RE = re.compile(r"""\[bot\]|(?:^|[._\s-])bot(?:$|[._\s-])|(?:^|[._\s-])(?:ci|automation|deploy|machine)"""
                      r"""(?:$|[._\s-])|^(?:dependabot|renovate|github-actions|actions-user)$""", re.I)


class GitError(RuntimeError):
    """A server read failed. `status` is a short visible state."""

    def __init__(self, status: str, message: str):
        super().__init__(message[:300])
        self.status = status
        self.message = message[:300]


class _Paused(Exception):
    """The pass stopped early on a rate limit, request cap or file cap."""


def _text(value, limit: int = 200) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(_CTRL_RE.sub(" ", value).split())[:limit]


def _line_text(value, limit: int = MAX_SIGN_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return _CTRL_RE.sub(" ", value.replace("\r", "").replace("\t", " ")).strip()[:limit]


def _json_obj(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _valid_token(token: str) -> bool:
    return bool(token) and len(token) <= 512 and all(32 < ord(c) < 127 for c in token)


def _forgejo_origin(url: str) -> tuple[str, str] | None:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return None
    if parts.query or parts.fragment:
        return None
    host = parts.hostname.lower()
    if any(ord(c) < 33 or ord(c) > 126 for c in host):
        return None
    host = f"[{host}]" if ":" in host else host
    if port:
        host = f"{host}:{port}"
    prefix = parts.path.rstrip("/")
    if prefix == "/":
        prefix = ""
    if prefix and (not prefix.startswith("/") or ".." in prefix or any(ord(c) < 33 for c in prefix)):
        return None
    return host, prefix


def _servers(cfg: dict) -> tuple[list[dict], list[str]]:
    out: list[dict] = []
    errors: list[str] = []
    gh_token = str(cfg.get("github_token") or "").strip()
    gh_owner = _text(cfg.get("github_owner"), 100)
    if gh_token or gh_owner:
        if not gh_token or not gh_owner:
            errors.append("GitHub needs both github_owner and github_token")
        elif not _valid_token(gh_token):
            errors.append("GitHub token is not valid")
        else:
            out.append({"kind": "github", "id": "github", "host": "api.github.com",
                        "origin": "https://api.github.com", "api_prefix": "", "owner": gh_owner,
                        "token": gh_token})
    f_token = str(cfg.get("forgejo_token") or "").strip()
    f_owner = _text(cfg.get("forgejo_owner"), 100)
    f_url = str(cfg.get("forgejo_url") or "").strip()
    if f_url or f_token or f_owner:
        if not (f_url and f_token and f_owner):
            errors.append("Forgejo needs forgejo_url, forgejo_owner and forgejo_token")
        elif not _valid_token(f_token):
            errors.append("Forgejo token is not valid")
        else:
            parsed = _forgejo_origin(f_url)
            if parsed is None:
                errors.append("forgejo_url must be an https origin with no userinfo, query or fragment")
            else:
                host, prefix = parsed
                out.append({"kind": "forgejo", "id": f"forgejo:{host}", "host": host,
                            "origin": f"https://{host}{prefix}", "api_prefix": prefix + "/api/v1",
                            "owner": f_owner, "token": f_token})
    return out, errors


def servers_for(cfg: dict) -> tuple[list[dict], list[str]]:
    """Configured servers without credentials, for the page and register."""
    servers, errors = _servers(cfg)
    return [{"server": s["id"], "kind": s["kind"], "owner": s["owner"], "host": s["host"]} for s in servers], errors


def _allowlist(servers: list[dict]) -> None:
    for server in servers:
        if server["kind"] == "forgejo":
            config.EGRESS_ALLOWLIST.setdefault(server["host"], f"git server {server['id']}")


# ---------------------------------------------------------------- state

def state_key(server_id: str) -> str:
    return f"git.state.{server_id}"


def _load_state(conn, server_id: str) -> dict:
    raw = dbmod.setting(conn, state_key(server_id))
    try:
        state = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        state = {}
    if not isinstance(state, dict):
        state = {}
    if not isinstance(state.get("etags"), dict):
        state["etags"] = {}
    if not isinstance(state.get("repos"), list):
        state["repos"] = []
    if not isinstance(state.get("workflows"), dict):
        state["workflows"] = {}
    if not isinstance(state.get("dirs"), dict):
        state["dirs"] = {}
    for key in ("commits_seen", "bots_seen"):
        if not isinstance(state.get(key), list):
            state[key] = []
    return state


def _save_state(conn, server_id: str, state: dict) -> None:
    etags = state.get("etags") if isinstance(state.get("etags"), dict) else {}
    if len(etags) > 500:
        etags = dict(list(etags.items())[-500:])
    state["etags"] = etags
    for key in ("commits_seen", "bots_seen"):
        values = state.get(key) if isinstance(state.get(key), list) else []
        state[key] = [v for v in values if isinstance(v, str)][-200:]
    workflows = state.get("workflows") if isinstance(state.get("workflows"), dict) else {}
    if len(workflows) > 600:
        keep = sorted(workflows)[:600]
        state["workflows"] = {k: workflows[k] for k in keep}
    text = json.dumps(state, separators=(",", ":"), sort_keys=True)
    if len(text.encode("utf-8")) > MAX_STATE_BYTES:
        # Keep the repo baseline and drop the oldest workflow details first.
        state["workflows"] = dict(list(state.get("workflows", {}).items())[:100])
        text = json.dumps(state, separators=(",", ":"), sort_keys=True)
    dbmod.set_setting(conn, state_key(server_id), text)


# ---------------------------------------------------------------- client

class Client:
    """GET-only API client whose every request goes through egress.fetch."""

    def __init__(self, conn, actor: int, server: dict, state: dict, client_factory=None):
        self.conn = conn
        self.actor = actor
        self.server = server
        self.state = state
        self.etags = state.setdefault("etags", {})
        self.client_factory = client_factory
        self.requests = 0
        self.paused = False
        self.pause_reason = ""

    def scrub(self, value) -> str:
        text = str(value)
        token = self.server.get("token") or ""
        if token:
            text = text.replace(token, "[redacted]")
        return text[:300]

    def endpoint_key(self, path: str, params: dict | None = None) -> str:
        if not params:
            return path
        return path + "?" + urlencode(sorted((str(k), str(v)) for k, v in params.items()))

    def etag_of(self, path: str, params: dict | None = None):
        return self.etags.get(self.endpoint_key(path, params))

    def etag_restore(self, key: str, old) -> None:
        if old:
            self.etags[key] = old
        else:
            self.etags.pop(key, None)

    def _headers(self) -> dict:
        headers = {"User-Agent": "Photophore/1.0 (self-hosted)"}
        if self.server["kind"] == "github":
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            headers["Authorization"] = f"Bearer {self.server['token']}"
        else:
            headers["Accept"] = "application/json"
            headers["Authorization"] = f"token {self.server['token']}"
        return headers

    def _rate_headers(self, headers) -> None:
        try:
            values = {str(k).lower(): v for k, v in headers.items()}
        except Exception:
            values = {}
        remaining = values.get("x-ratelimit-remaining")
        if remaining is not None:
            try:
                if int(str(remaining).strip()) <= 0:
                    self.paused = True
                    self.pause_reason = "rate limit"
            except ValueError:
                pass
        if values.get("retry-after") is not None:
            self.paused = True
            self.pause_reason = "rate limit"

    def request_json(self, path: str, params: dict | None = None):
        """(status, doc, headers, endpoint key). 304 and errors carry no doc."""
        if self.paused:
            raise _Paused()
        if self.requests >= MAX_REQUESTS_PER_PASS:
            self.paused = True
            self.pause_reason = "request cap"
            raise _Paused()
        key = self.endpoint_key(path, params)
        headers = self._headers()
        etag = self.etags.get(key)
        if etag:
            headers["If-None-Match"] = etag
        full_path = self.server["api_prefix"] + path
        purpose = f"git {self.server['kind']} {path}"[:200]
        self.requests += 1
        try:
            resp = egress.fetch(
                self.conn, self.actor, self.server["host"], purpose, method="GET",
                path=full_path, params=params, headers=headers, timeout=20.0,
                client_factory=self.client_factory, max_bytes=MAX_RESPONSE_BYTES,
                redact_error_note=True,
            )
        except egress.EgressRefused as exc:
            raise GitError("error", self.scrub(f"egress refused: {exc}")) from None
        except egress.EgressError as exc:
            cause = getattr(exc, "__cause__", None)
            name = type(cause).__name__ if cause is not None else type(exc).__name__
            raise GitError("error", self.scrub(f"{name}: {exc}")) from None
        self._rate_headers(resp.headers)
        if resp.status_code == 429:
            self.paused = True
            self.pause_reason = "rate limit"
        if resp.status_code == 200:
            etag_value = resp.headers.get("etag")
            if etag_value:
                self.etags[key] = etag_value
            else:
                self.etags.pop(key, None)
            try:
                return 200, resp.json(), resp.headers, key
            except ValueError:
                self.etags.pop(key, None)
                raise GitError("error", "response is not JSON") from None
        return resp.status_code, None, resp.headers, key


# ---------------------------------------------------------------- parsing

def _repo_path(name: str) -> str:
    return "/".join(quote(part, safe="") for part in name.split("/", 1))


def _parse_repo(raw, owner: str) -> dict | None:
    if not isinstance(raw, dict):
        return None
    full = raw.get("full_name")
    if not isinstance(full, str) or not full.strip():
        repo_owner = raw.get("owner") if isinstance(raw.get("owner"), dict) else {}
        login = repo_owner.get("login") or repo_owner.get("username") or repo_owner.get("name") or owner
        name = raw.get("name")
        full = f"{login}/{name}" if isinstance(login, str) and isinstance(name, str) else ""
    full = _text(full, 220)
    if not _REPO_RE.match(full):
        return None
    ref = _text(raw.get("default_branch") or raw.get("defaultBranch") or "main", 100) or "main"
    created = _text(raw.get("created_at") or raw.get("createdAt") or "", 40)
    pushed = _text(raw.get("pushed_at") or raw.get("updated_at") or raw.get("updatedAt") or created, 40)
    return {"name": full, "default_branch": ref, "created_at": created, "pushed_at": pushed,
            "html_url": _text(raw.get("html_url") or "", 200)}


def _repo_list_complete(count: int, limit: int, headers) -> bool:
    if count >= limit:
        return False
    try:
        link = str(headers.get("link") or "")
    except Exception:
        link = ""
    if 'rel="next"' in link:
        return False
    try:
        total = headers.get("x-total-count")
    except Exception:
        total = None
    if total is not None:
        try:
            if int(str(total)) > count:
                return False
        except ValueError:
            pass
    return True


def _parse_dir(doc, dirpath: str) -> list[dict] | None:
    if isinstance(doc, dict):
        if isinstance(doc.get("entries"), list):
            doc = doc["entries"]
        elif doc.get("type") in ("file", "symlink"):
            doc = [doc]
        else:
            return None
    if not isinstance(doc, list):
        return None
    out = []
    for item in doc[:MAX_WORKFLOW_FILES_PER_REPO * 4]:
        if not isinstance(item, dict):
            continue
        if item.get("type") not in (None, "file", "symlink"):
            continue
        name = item.get("name")
        if not isinstance(name, str):
            name = str(item.get("path") or "").rsplit("/", 1)[-1]
        name = name.strip()
        if not name or "/" in name or name.startswith(".") or not name.lower().endswith((".yml", ".yaml")):
            continue
        if any(ord(c) < 32 for c in name) or ".." in name:
            continue
        path = f"{dirpath}/{name}"
        if len(path) > 300:
            continue
        sha = _text(item.get("sha"), 100)
        out.append({"path": path, "sha": sha})
    out.sort(key=lambda f: f["path"])
    return out


def _decode_content(doc) -> bytes | None:
    if not isinstance(doc, dict):
        return None
    size = doc.get("size")
    if isinstance(size, int) and not isinstance(size, bool) and size > MAX_WORKFLOW_BYTES:
        return None
    content = doc.get("content")
    if not isinstance(content, str) or not content.strip():
        return None
    try:
        raw = base64.b64decode("".join(content.split()), validate=False)
    except (ValueError, TypeError):
        return None
    if len(raw) > MAX_WORKFLOW_BYTES:
        return None
    return raw


def _cron_values(text: str) -> list[str]:
    out = []
    for match in _CRON_RE.finditer(text):
        value = next((m for m in match.groups() if m is not None), "")
        value = value.strip().strip("'\"")
        if not value or len(value) > 80:
            continue
        if not re.fullmatch(r"[0-9*/,\-?A-Za-z# ]+", value):
            continue
        if value not in out:
            out.append(value)
    return out


def _extract_crons(text: str) -> list[str]:
    crons: list[str] = []
    in_on = False
    on_indent = 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if not in_on:
            match = _ON_RE.match(line.lstrip())
            if match and indent == 0:
                in_on = True
                on_indent = indent
                for cron in _cron_values(match.group(1)):
                    if cron not in crons:
                        crons.append(cron)
            continue
        if indent <= on_indent and not line.lstrip().startswith("-"):
            in_on = False
            match = _ON_RE.match(line.lstrip())
            if match and indent == 0:
                in_on = True
                for cron in _cron_values(match.group(1)):
                    if cron not in crons:
                        crons.append(cron)
            continue
        for cron in _cron_values(line):
            if cron not in crons:
                crons.append(cron)
    return crons[:8]


def _run_blocks(lines: list[str]):
    """Yield (code, first_line, inline) for every run: value, block or inline."""
    index = 0
    while index < len(lines):
        line = lines[index]
        match = _RUN_RE.match(line)
        if not match:
            index += 1
            continue
        line_no = index + 1
        prefix = match.group(0)
        run_col = prefix.find("run:")
        key_indent = len(prefix[:run_col])
        value = match.group(2).strip()
        if value in ("|", "|-", "|+", ">", ">-", ">+"):
            block = []
            cursor = index + 1
            while cursor < len(lines):
                nxt = lines[cursor]
                if not nxt.strip():
                    block.append("")
                    cursor += 1
                    continue
                indent = len(nxt) - len(nxt.lstrip(" \t"))
                if indent <= key_indent:
                    break
                block.append(nxt)
                cursor += 1
            yield "\n" * (line_no - 1) + "\n".join(block), 1, False
            index = max(cursor, index + 1)
            continue
        if value:
            yield value, line_no, True
        index += 1


def _uses_actions(lines: list[str]):
    for index, line in enumerate(lines):
        match = _USES_RE.match(line)
        if match:
            yield index + 1, match.group(1)


def parse_workflow(text: str, file_path: str, sha256: str) -> dict:
    """Read a workflow YAML with the host sensor's code signs."""
    text = text[:MAX_WORKFLOW_BYTES]
    lines = text.splitlines()
    name = ""
    match = _WORKFLOW_NAME_RE.search(text)
    if match:
        name = _text(match.group(1).strip().strip("'\""), 120)
    crons = _extract_crons(text)
    reader = aisigns.Reader(home=None, cwd=Path("/nonexistent"), root=Path("/nonexistent"))
    reader._text(text, file_path)
    for code, first, inline in _run_blocks(lines):
        if inline:
            reader.follow(code, file_path, first)
        else:
            reader._shell(code, file_path, Path("/nonexistent"), 0, first)
    for line_no, action in _uses_actions(lines):
        for token in re.split(r"[^A-Za-z0-9]+", action[:200].lower()):
            if not token:
                continue
            if token in aisigns.COMMANDS:
                reader.out.add("agent", aisigns.COMMANDS[token], "", file_path, line_no)
            elif token in aisigns.SHORT_COMMANDS:
                reader.out.add("agent", aisigns.SHORT_COMMANDS[token], "", file_path, line_no)
    out = reader.out
    # Workflow YAML is the file that was read; referenced repository scripts
    # are not read here, so it stays "no sign found" rather than "could not tell".
    out.unread = []
    out.capped = False
    if file_path not in out.files:
        out.files.append(file_path)
    signs = []
    for sign in out.found[:MAX_SIGNS]:
        signs.append({
            "sign": _text(sign.get("sign"), 20),
            "name": _text(sign.get("name"), 80),
            "route": _text(sign.get("route"), 40),
            "file": _text(sign.get("file"), 256),
            "line": sign.get("line") if isinstance(sign.get("line"), int) else 0,
        })
    return {
        "sha256": sha256,
        "name": name or Path(file_path).stem,
        "workflow": Path(file_path).stem,
        "schedule": ", ".join(crons)[:120],
        "schedules": crons,
        "scheduled": bool(crons),
        "ai_use": out.use,
        "routes": out.routes,
        "signs": signs,
        "open_permissions": bool(out.open_permissions),
    }


def _fingerprint(parsed: dict) -> str:
    body = {
        "scheduled": parsed.get("scheduled"),
        "schedule": parsed.get("schedule"),
        "ai_use": parsed.get("ai_use"),
        "signs": [(s.get("sign"), s.get("name"), s.get("route")) for s in parsed.get("signs", [])],
    }
    return hashlib.sha256(json.dumps(body, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


# ---------------------------------------------------------------- commit signs

def _identity_is_agent(name: str, email: str, login: str = "", *, footer: bool = False) -> bool:
    hay = " ".join(part for part in (name, email, login) if part).lower()
    if not hay:
        return False
    for token in _AGENT_TOKENS:
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", hay):
            return True
    if _BOT_RE.search(hay):
        return True
    if footer and re.search(r"(?<![a-z0-9])(?:ai|llm)(?![a-z0-9])", hay):
        return True
    return False


def commit_signs(message: str, author_name: str = "", author_email: str = "", login: str = "") -> list[str]:
    """Strings taken from a commit as written. No classifier and no score."""
    signs: list[str] = []
    if _identity_is_agent(author_name, author_email, login):
        identity = f"{author_name} <{author_email}>".strip() if author_email and author_name else (
            author_name or author_email or login)
        identity = _line_text(identity, MAX_SIGN_TEXT)
        if identity:
            signs.append(identity)
    if isinstance(message, str):
        for line in message.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            match = _TRAILER_RE.match(stripped)
            if match:
                if _identity_is_agent(match.group(2), ""):
                    value = _line_text(stripped, MAX_SIGN_TEXT)
                    if value and value not in signs:
                        signs.append(value)
                continue
            if _GENERATED_RE.match(stripped):
                if _identity_is_agent(stripped, "", footer=True):
                    value = _line_text(stripped, MAX_SIGN_TEXT)
                    if value and value not in signs:
                        signs.append(value)
    return signs[:MAX_SIGNS]


# ---------------------------------------------------------------- reads

def _fetch_repos(client: Client, server: dict, state: dict, info: dict):
    owner = quote(server["owner"], safe="")
    candidates = []
    if state.get("repos_endpoint"):
        candidates.append(state["repos_endpoint"])
    for base in (f"/orgs/{owner}/repos", f"/users/{owner}/repos"):
        if base not in candidates:
            candidates.append(base)
    params = ({"sort": "pushed", "direction": "desc", "per_page": MAX_REPOS_PER_LIST}
              if server["kind"] == "github" else {"page": 1, "limit": MAX_REPOS_PER_LIST})
    for path in candidates:
        status, doc, headers, key = client.request_json(path, params)
        if status == 304:
            state["repos_endpoint"] = path
            return 304, None, headers
        if status == 200:
            state["repos_endpoint"] = path
            return 200, doc, headers
        if status == 404:
            continue
        if status == 429 or client.paused:
            raise _Paused()
        if status in (401, 403):
            raise GitError("auth_failed", f"http {status}")
        raise GitError("error", f"http {status}")
    raise GitError("not_found", "owner not found on the server")


def _sync_workflows(client: Client, server: dict, repo: dict, state: dict, events: list, info: dict,
                    budget: dict) -> bool:
    """Collect workflows for one repo. False when the pass must resume here."""
    name = repo["name"]
    ref = repo["default_branch"] or "main"
    wf_all = state["workflows"]
    dirs_state = state["dirs"]
    entries: dict[str, dict] = {}
    dirs_complete = True
    pending_etags: list[tuple[str, str | None]] = []
    for dirpath in WORKFLOW_DIRS.get(server["kind"], ()):
        dkey = f"{name}\t{dirpath}"
        prev = dirs_state.get(dkey) if isinstance(dirs_state.get(dkey), dict) else None
        prev_files = prev.get("files") if prev and isinstance(prev.get("files"), list) else None
        path = f"/repos/{_repo_path(name)}/contents/{quote(dirpath, safe='/')}"
        params = {"ref": ref}
        key = client.endpoint_key(path, params)
        old_etag = client.etag_of(path, params)
        try:
            status, doc, headers, key = client.request_json(path, params)
        except _Paused:
            for saved_key, saved_old in pending_etags:
                client.etag_restore(saved_key, saved_old)
            raise
        if status == 304:
            if prev_files is None:
                dirs_complete = False
                entries[dirpath] = {"files": [], "changed": False, "complete": False, "store": False,
                                    "key": key, "old_etag": old_etag}
            else:
                entries[dirpath] = {"files": prev_files, "changed": False, "complete": True, "store": False,
                                    "key": key, "old_etag": old_etag}
            continue
        if status == 200:
            files = _parse_dir(doc, dirpath)
            if files is None:
                client.etag_restore(key, old_etag)
                dirs_complete = False
                info["unread"] = info.get("unread", 0) + 1
                entries[dirpath] = {"files": prev_files or [], "changed": False, "complete": False,
                                    "store": False, "key": key, "old_etag": old_etag}
                continue
            pending_etags.append((key, old_etag))
            changed = prev_files is None or files != prev_files
            if len(files) > MAX_WORKFLOW_FILES_PER_REPO:
                info["workflows_capped"] = True
            entries[dirpath] = {"files": files, "changed": changed, "complete": True, "store": True,
                                "key": key, "old_etag": old_etag}
            continue
        if status == 404:
            changed = bool(prev_files)
            client.etag_restore(key, None)
            if changed:
                pending_etags.append((key, old_etag))
            entries[dirpath] = {"files": [], "changed": changed, "complete": True,
                                "store": changed or prev_files is None, "key": key, "old_etag": old_etag}
            continue
        if status == 429 or client.paused:
            client.etag_restore(key, old_etag)
            for saved_key, saved_old in pending_etags:
                client.etag_restore(saved_key, saved_old)
            raise _Paused()
        if status == 401:
            client.etag_restore(key, old_etag)
            for saved_key, saved_old in pending_etags:
                client.etag_restore(saved_key, saved_old)
            raise GitError("auth_failed", "http 401")
        client.etag_restore(key, old_etag)
        dirs_complete = False
        info["unread"] = info.get("unread", 0) + 1
        entries[dirpath] = {"files": prev_files or [], "changed": False, "complete": False,
                            "store": False, "key": key, "old_etag": old_etag}

    had_error = False
    try:
        for dirpath, entry in entries.items():
            if not entry["complete"] or not entry["changed"]:
                continue
            files = entry["files"]
            for file in files[:MAX_WORKFLOW_FILES_PER_REPO]:
                if client.paused:
                    raise _Paused()
                if budget["file_reads"] >= MAX_FILE_READS_PER_PASS:
                    info["paused"] = "file read cap"
                    raise _Paused()
                wkey = f"{name}\t{file['path']}"
                existing = wf_all.get(wkey) if isinstance(wf_all.get(wkey), dict) else None
                if existing and existing.get("blob_sha") == file["sha"] and existing.get("fingerprint"):
                    continue
                path_file = f"/repos/{_repo_path(name)}/contents/{quote(file['path'], safe='/')}"
                params_f = {"ref": ref}
                old_file_etag = client.etag_of(path_file, params_f)
                budget["file_reads"] += 1
                status_f, doc_f, headers_f, key_f = client.request_json(path_file, params_f)
                if status_f == 304:
                    if existing and file["sha"]:
                        existing["blob_sha"] = file["sha"]
                    continue
                if status_f != 200:
                    if status_f == 429 or client.paused:
                        raise _Paused()
                    client.etag_restore(key_f, old_file_etag)
                    if status_f == 401:
                        raise GitError("auth_failed", "http 401")
                    info["unread"] = info.get("unread", 0) + 1
                    had_error = True
                    continue
                raw = _decode_content(doc_f)
                if raw is None:
                    client.etag_restore(key_f, old_file_etag)
                    info["unread"] = info.get("unread", 0) + 1
                    had_error = True
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    client.etag_restore(key_f, old_file_etag)
                    info["unread"] = info.get("unread", 0) + 1
                    had_error = True
                    continue
                sha256 = hashlib.sha256(raw).hexdigest()
                parsed = parse_workflow(text, file["path"], sha256)
                fingerprint = _fingerprint(parsed)
                relevant = parsed["scheduled"] or bool(parsed["signs"])
                old_fingerprint = existing.get("fingerprint") if existing else None
                changed = existing is not None and fingerprint != old_fingerprint
                if existing is None and not relevant:
                    continue
                data = _workflow_data(server, name, ref, file["path"], parsed, removed=False,
                                      changed=changed)
                if existing is None or fingerprint != old_fingerprint:
                    _emit_workflow(events, data)
                    info["workflows"] = info.get("workflows", 0) + 1
                if not relevant:
                    wf_all.pop(wkey, None)
                    if existing is not None:
                        info["removed_workflows"] = info.get("removed_workflows", 0) + 1
                    continue
                wf_all[wkey] = {
                    "blob_sha": file["sha"],
                    "sha256": sha256,
                    "fingerprint": fingerprint,
                    "data": data,
                    "last_run": existing.get("last_run") if existing else None,
                }
    except _Paused:
        for dirpath, entry in entries.items():
            if entry.get("store"):
                client.etag_restore(entry["key"], entry["old_etag"])
        if budget["file_reads"] >= MAX_FILE_READS_PER_PASS:
            info["paused"] = "file read cap"
        return False
    if had_error:
        for dirpath, entry in entries.items():
            if entry.get("store"):
                client.etag_restore(entry["key"], entry["old_etag"])
        return True

    # Files that left the listing, when every workflow directory was read.
    if dirs_complete:
        present = set()
        for entry in entries.values():
            if entry["complete"]:
                present.update(f["path"] for f in entry["files"])
        prefix = name + "\t"
        for wkey in [k for k in wf_all if k.startswith(prefix)]:
            if wkey.split("\t", 1)[1] in present:
                continue
            old_entry = wf_all.pop(wkey)
            old_data = old_entry.get("data") if isinstance(old_entry, dict) else {}
            file_path = old_data.get("file") or wkey.split("\t", 1)[1]
            old_ref = old_data.get("ref") or ref
            removed_data = _workflow_data(server, name, old_ref, file_path, None, removed=True,
                                          changed=False)
            _emit_workflow(events, removed_data)
            info["removed_workflows"] = info.get("removed_workflows", 0) + 1

    for dirpath, entry in entries.items():
        if entry.get("store") and entry.get("complete") and entry["changed"]:
            dkey = f"{name}\t{dirpath}"
            dirs_state[dkey] = {"files": entry["files"]}
    return True


def _workflow_data(server: dict, repository: str, ref: str, file_path: str, parsed: dict | None, *,
                   removed: bool, changed: bool) -> dict:
    workflow = Path(file_path).stem[:100]
    base = {
        "server": server["id"],
        "origin": server["origin"],
        "repository": repository,
        "ref": _text(ref, 100),
        "file": _text(file_path, 300),
        "workflow": workflow,
        "removed": bool(removed),
    }
    if parsed is None:
        base.update({
            "name": "", "schedule": "", "schedules": [], "scheduled": False, "ai_use": "none",
            "routes": [], "signs": [], "open_permissions": False, "sha256": "", "code_changed": False,
        })
        return base
    base.update({
        "name": parsed["name"],
        "schedule": parsed["schedule"],
        "schedules": parsed["schedules"],
        "scheduled": bool(parsed["scheduled"]),
        "ai_use": parsed["ai_use"],
        "routes": parsed["routes"],
        "signs": parsed["signs"],
        "open_permissions": bool(parsed["open_permissions"]),
        "sha256": parsed["sha256"],
        "code_changed": bool(changed),
    })
    return base


def _workflow_target(repository: str, workflow: str) -> str:
    return f"{repository}:{workflow}"[:store.MAX_TARGET]


def _emit_workflow(events: list, data: dict) -> None:
    repository = data.get("repository", "")
    workflow = data.get("workflow", "") or Path(data.get("file", "")).stem
    target = _workflow_target(repository, workflow)
    schedule = data.get("schedule", "")
    use = data.get("ai_use", "none")
    if data.get("removed"):
        summary = f"Workflow removed: {target}"
    elif schedule and use == "agent":
        summary = f"Scheduled workflow {target} starts an agent ({schedule})"
    elif schedule and use == "calls":
        summary = f"Scheduled workflow {target} can call a model ({schedule})"
    elif schedule:
        summary = f"Scheduled workflow {target} ({schedule})"
    elif use == "agent":
        summary = f"Workflow {target} starts an agent"
    elif use == "calls":
        summary = f"Workflow {target} can call a model"
    else:
        summary = f"Workflow {target} changed"
    events.append(("git.workflow", "info", target, summary[:store.MAX_SUMMARY], data))


def _emit_repo(events: list, server: dict, repo: dict, *, removed: bool) -> None:
    repository = repo.get("name", "")
    target = repository[:store.MAX_TARGET]
    data = {
        "server": server["id"], "origin": server["origin"], "repository": repository,
        "ref": _text(repo.get("default_branch") or "", 100),
        "default_branch": _text(repo.get("default_branch") or "", 100),
        "created_at": _text(repo.get("created_at") or "", 40),
        "pushed_at": _text(repo.get("pushed_at") or "", 40),
        "removed": bool(removed),
    }
    summary = (f"Repository removed: {target}" if removed
               else f"New repository {target} has no owner yet")
    events.append(("git.repo", "info", target, summary[:store.MAX_SUMMARY], data))


def _sync_commits(client: Client, server: dict, repo: dict, state: dict, events: list, info: dict) -> None:
    name = repo["name"]
    ref = repo["default_branch"] or "main"
    path = f"/repos/{_repo_path(name)}/commits"
    params = ({"sha": ref, "per_page": MAX_COMMITS} if server["kind"] == "github"
              else {"sha": ref, "limit": MAX_COMMITS})
    status, doc, headers, key = client.request_json(path, params)
    if status == 304:
        return
    if status == 429 or client.paused:
        raise _Paused()
    if status in (401,):
        raise GitError("auth_failed", "http 401")
    if status != 200:
        if status not in (403, 404):
            info["unread"] = info.get("unread", 0) + 1
        return
    if isinstance(doc, dict):
        items = doc.get("commits") if isinstance(doc.get("commits"), list) else None
    else:
        items = doc
    if not isinstance(items, list):
        info["unread"] = info.get("unread", 0) + 1
        return
    seen = set(state.get("commits_seen", []))
    seen_list = list(state.get("commits_seen", []))
    for item in items[:MAX_COMMITS]:
        if not isinstance(item, dict):
            continue
        commit = item.get("commit") if isinstance(item.get("commit"), dict) else {}
        sha = _text(item.get("sha") or commit.get("id") or "", 64)
        if not sha or not re.fullmatch(r"[0-9a-fA-F]{7,64}", sha):
            continue
        if sha in seen:
            continue
        seen.add(sha)
        seen_list.append(sha)
        message = commit.get("message") or item.get("message") or ""
        if not isinstance(message, str):
            message = ""
        author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
        author_name = _text(author.get("name") or "", 120)
        author_email = _text(author.get("email") or "", 200)
        login = ""
        user = item.get("author") if isinstance(item.get("author"), dict) else {}
        if user:
            login = _text(user.get("login") or user.get("username") or "", 100)
        signs = commit_signs(message[:64 * 1024], author_name, author_email, login)
        if not signs:
            continue
        data = {
            "server": server["id"], "origin": server["origin"], "repository": name,
            "ref": _text(ref, 100), "commit": sha, "signs": signs,
        }
        target = f"{name}@{sha[:12]}"[:store.MAX_TARGET]
        summary = f"Recorded commit sign in {name} {sha[:12]}"
        events.append(("git.commit", "info", target, summary[:store.MAX_SUMMARY], data))
        info["commits"] = info.get("commits", 0) + 1
    state["commits_seen"] = seen_list[-MAX_COMMITS_SEEN:]


def _access_of(user: dict) -> str:
    perms = user.get("permissions") if isinstance(user.get("permissions"), dict) else {}
    if perms:
        for key in ("admin", "maintain", "write", "push"):
            if perms.get(key) is True:
                return "admin" if key == "admin" else ("maintain" if key == "maintain" else "write")
        if perms.get("read") is True or perms.get("pull") is True:
            return "read"
    role = _text(user.get("role_name") or user.get("role") or user.get("permission") or "", 40)
    if role:
        low = role.lower()
        if low in ("admin", "owner"):
            return "admin"
        if low in ("maintain",):
            return "maintain"
        if low in ("write", "push"):
            return "write"
        if low in ("read", "pull", "triage"):
            return "read"
        return low[:40]
    return ""


def _is_bot_account(login: str, name: str, typ: str) -> bool:
    hay = " ".join(part for part in (login, name, typ) if part).lower()
    if not hay:
        return False
    if _BOT_RE.search(hay):
        return True
    return _identity_is_agent(login, name)


def _sync_bots(client: Client, server: dict, repo: dict, state: dict, events: list, info: dict) -> None:
    if state.get("bots_denied") is True:
        return
    name = repo["name"]
    ref = repo["default_branch"] or ""
    path = f"/repos/{_repo_path(name)}/collaborators"
    params = {"per_page": MAX_BOTS} if server["kind"] == "github" else {"page": 1, "limit": MAX_BOTS}
    status, doc, headers, key = client.request_json(path, params)
    if status == 304:
        return
    if status == 429 or client.paused:
        raise _Paused()
    if status in (403, 404):
        state["bots_denied"] = True
        info["bots_unread"] = True
        return
    if status == 401:
        raise GitError("auth_failed", "http 401")
    if status != 200:
        info["unread"] = info.get("unread", 0) + 1
        return
    if isinstance(doc, dict):
        items = doc.get("collaborators") if isinstance(doc.get("collaborators"), list) else doc.get("data")
    else:
        items = doc
    if not isinstance(items, list):
        info["unread"] = info.get("unread", 0) + 1
        return
    seen = set(state.get("bots_seen", []))
    seen_list = list(state.get("bots_seen", []))
    for user in items[:MAX_BOTS]:
        if not isinstance(user, dict):
            continue
        login = _text(user.get("login") or user.get("username") or user.get("name") or "", 100)
        if not login:
            continue
        display = _text(user.get("full_name") or user.get("name") or "", 120)
        typ = _text(user.get("type") or "", 40)
        access = _access_of(user)
        if access in ("read", "none"):
            continue
        if not _is_bot_account(login, display, typ):
            continue
        bkey = f"{name}\t{login}"
        if bkey in seen:
            continue
        seen.add(bkey)
        seen_list.append(bkey)
        data = {
            "server": server["id"], "origin": server["origin"], "repository": name,
            "ref": _text(ref, 100), "account": login, "access": access or "collaborator",
            "type": typ,
        }
        target = f"{name}@{login}"[:store.MAX_TARGET]
        summary = f"Bot account {login} has {access or 'collaborator'} access to {name}"
        events.append(("git.bot", "info", target, summary[:store.MAX_SUMMARY], data))
        info["bots"] = info.get("bots", 0) + 1
    state["bots_seen"] = seen_list[-MAX_BOTS_SEEN:]


def _first_run(doc, file_path: str) -> dict | None:
    if isinstance(doc, dict):
        runs = doc.get("workflow_runs")
        if not isinstance(runs, list) and isinstance(doc.get("data"), list):
            runs = doc["data"]
    else:
        runs = doc
    if not isinstance(runs, list):
        return None
    for run in runs[:10]:
        if not isinstance(run, dict):
            continue
        run_path = run.get("path")
        if file_path and isinstance(run_path, str) and run_path and run_path != file_path \
                and not run_path.endswith("/" + Path(file_path).name) and run_path != Path(file_path).name:
            continue
        at = _text(run.get("run_started_at") or run.get("created_at") or run.get("started_at")
                   or run.get("updated_at") or run.get("completed_at"), 40)
        status = _text(run.get("status") or run.get("state"), 32)
        conclusion = _text(run.get("conclusion") or run.get("result"), 32)
        if at or status or conclusion:
            return {"at": at, "status": status, "conclusion": conclusion}
    return None


def _sync_runs(client: Client, server: dict, repo: dict, state: dict, info: dict) -> None:
    if state.get("runs_denied") is True:
        return
    name = repo["name"]
    for wkey in sorted(k for k in state["workflows"] if k.startswith(name + "\t")):
        entry = state["workflows"].get(wkey)
        if not isinstance(entry, dict):
            continue
        data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
        if not data.get("scheduled"):
            continue
        file_path = data.get("file") or wkey.split("\t", 1)[1]
        if server["kind"] == "github":
            path = f"/repos/{_repo_path(name)}/actions/workflows/{quote(Path(file_path).name)}/runs"
            params = {"per_page": 1}
        else:
            path = f"/repos/{_repo_path(name)}/actions/runs"
            params = {"limit": 5}
        status, doc, headers, key = client.request_json(path, params)
        if status == 304:
            continue
        if status == 429 or client.paused:
            raise _Paused()
        if status == 401:
            raise GitError("auth_failed", "http 401")
        if status in (403,):
            state["runs_denied"] = True
            info["runs"] = "not readable"
            return
        if status in (404,):
            if server["kind"] == "forgejo":
                state["runs_denied"] = True
            continue
        if status != 200:
            continue
        run = _first_run(doc, file_path)
        if run is not None:
            entry["last_run"] = run
            info["last_runs"] = info.get("last_runs", 0) + 1


def _sync_repo(client: Client, server: dict, repo: dict, state: dict, events: list, info: dict,
               budget: dict) -> bool:
    if not _sync_workflows(client, server, repo, state, events, info, budget):
        return False
    _sync_commits(client, server, repo, state, events, info)
    _sync_bots(client, server, repo, state, events, info)
    _sync_runs(client, server, repo, state, info)
    return True


def _remove_repo_workflows(events: list, server: dict, state: dict, repo_name: str, info: dict) -> None:
    prefix = repo_name + "\t"
    ref = ""
    for wkey in [k for k in state["workflows"] if k.startswith(prefix)]:
        entry = state["workflows"].pop(wkey)
        data = entry.get("data") if isinstance(entry, dict) else {}
        file_path = data.get("file") or wkey.split("\t", 1)[1]
        ref = data.get("ref") or ref
        removed = _workflow_data(server, repo_name, ref, file_path, None, removed=True, changed=False)
        _emit_workflow(events, removed)
        info["removed_workflows"] = info.get("removed_workflows", 0) + 1
    for dkey in [k for k in state["dirs"] if k.startswith(prefix)]:
        state["dirs"].pop(dkey, None)


def _sync_server(conn, client: Client, server: dict, state: dict, events: list, budget: dict) -> dict:
    info = {"status": "ok", "repos": 0, "workflows": 0, "removed_workflows": 0,
            "new_repos": 0, "removed_repos": 0, "commits": 0, "bots": 0,
            "requests": 0, "paused": ""}
    try:
        status, doc, headers = _fetch_repos(client, server, state, info)
    except _Paused:
        info["paused"] = client.pause_reason or "rate limit"
        info["requests"] = client.requests
        return info
    if status == 304:
        repos = state.get("repos", [])
    else:
        raw_list = None
        if isinstance(doc, list):
            raw_list = doc
        elif isinstance(doc, dict):
            for key in ("data", "repos"):
                if isinstance(doc.get(key), list):
                    raw_list = doc[key]
                    break
        if raw_list is None:
            raise GitError("error", "repo list is not a list")
        limit = MAX_REPOS_PER_LIST
        complete = _repo_list_complete(len(raw_list), limit, headers)
        repos = []
        for item in raw_list[:limit * 2]:
            repo = _parse_repo(item, server["owner"])
            if repo is not None:
                repos.append(repo)
        repos.sort(key=lambda r: r["name"])
        repos.sort(key=lambda r: r["pushed_at"], reverse=True)
        if len(repos) > MAX_REPOS_PER_LIST:
            repos = repos[:MAX_REPOS_PER_LIST]
            complete = False
        prev_meta = {r["name"]: r for r in state.get("repos", []) if isinstance(r, dict) and r.get("name")}
        names = {r["name"] for r in repos}
        if "baseline" not in state or not isinstance(state.get("baseline"), list):
            state["baseline"] = sorted(names)
            info["baseline"] = len(state["baseline"])
        else:
            base_set = {x for x in state["baseline"] if isinstance(x, str)}
            for repo in repos:
                if repo["name"] not in base_set:
                    _emit_repo(events, server, repo, removed=False)
                    info["new_repos"] += 1
            if complete:
                for name in sorted(base_set - names):
                    meta = prev_meta.get(name, {"name": name, "default_branch": ""})
                    _emit_repo(events, server, meta, removed=True)
                    _remove_repo_workflows(events, server, state, name, info)
                    info["removed_repos"] += 1
                state["baseline"] = sorted(names)
            else:
                state["baseline"] = sorted(base_set | names)
        state["repos"] = repos
        state["repos_complete"] = complete
    info["repos"] = len(repos)
    if not repos:
        info["requests"] = client.requests
        return info
    keys = [r["name"] for r in repos]
    cursor = state.get("cursor")
    start = keys.index(cursor) if isinstance(cursor, str) and cursor in keys else 0
    count = len(keys)
    tried = 0
    index = start
    while tried < count:
        repo = repos[index]
        if client.paused or client.requests >= MAX_REQUESTS_PER_PASS:
            state["cursor"] = repo["name"]
            info["paused"] = client.pause_reason or "request cap"
            break
        try:
            done = _sync_repo(client, server, repo, state, events, info, budget)
        except _Paused:
            state["cursor"] = repo["name"]
            info["paused"] = info.get("paused") or client.pause_reason or "cap"
            break
        tried += 1
        if not done:
            state["cursor"] = repo["name"]
            info["paused"] = info.get("paused") or client.pause_reason or "cap"
            break
        index = (index + 1) % count
    else:
        state["cursor"] = None
    if tried >= count and not info["paused"]:
        state["cursor"] = None
    info["requests"] = client.requests
    if info["paused"]:
        info["resume_at"] = state.get("cursor") or ""
    return info


# ---------------------------------------------------------------- sync entry

def _actor(conn) -> int:
    """The reserved @system user for timer runs (same as hypervisors)."""
    conn.execute(
        "INSERT OR IGNORE INTO users (username, pw_hash, is_admin, created_at) "
        "VALUES ('@system', '!', 0, strftime('%Y-%m-%dT%H:%M:%SZ','now'))")
    conn.commit()
    row = conn.execute("SELECT id FROM users WHERE username='@system'").fetchone()
    return int(row["id"])


def status(conn, cfg: dict) -> dict:
    servers, errors = _servers(cfg)
    _allowlist(servers)
    out = {
        "available": bool(servers),
        "servers": [{"server": s["id"], "kind": s["kind"], "owner": s["owner"], "host": s["host"]}
                    for s in servers],
        "errors": errors,
    }
    repos = 0
    workflows = 0
    for server in servers:
        state = _load_state(conn, server["id"])
        repos += len(state.get("repos", []))
        workflows += sum(1 for e in state.get("workflows", {}).values()
                         if isinstance(e, dict) and (e.get("data") or {}).get("scheduled"))
    out["repos"] = repos
    out["workflows"] = workflows
    if not servers:
        out["reason"] = "; ".join(errors) if errors else NO_CONFIG
    return out


def sync(conn, cfg: dict, *, client_factory=None) -> dict:
    servers, errors = _servers(cfg)
    _allowlist(servers)
    if not servers:
        return {"_status": "unavailable", "reason": "; ".join(errors) if errors else NO_CONFIG}
    actor = _actor(conn)
    events: list[tuple] = []
    summaries: dict[str, dict] = {}
    budget = {"file_reads": 0}
    any_ok = False
    failed = 0
    for server in servers:
        state = _load_state(conn, server["id"])
        client = Client(conn, actor, server, state, client_factory=client_factory)
        try:
            info = _sync_server(conn, client, server, state, events, budget)
            summaries[server["id"]] = info
            any_ok = True
        except GitError as exc:
            summaries[server["id"]] = {"status": exc.status, "error": client.scrub(exc.message),
                                       "requests": client.requests}
            failed += 1
        except _Paused:
            info = {"status": "ok", "paused": client.pause_reason or "rate limit",
                    "requests": client.requests}
            if isinstance(state.get("cursor"), str):
                info["resume_at"] = state["cursor"]
            summaries[server["id"]] = info
            any_ok = True
        except Exception as exc:  # an integration must not take the hub down
            summaries[server["id"]] = {"status": "error",
                                       "error": client.scrub(f"{type(exc).__name__}: {exc}"),
                                       "requests": client.requests}
            failed += 1
        finally:
            state["last_pass_at"] = store.now_iso()
            _save_state(conn, server["id"], state)
    if len(events) > MAX_EVENTS_PER_PASS:
        dropped = len(events) - MAX_EVENTS_PER_PASS
        events = events[:MAX_EVENTS_PER_PASS]
    else:
        dropped = 0
    recorded = {}
    if events:
        recorded = store.record_integration_events(conn, NAME, events)
    summary = {
        "servers": summaries,
        "events": sum(1 for _ in events),
        "counts": {k: sum(int(v.get(k, 0)) for v in summaries.values() if isinstance(v, dict))
                   for k in ("repos", "workflows", "new_repos", "removed_repos", "commits", "bots")},
        "file_reads": budget["file_reads"],
    }
    if errors:
        summary["config_errors"] = errors
    if dropped:
        summary["events_capped"] = dropped
    if recorded:
        summary["recorded"] = {k: recorded.get(k) for k in ("accepted", "duplicates") if k in recorded}
    if failed and not any_ok:
        summary["_status"] = "error"
    return summary


# ---------------------------------------------------------------- register and page

def jobs(conn) -> list[dict]:
    """Scheduled git workflows from the latest git.workflow event per job."""
    rows = conn.execute(
        "SELECT id, ts, target, data FROM events WHERE site_id=? AND kind='git.workflow' "
        "ORDER BY id DESC LIMIT 5000", (store.SITE_ID,)).fetchall()
    latest: dict[tuple, tuple] = {}
    first_seen: dict[tuple, str] = {}
    for row in rows:
        data = _json_obj(row["data"])
        server, repository, workflow = (_text(data.get("server"), 100),
                                        _text(data.get("repository"), 220),
                                        _text(data.get("workflow") or Path(str(data.get("file") or "")).stem, 100))
        if not server or not repository or not workflow:
            continue
        key = (server, repository, workflow)
        if key not in latest:
            latest[key] = (row, data)
        first_seen[key] = row["ts"]
    states: dict[str, dict] = {}
    out = []
    for key, (row, data) in latest.items():
        server, repository, workflow = key
        if data.get("removed") is True:
            continue
        schedule = _text(data.get("schedule"), 120)
        if not schedule:
            continue
        file_path = _text(data.get("file"), 300)
        if server not in states:
            states[server] = _load_state(conn, server)
        entry = states[server].get("workflows", {}).get(f"{repository}\t{file_path}")
        last_run = entry.get("last_run") if isinstance(entry, dict) and isinstance(entry.get("last_run"), dict) \
            else data.get("last_run") if isinstance(data.get("last_run"), dict) else None
        use = _text(data.get("ai_use"), 20) or "unknown"
        signs = []
        if isinstance(data.get("signs"), list):
            for sign in data["signs"][:MAX_SIGNS]:
                if isinstance(sign, dict):
                    signs.append({"name": _text(sign.get("name"), 64), "file": _text(sign.get("file"), 256),
                                  "line": sign.get("line") if isinstance(sign.get("line"), int) else 0})
        out.append({
            "event": row["id"], "server": server, "repository": repository, "workflow": workflow,
            "file": file_path, "ref": _text(data.get("ref"), 100), "target": row["target"],
            "name": _text(data.get("name"), 128) or workflow, "host": server,
            "trigger": "schedule", "schedule": schedule, "unattended": True, "enabled": True,
            "use": use, "owner": "", "program": file_path,
            "source": f"{server} {repository}@{_text(data.get('ref'), 100)}",
            "routes": [r for r in data.get("routes", []) if isinstance(r, str)][:20]
            if isinstance(data.get("routes"), list) else [],
            "signs": signs, "open_permissions": data.get("open_permissions") is True,
            "built_with": [], "files_read": 1, "unread": [],
            "first_seen": first_seen.get(key, row["ts"]), "last_seen": row["ts"],
            "changed": row["ts"] if data.get("code_changed") is True else "",
            "seen_calling": None, "finding": None, "stale": False,
            "last_run": last_run,
        })
    out.sort(key=lambda j: (j["server"], j["repository"], j["workflow"]))
    return out


def repositories(conn) -> list[dict]:
    """Current repositories for each server, with event times when present."""
    rows = conn.execute(
        "SELECT id, ts, target, data FROM events WHERE site_id=? AND kind='git.repo' "
        "ORDER BY id DESC LIMIT 5000", (store.SITE_ID,)).fetchall()
    latest: dict[tuple, tuple] = {}
    first_seen: dict[tuple, str] = {}
    for row in rows:
        data = _json_obj(row["data"])
        server, repository = _text(data.get("server"), 100), _text(data.get("repository"), 220)
        if not server or not repository:
            continue
        key = (server, repository)
        if key not in latest:
            latest[key] = (row, data)
        first_seen[key] = row["ts"]
    out: dict[tuple, dict] = {}
    for state_row in conn.execute(
            "SELECT key, value FROM settings WHERE key LIKE 'git.state.%'").fetchall():
        server = str(state_row["key"])[len("git.state."):]
        state = _load_state(conn, server)
        for repo in state.get("repos", []):
            if not isinstance(repo, dict):
                continue
            name = _text(repo.get("name"), 220)
            if not name:
                continue
            key = (server, name)
            event = latest.get(key)
            event_data = event[1] if event else {}
            out[key] = {
                "event": event[0]["id"] if event else 0, "server": server, "repository": name,
                "target": name[:store.MAX_TARGET],
                "ref": _text(repo.get("default_branch") or event_data.get("ref"), 100),
                "created_at": _text(repo.get("created_at") or event_data.get("created_at"), 40),
                "first_seen": first_seen.get(key, ""),
                "last_seen": event[0]["ts"] if event else _text(state.get("last_pass_at"), 40),
                "workflows": 0, "finding": None,
            }
    for key, (row, data) in latest.items():
        if key in out or data.get("removed") is True:
            continue
        server, repository = key
        out[key] = {
            "event": row["id"], "server": server, "repository": repository, "target": row["target"],
            "ref": _text(data.get("ref"), 100), "created_at": _text(data.get("created_at"), 40),
            "first_seen": first_seen.get(key, row["ts"]), "last_seen": row["ts"],
            "workflows": 0, "finding": None,
        }
    return sorted(out.values(), key=lambda r: (r["server"], r["repository"]))
