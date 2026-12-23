"""Read the parts of an agent's settings that persist or give power.

A settings file is parsed on this machine only. What leaves this module is
hashes and counts: no name, no command, no path and no value.

`selected` answers "did anything that matters change" for files that also hold
counters and history. `power` answers "what kind of thing is new": a hook, an
MCP server, a permission. A shape that this module does not know is still in
the hash of the file, so it is reported, only without a reason.
"""
import hashlib
import json
import re
import tomllib
from pathlib import PurePath

PARSED_SUFFIXES = (".json", ".jsonc", ".toml")
# Keys that an agent rewrites by itself and that give nothing.
_STAMPS = {"lastUpdated", "installedAt", "lastChangelogVersion"}
_CLAUDE_PROJECT = ("mcpServers", "hooks", "allowedTools", "hasTrustDialogAccepted",
                   "hasClaudeMdExternalIncludesApproved", "enabledMcpjsonServers",
                   "disabledMcpjsonServers", "enableAllProjectMcpServers")


def _hash(value) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _id(*value) -> str:
    return _hash(value)[:16]


_JSONC = re.compile(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', re.S)
_TRAILING = re.compile(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', re.S)


def parse(name: str, raw: bytes) -> dict | None:
    """The file as a dict, or None when this module cannot read it."""
    try:
        text = raw.decode("utf-8-sig")
        if name.endswith(".toml"):
            return tomllib.loads(text)
        try:
            data = json.loads(text)
        except ValueError:
            plain = _JSONC.sub(lambda m: m.group(1) or " ", text)
            data = json.loads(_TRAILING.sub(lambda m: m.group(1) or "", plain))
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _drop(value, names):
    if isinstance(value, dict):
        return {k: _drop(v, names) for k, v in value.items() if k not in names}
    return [_drop(v, names) for v in value] if isinstance(value, list) else value


def _keep(data: dict, names) -> dict:
    return {k: data[k] for k in names if data.get(k)}


def _claude_state(data: dict) -> dict:
    out = _keep(data, ("mcpServers", "hooks", "bypassPermissionsModeAccepted"))
    projects = {path: kept for path, entry in _dict(data.get("projects")).items()
                if (kept := _keep(_dict(entry), _CLAUDE_PROJECT))}
    return {**out, "projects": projects} if projects else out


def _editor(data: dict) -> dict:
    prefixes = ("chat.", "mcp", "github.copilot", "claudeCode.", "security.workspace.trust",
                "task.allowAutomaticTasks", "terminal.integrated.automationProfile")
    return {k: v for k, v in data.items() if k.startswith(prefixes)}


def _selector(path: str):
    """How to cut a file down to the parts that matter, or None: hash it whole."""
    parts = PurePath(path).parts
    name, folder = parts[-1], parts[-2] if len(parts) > 1 else ""
    if name == ".claude.json":
        return _claude_state
    if folder == ".codex" and name.endswith("config.toml"):
        return lambda d: {k: v for k, v in d.items() if k not in ("notice", "tui")}
    if name in ("installed_plugins.json", "known_marketplaces.json"):
        return lambda d: _drop(d, _STAMPS)
    if name == "settings.json" and (folder in ("User", ".vscode") or "profiles" in parts[-3:-2]):
        return _editor
    if name == "settings.json" and folder in ("zed", ".zed"):
        return lambda d: _keep(d, ("agent", "agent_servers", "context_servers", "lsp", "terminal", "load_direnv"))
    if name == "settings.json" and parts[-3:-1] == (".pi", "agent"):
        return lambda d: _drop(d, _STAMPS)
    if name == "config.json" and folder == ".copilot":
        return lambda d: _keep(d, ("trusted_folders", "trustedFolders", "installed_plugins", "installedPlugins"))
    if name == "cli-config.json" and folder == ".cursor":
        return lambda d: _keep(d, ("permissions", "approvalMode", "sandbox"))
    if name == "openclaw.json":
        return lambda d: {k: v for k, v in d.items() if k not in ("meta", "wizard")}
    return None


def has_selector(path: str) -> bool:
    return _selector(path) is not None


def selected(path: str, data: dict) -> str | None:
    """The hash of the parts that matter, or None when the whole file counts."""
    cut = _selector(path)
    return None if cut is None else _hash(["photophore-selected-1", cut(data)])


# ---------------------------------------------------------------- power

_MCP_KEYS = ("mcpServers", "mcp_servers", "context_servers")
# Settings that name a program which the agent runs by itself.
_HELPERS = ("notify", "statusLine", "subagentStatusLine", "fileSuggestion", "apiKeyHelper", "awsAuthRefresh",
            "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")
_PLUGIN_KEYS = ("enabledPlugins", "extraKnownMarketplaces", "plugins", "plugin", "packages", "extensions",
                "installed_plugins", "installedPlugins")
_ALLOW = re.compile(r"allow|approve|trust|additionaldirector|writable|enabledmcpjson|accepted|bypass", re.I)
_LIMIT = re.compile(r"deny|denied|disallow|exclude|always_?confirm|^ask$|disabled?mcpjson|^disable|block", re.I)
# These are on or off, and "on" is the safe side.
_GUARDS = re.compile(r"(sandbox|foldertrust)/enabled$", re.I)
_STRICT = ("deny", "ask", "confirm", "prompt", "untrusted", "plan", "default", "read-only")


def _merge(out: dict, section: str, items: dict) -> None:
    if items:
        out.setdefault(section, {}).update(items)


def _leaves(value, path=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, (*path, str(key)))
    elif isinstance(value, list):
        for item in value:
            yield (*path, "[]"), item
    else:
        yield path, value


def _permissions(section: str, value, out: dict) -> None:
    """Split a permission block into grants and limits. A lost limit widens too."""
    for path, leaf in _leaves(value):
        listed = path[-1:] == ("[]",)
        keys = path[:-1] if listed else path
        if any(_LIMIT.search(k) for k in keys) or _GUARDS.search("/".join(keys)):
            kind = "limits" if listed or leaf else ""
        elif any(_ALLOW.search(k) for k in keys) and (listed or leaf):
            kind = "grants"
        else:
            kind = "limits" if leaf in (False, None) or leaf in _STRICT else "grants"
        if kind:
            item = _id(section, path, leaf)
            _merge(out, kind, {item: item})


def _hooks(value, scope: str, out: dict) -> None:
    for event, entries in _dict(value).items():
        for entry in entries if isinstance(entries, list) else [entries]:
            if entry:
                item = _id("hook", scope, event, entry)
                _merge(out, "hooks", {item: item})


def _servers(value, scope: str, out: dict) -> None:
    _merge(out, "mcp", {_id("mcp", scope, name): _id(entry) for name, entry in _dict(value).items()})


def _unattended(data: dict) -> list:
    """Settings that let an agent act without a question."""
    zed = _dict(_dict(data.get("agent")).get("tool_permissions")).get("default")
    opencode = data.get("permission")
    general = _dict(data.get("general")).get("defaultApprovalMode")
    checks = {
        "bypass": _dict(data.get("permissions")).get("defaultMode") == "bypassPermissions",
        "bypass-accepted": bool(data.get("bypassPermissionsModeAccepted")
                                or data.get("skipDangerousModePermissionPrompt")),
        "codex-approval": data.get("approval_policy") == "never",
        "codex-sandbox": data.get("sandbox_mode") == "danger-full-access",
        "editor": data.get("chat.tools.global.autoApprove") is True,
        "zed": zed == "allow",
        "opencode": opencode == "allow" or _dict(opencode).get("*") == "allow",
        "gemini": general == "yolo",
    }
    return [name for name, on in checks.items() if on]


def power(path: str, data: dict) -> dict:
    """{section: {item id: item hash}} of what the file grants. Empty when none."""
    out: dict[str, dict] = {}
    name, folder = PurePath(path).name, PurePath(path).parent.name
    scopes = [("", data)] + [(p, _dict(e)) for p, e in _dict(data.get("projects")).items()]
    for scope, block in scopes:
        for key in _MCP_KEYS:
            _servers(block.get(key), scope, out)
        _hooks(block.get("hooks"), scope, out)
        if block.get("hasTrustDialogAccepted") or block.get("trust_level") == "trusted":
            _merge(out, "trust", {_id("trust", scope): "1"})
        for key in ("allowedTools", "enabledMcpjsonServers", "enableAllProjectMcpServers",
                    "disabledMcpjsonServers", "hasClaudeMdExternalIncludesApproved"):
            if block.get(key):
                _permissions(scope + key, {key: block[key]}, out)

    mcp = data.get("mcp")
    if isinstance(mcp, dict):  # OpenCode: by name. OpenClaw: under `servers`.
        _servers(mcp["servers"] if isinstance(mcp.get("servers"), dict) else mcp, "", out)
    if name == "mcp.json":
        _servers(data.get("servers"), "", out)
    if name.startswith("hooks") and "hooks" not in data:
        _hooks(data, "", out)
    if name == "tasks.json" and folder == ".vscode":
        for task in _list(data.get("tasks")):
            if _dict(_dict(task).get("runOptions")).get("runOn") == "folderOpen":
                item = _id("task", task)
                _merge(out, "hooks", {item: item})
    for key in _HELPERS:
        if data.get(key):
            item = _id("helper", key, data[key])
            _merge(out, "hooks", {item: item})
    for key in _PLUGIN_KEYS:
        value = data.get(key)
        entries = value.items() if isinstance(value, dict) else [(_id(v), v) for v in _list(value)]
        _merge(out, "plugins", {_id("plugin", key, n): _id(_drop(v, _STAMPS)) for n, v in entries if v})

    if name in ("trust.json", "trustedFolders.json"):
        _merge(out, "trust", {_id("trust", p): _id(v) for p, v in data.items()
                              if v and not str(v).upper().startswith("DO_NOT")})
    for key in ("trusted_folders", "trustedFolders"):
        _merge(out, "trust", {_id("trust", v): "1" for v in _list(data.get(key))})

    if name == "permissions-config.json":
        _permissions("file", data, out)
    for key in ("permissions", "permission", "approval_policy", "sandbox_mode", "sandbox_workspace_write",
                "sandbox", "approvalMode"):
        if data.get(key):
            _permissions(key, {key: data[key]}, out)
    _permissions("security", _keep(_dict(data.get("security")), ("folderTrust", "disableYoloMode",
                                                                 "disableAlwaysAllow")), out)
    for block, keys in (("agent", ("tool_permissions",)), ("tools", ("allowed", "core", "exclude", "sandbox")),
                        ("general", ("defaultApprovalMode",))):
        for key in keys:
            value = _dict(data.get(block)).get(key)
            if value:
                _permissions(block, {key: value}, out)
    for key, value in data.items():
        if key.startswith(("chat.", "github.copilot")) and "approve" in key.lower():
            _permissions(key, {key: value}, out)

    # A variable can send every prompt to another server or load code.
    for key in ("env", "shell_environment_policy"):
        _merge(out, "env", {_id("env", *p): _id(v) for p, v in _leaves(_dict(data.get(key)))})
    for key in ("model_providers", "providers", "provider"):
        _merge(out, "env", {_id("provider", key, n): _id(v) for n, v in _dict(data.get(key)).items()})

    _merge(out, "unattended", {_id(flag): "1" for flag in _unattended(data)})
    return out


# (section, risk when an item is new, risk when a known item changed)
_RISKS = (
    ("unattended", "approvals-off", ""),
    ("hooks", "new-hook", ""),
    ("mcp", "new-mcp-server", "mcp-server-changed"),
    ("plugins", "new-plugin", "plugin-changed"),
    ("grants", "wider-permission", ""),
    ("trust", "project-trusted", "project-trusted"),
    ("env", "environment-changed", "environment-changed"),
)


def risks(old: dict, new: dict) -> tuple[list[str], dict[str, dict[str, int]]]:
    """What the change adds, worst first, and the counts for each section."""
    found: list[str] = []
    counts: dict[str, dict[str, int]] = {}
    for section in dict.fromkeys([*old, *new]):
        before, after = old.get(section, {}), new.get(section, {})
        delta = {"added": len(after.keys() - before.keys()),
                 "removed": len(before.keys() - after.keys()),
                 "changed": sum(before[k] != after[k] for k in before.keys() & after.keys())}
        if any(delta.values()):
            counts[section] = delta
    for section, on_new, on_change in _RISKS:
        delta = counts.get(section, {})
        if delta.get("added"):
            found.append(on_new)
        if delta.get("changed") and on_change:
            found.append(on_change)
    if counts.get("limits", {}).get("removed"):
        found.append("wider-permission")
    return list(dict.fromkeys(found)), counts
