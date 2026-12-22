"""Hash agent instruction and configuration files, never their contents.

An agent swarm can persist by editing the files an agent obeys: `AGENTS.md`,
`CLAUDE.md`, MCP configuration, skill files. This module keeps a local
baseline of hashes and reports additions, changes and removals.

Only the path, size, mtime and SHA-256 leave the file. Contents are read to
compute the hash and are never stored or sent.
"""
import hashlib
import json
import os
from pathlib import Path

# Exact paths under a home directory.
EXACT = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".mcp.json",
    ".claude.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/config.toml",
    ".cursor/mcp.json",
    ".gemini/settings.json",
    ".config/opencode/opencode.json",
    ".config/openclaw/config.toml",
    ".config/openclaw/config.json",
)

# Shallow globs, relative to a home directory. Bounded on purpose: the sensor
# must not walk a whole home or a model cache.
GLOBS = (
    "projects/*/AGENTS.md",
    "projects/*/CLAUDE.md",
    "projects/*/.mcp.json",
    "src/*/AGENTS.md",
    "src/*/CLAUDE.md",
    "src/*/.mcp.json",
    ".cursor/rules/*.mdc",
)

# Skill directories, relative to a home directory. Every regular file under a
# matching directory is watched, not only SKILL.md: a skill can run a script.
SKILL_DIR_GLOBS = (
    ".claude/skills/*",
    ".codex/skills/*",
    ".config/openclaw/skills/*",
    ".config/opencode/skills/*",
)

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "models"}
# Deleted skills wait in `<skills>/.trash/<id>/`, too deep for an agent to load.
# Files directly in `.trash` stay watched: `.trash/SKILL.md` has the place of a
# normal skill. A `.trash` directory inside a skill is watched in full.
TRASH_DIR = ".trash"
MAX_FILE_BYTES = 256 * 1024
STATE_FILE = "agent-files.json"


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _walk_skill_dir(directory: Path) -> list[Path]:
    """Return every regular candidate file under a skill directory, bounded."""
    files: list[Path] = []

    def _ignore(exc: OSError) -> None:
        return None

    for root, dirs, names in os.walk(directory, followlinks=False, onerror=_ignore):
        dirs[:] = [] if directory.name == TRASH_DIR else sorted(
            name for name in dirs if name not in SKIP_DIRS)
        for name in sorted(names):
            files.append(Path(root) / name)
    return files


def _is_skill_dir(path: Path) -> bool:
    """A real directory, or a link to a directory that holds a skill.

    Skill managers install a skill as a link, and an agent follows it. The
    SKILL.md test keeps a link to `/` or to a home from starting a long walk.
    """
    return path.is_dir() and (not path.is_symlink() or (path / "SKILL.md").is_file())


def homes(config) -> list[Path]:
    found: list[Path] = []
    for pattern in getattr(config, "agent_homes", ("/home/*", "/root")):
        root = Path(pattern)
        if any(ch in pattern for ch in "*?["):
            try:
                found.extend(p for p in root.parent.glob(root.name) if p.is_dir())
            except OSError:
                continue
        elif root.is_dir():
            found.append(root)
    return sorted({p for p in found})


def scan(config, home_roots: list[Path] | None = None) -> tuple[dict, str, list[dict]]:
    """Return ({path: record}, error, issues) for the watched files.

    An oversized file and a walk stopped by the count cap are reported as
    issues. Neither is silently skipped.
    """
    limit = int(getattr(config, "agent_watch_max", 1000))
    found: dict[str, dict] = {}
    issues: list[dict] = []
    error = ""
    seen: set[Path] = set()
    for home in (home_roots if home_roots is not None else homes(config)):
        try:
            candidates = [home / name for name in EXACT]
            for pattern in GLOBS:
                candidates.extend(home.glob(pattern))
            skill_dirs = [
                path for pattern in SKILL_DIR_GLOBS for path in home.glob(pattern)
                if _is_skill_dir(path)
            ]
        except OSError as exc:
            error = str(exc)[:120]
            continue
        for directory in skill_dirs:
            candidates.extend(_walk_skill_dir(directory))
        for path in candidates:
            if len(found) >= limit:
                issues.append({"kind": "count", "path": str(home), "limit": limit})
                return dict(sorted(found.items())), error, issues
            try:
                if any(part in SKIP_DIRS for part in path.parts):
                    continue
            except OSError:
                continue
            if path in seen:
                continue
            seen.add(path)
            try:
                stat = path.lstat()
            except OSError:
                continue
            if path.is_symlink() or not path.is_file():
                continue
            if stat.st_size > MAX_FILE_BYTES:
                issues.append({"kind": "size", "path": str(path),
                               "size": stat.st_size, "limit": MAX_FILE_BYTES})
                continue
            try:
                digest = _hash(path)
            except OSError:
                continue
            found[str(path)[:256]] = {
                "sha256": digest, "size": stat.st_size, "mtime": int(stat.st_mtime)
            }
    return dict(sorted(found.items())), error, issues


def scope(config) -> str:
    """A fingerprint of what is watched. It changes with the rules or the cap.

    A baseline taken under another scope cannot tell a new file from a file
    that was always there and is now watched for the first time.
    """
    rules = [EXACT, GLOBS, SKILL_DIR_GLOBS, sorted(SKIP_DIRS), TRASH_DIR, "linked-skills", MAX_FILE_BYTES,
             list(getattr(config, "agent_homes", ("/home/*", "/root"))),
             int(getattr(config, "agent_watch_max", 1000))]
    return hashlib.sha256(json.dumps(rules).encode()).hexdigest()[:16]


def load(state_dir: Path) -> tuple[dict, str] | None:
    """Return (files, scope) of the last run, or None without a baseline.

    Sensors before 0.4.0rc3 saved the files alone; their scope reads as "".
    """
    path = Path(state_dir) / STATE_FILE
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if isinstance(data.get("files"), dict) and isinstance(data.get("scope"), str):
        return data["files"], data["scope"]
    return data, ""


def save(state_dir: Path, files: dict, watch_scope: str) -> None:
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / STATE_FILE
    tmp = directory / f".{STATE_FILE}.tmp"
    tmp.write_text(json.dumps({"scope": watch_scope, "files": files}, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def diff(old: dict, new: dict) -> dict:
    added = sorted(set(new) - set(old))
    # A file that left the watched set but is still on disk was not removed.
    removed = sorted(path for path in set(old) - set(new) if not os.path.lexists(path))
    changed = sorted(
        path for path in set(old) & set(new) if old[path].get("sha256") != new[path].get("sha256")
    )
    return {"added": added, "changed": changed, "removed": removed}
