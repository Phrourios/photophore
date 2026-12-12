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
    ".claude/skills/*/SKILL.md",
    ".codex/skills/*/SKILL.md",
    ".config/openclaw/skills/*/SKILL.md",
    ".config/opencode/skills/*/SKILL.md",
)

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "models"}
MAX_FILE_BYTES = 256 * 1024
STATE_FILE = "agent-files.json"


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _one(path: Path, limit: int) -> dict | None:
    """Return a record for a regular file, or None to skip it."""
    try:
        stat = path.lstat()
    except OSError:
        return None
    if path.is_symlink() or not path.is_file():
        return None
    if stat.st_size > limit:
        return None
    try:
        digest = _hash(path)
    except OSError:
        return None
    return {"sha256": digest, "size": stat.st_size, "mtime": int(stat.st_mtime)}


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


def scan(config, home_roots: list[Path] | None = None) -> tuple[dict, str]:
    """Return ({path: record}, error) for the watched files."""
    limit = int(getattr(config, "agent_watch_max", 200))
    found: dict[str, dict] = {}
    error = ""
    for home in (home_roots if home_roots is not None else homes(config)):
        try:
            candidates = [home / name for name in EXACT]
            for pattern in GLOBS:
                candidates.extend(home.glob(pattern))
        except OSError as exc:
            error = str(exc)[:120]
            continue
        for path in candidates:
            if len(found) >= limit:
                return found, error
            try:
                if any(part in SKIP_DIRS for part in path.parts):
                    continue
            except OSError:
                continue
            record = _one(path, MAX_FILE_BYTES)
            if record is not None:
                key = str(path)[:256]
                found[key] = record
    return dict(sorted(found.items())), error


def load(state_dir: Path) -> dict | None:
    path = Path(state_dir) / STATE_FILE
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def save(state_dir: Path, files: dict) -> None:
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / STATE_FILE
    tmp = directory / f".{STATE_FILE}.tmp"
    tmp.write_text(json.dumps(files, sort_keys=True))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def diff(old: dict, new: dict) -> dict:
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(
        path for path in set(old) & set(new) if old[path].get("sha256") != new[path].get("sha256")
    )
    return {"added": added, "changed": changed, "removed": removed}
