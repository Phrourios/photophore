"""Hash agent instruction and configuration files, never their contents.

An agent swarm can persist by editing the files an agent obeys: `AGENTS.md`,
`CLAUDE.md`, hooks, MCP configuration, skill files. This module keeps a local
baseline of hashes and reports additions, changes and removals. `agentpaths`
says which files, `agentselect` which parts of a settings file.

Only the path, size, mtime and SHA-256 leave the file. Contents are read to
compute the hash and are never stored or sent.
"""
import hashlib
import json
import os
import stat as statmod
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import agentpaths, agentselect

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages", "models"}
# Deleted skills wait in `<skills>/.trash/<id>/`, too deep for an agent to load.
# Files directly in `.trash` stay watched: `.trash/SKILL.md` has the place of a
# normal skill. A `.trash` directory inside a skill is watched in full.
TRASH_DIR = ".trash"
# Folders inside a hooks folder that a hook writes to while it runs.
HOOK_OUTPUT_DIRS = {"state", "logs"}
MAX_FILE_BYTES = 2 * 1024 * 1024
# A settings file that also holds history grows with use. Parsed JSON takes 10 to
# 25 times its size in memory, and the unit has a memory limit.
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_PROJECTS = 500
MAX_WALK_DIRS = 2000
ROLES = ("settings", "instructions", "trees", "skills")
STATE_FILE = "agent-files.json"
# Raise it when `agentselect` or `agentunits` reads a file in another way.
# 2 (2026-12-29): agentunits keeps a link into a project's systemd folder as
# the unit itself. The first pass after this change rebaselines those units
# instead of reporting the ones already on disk as added.
SCOPE_VERSION = 2


def _hash(fd: int) -> str:
    digest = hashlib.sha256()
    while chunk := os.read(fd, 64 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def _real_path(fd: int, path: Path) -> str:
    """The path of the open file itself, so a link swapped later cannot lie."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return os.path.realpath(path)


def _open(path: Path, home: Path) -> tuple[int, os.stat_result, str]:
    """Open a regular file. Raise ValueError("link") for a private file of another owner.

    A link is followed, as an agent does. The sensor runs as root, so it does
    not follow a link out to a private file of another owner.
    """
    if not path.is_file():  # opening a device can have an effect
        raise FileNotFoundError(path)
    # O_NONBLOCK: a FIFO must not stop the sensor.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        stat = os.fstat(fd)
        if not statmod.S_ISREG(stat.st_mode):
            raise FileNotFoundError(path)
        real = _real_path(fd, path)
        direct = os.path.join(os.path.realpath(home), path.relative_to(home))
        if real != direct and stat.st_uid != home.stat().st_uid and not stat.st_mode & statmod.S_IROTH:
            raise ValueError("link")
        return fd, stat, real
    except BaseException:
        os.close(fd)
        raise


def _identity(stat: os.stat_result) -> tuple:
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


# {path: (identity, record)} of the last pass. An unprivileged program cannot
# set ctime, so an equal identity means equal contents. A file that changed in
# the last seconds is hashed again: two writes can share one clock tick.
_cache: dict[str, tuple[tuple, dict]] = {}
_SETTLED_S = 2


def _settings_record(fd: int, path: Path, stat: os.stat_result) -> dict:
    chunks = []
    while chunk := os.read(fd, 256 * 1024):
        chunks.append(chunk)
    raw = b"".join(chunks)
    record = {"sha256": hashlib.sha256(raw).hexdigest(), "size": stat.st_size, "mtime": int(stat.st_mtime)}
    if path.suffix not in agentselect.PARSED_SUFFIXES:
        return record | {"unparsed": True}
    data = agentselect.parse(path.name, raw)
    if data is None:
        return record | {"unparsed": True}
    if part := agentselect.selected(str(path), data):
        record |= {"sha256": part, "selected": True}
    power = agentselect.power(str(path), data)
    return record | ({"power": power} if power else {})


def _record(path: Path, home: Path, role: str, kept: dict) -> tuple[str, dict, str]:
    """Return ("file", record, real path), ("size" or "link", details, "")."""
    try:
        fd, stat, real = _open(path, home)
    except ValueError:
        return "link", {}, ""
    try:
        limit = MAX_STATE_BYTES if agentselect.has_selector(str(path)) else MAX_FILE_BYTES
        if stat.st_size > limit:
            return "size", {"size": stat.st_size, "limit": limit}, ""
        key, identity = str(path), _identity(stat)
        cached = _cache.get(key)
        if cached and cached[0] == identity:
            record = cached[1]
        elif role == "settings":
            record = _settings_record(fd, path, stat)
        else:
            record = {"sha256": _hash(fd), "size": stat.st_size, "mtime": int(stat.st_mtime)}
        if time.time() - stat.st_ctime > _SETTLED_S:
            kept[key] = (identity, record)
        return "file", record, real
    finally:
        os.close(fd)


def _walk_dir(directory: Path, limit: int, dirs_seen: dict) -> list[Path]:
    """Return every candidate file under a skill or command folder.

    Stops after `limit` files or MAX_WALK_DIRS folders. One file more than the
    limit comes back then, so the caller reports the cap.
    """
    files: list[Path] = []
    hooks = directory.name == "hooks"

    def _ignore(exc: OSError) -> None:
        return None

    for count, (root, dirs, names) in enumerate(os.walk(directory, followlinks=False, onerror=_ignore)):
        dirs[:] = [] if directory.name == TRASH_DIR else sorted(
            name for name in dirs if name not in SKIP_DIRS and not (hooks and name in HOOK_OUTPUT_DIRS))
        dirs_seen[root] = None
        files.extend(Path(root) / name for name in sorted(names) if not (hooks and name.endswith(".log")))
        if len(files) > limit or count >= MAX_WALK_DIRS:
            return files[:limit + 1]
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


def _is_tree(path: Path, home: Path) -> bool:
    """A real directory, or a link to one that does not hold the home itself."""
    if not path.is_dir():
        return False
    return not path.is_symlink() or not Path(os.path.realpath(home)).is_relative_to(os.path.realpath(path))


def _recorded_projects(home: Path) -> list[str]:
    """The project folders that the agents of this home list in their own files."""
    out: list[str] = []
    for name in agentpaths.PROJECT_RECORDS:
        path = home / name
        try:
            fd, stat, _ = _open(path, home)
        except (OSError, ValueError):
            continue
        with os.fdopen(fd, "rb") as handle:
            if stat.st_size > MAX_STATE_BYTES:
                continue
            data = agentselect.parse(path.name, handle.read()) or {}
        entries = data if path.name in ("trust.json", "trustedFolders.json") else data.get("projects")
        out.extend(str(key) for key in entries) if isinstance(entries, dict) else None
    return out


def projects(config, home: Path, known: list[str] | tuple = ()) -> list[Path]:
    """Project folders of one home, bounded. Folders seen before come first.

    A record is only a hint: any program of the user can write it. A path
    outside the home is ignored, and a project that leaves the record stays
    watched while its folder exists.
    """
    names = [name for name in known if name.startswith(f"{home}/")]
    for pattern in (*agentpaths.PROJECT_ROOTS, *getattr(config, "agent_projects", ())):
        names.extend(sorted(str(p) for p in home.glob(pattern)))
    names.extend(sorted(_recorded_projects(home)))
    found: dict[str, Path] = {}
    for name in names:
        path = Path(os.path.normpath(name)) if name.startswith("/") else None
        if path is None or path == home or not path.is_relative_to(home) or "\0" in name or not path.is_dir():
            continue
        found.setdefault(os.path.realpath(path), path)
    found.pop(os.path.realpath(home), None)
    return list(found.values())


@dataclass
class Survey:
    """One pass over the watched files. `owners` maps a path to (agent, role)."""
    files: dict[str, dict] = field(default_factory=dict)
    error: str = ""
    issues: list[dict] = field(default_factory=list)
    owners: dict[str, tuple[str, str]] = field(default_factory=dict)
    projects: list[str] = field(default_factory=list)
    # {folder: names} that `writer` listens on. None: every name in the folder.
    dirs: dict[str, set[str] | None] = field(default_factory=dict)
    # {file: its skill or command folder}
    groups: dict[str, str] = field(default_factory=dict)


def _note_dir(dirs: dict, folder: Path, name: str) -> None:
    names = dirs.setdefault(str(folder), set())
    if names is not None:
        names.add(name)


def _expand(base: Path, pattern: str) -> Iterator[Path]:
    if "*" in pattern:
        yield from sorted(base.glob(pattern))
    else:
        yield base / pattern


@dataclass
class _Base:
    """One folder with its table of paths, and the names that it holds now."""
    home: Path
    folder: Path
    table: dict[str, agentpaths.Paths]
    names: set[str]


def _bases(home: Path, folders: list[tuple[Path, dict]]) -> list[_Base]:
    out = []
    for folder, table in folders:
        # Most projects hold two or three of these names. One listing of the
        # folder saves a lookup for each of the others.
        try:
            out.append(_Base(home, folder, table, set(os.listdir(folder))))
        except OSError:
            continue
    return out


def _candidates(base: _Base, role: str, limit: int, out: Survey) -> Iterator[tuple[Path, str]]:
    """(path, agent) for one role. Fills `out.dirs` and `out.groups` on the way."""
    for agent, paths in base.table.items():
        for pattern in getattr(paths, role):
            first = pattern.partition("/")[0]
            if first not in base.names:
                if first == pattern:  # a file that can appear here later
                    _note_dir(out.dirs, base.folder, first)
                continue
            for path in _expand(base.folder, pattern):
                if role in ("settings", "instructions"):
                    _note_dir(out.dirs, path.parent, path.name)
                    yield path, agent
                elif _is_skill_dir(path) if role == "skills" else _is_tree(path, base.home):
                    for item in _walk_dir(path, limit, out.dirs):
                        out.groups[str(item)[:256]] = str(path)
                        yield item, agent


def survey(config, home_roots: list[Path] | None = None, known: list[str] | tuple = ()) -> Survey:
    """Hash the watched files.

    An oversized file, a link that is not followed and a walk stopped by a cap
    are reported as issues. None is silently skipped. A link to another watched
    file is left out: one edit gives one finding.
    """
    global _cache
    limit = int(getattr(config, "agent_watch_max", 8000))
    out = Survey()
    seen: set[Path] = set()
    links: dict[str, str] = {}
    kept: dict[str, tuple[tuple, dict]] = {}
    own: list[_Base] = []  # /etc and the homes
    theirs: list[_Base] = []  # the projects
    etc = getattr(config, "agent_etc", None)
    if etc is not None:
        own.extend(_bases(Path(etc), [(Path(etc), agentpaths.SYSTEM)]))
    for home in (home_roots if home_roots is not None else homes(config)):
        try:
            found = projects(config, home, known)
        except OSError as exc:
            out.error, found = str(exc)[:120], []
        if len(found) > MAX_PROJECTS:
            out.issues.append({"kind": "projects", "path": str(home), "limit": MAX_PROJECTS})
            found = found[:MAX_PROJECTS]
        out.projects.extend(str(p) for p in found)
        own.extend(_bases(home, [(home, agentpaths.HOME)]))
        theirs.extend(_bases(home, [(p, agentpaths.PROJECT) for p in found]))

    def add(base: _Base, role: str) -> bool:
        """Hash the files of one role in one folder. False at the cap."""
        for path, agent in _candidates(base, role, limit, out):
            if path in seen or any(part in SKIP_DIRS for part in path.parts):
                continue
            seen.add(path)
            if len(out.files) >= limit:
                if not os.path.lexists(path):
                    continue
                out.issues.append({"kind": "count", "path": str(base.home), "limit": limit})
                return False
            try:
                kind, record, real = _record(path, base.home, role, kept)
            except OSError:
                continue
            if kind != "file":
                out.issues.append({"kind": kind, "path": str(path), **record})
                continue
            key = str(path)[:256]
            out.files[key] = record
            out.owners[key] = (agent, role)
            if real != key:
                links[key] = real
                _note_dir(out.dirs, Path(real).parent, Path(real).name)
        return True

    # The files with the most power come first: a low cap drops skill assets of
    # a project, not the settings of the last home.
    for role, base in ((role, base) for role in ROLES for base in (*own, *theirs)):
        try:
            if not add(base, role):
                break
        except OSError as exc:
            out.error = str(exc)[:120]
    _cache = kept
    out.files = {key: record for key, record in sorted(out.files.items()) if links.get(key) not in out.files}
    return out


def scan(config, home_roots: list[Path] | None = None) -> tuple[dict, str, list[dict]]:
    """({path: record}, error, issues) for the watched files."""
    result = survey(config, home_roots)
    return result.files, result.error, result.issues


def scope(config) -> str:
    """A fingerprint of what is watched. It changes with the rules or the cap.

    A baseline taken under another scope cannot tell a new file from a file
    that was always there and is now watched for the first time.
    """
    tables = [{agent: asdict(paths) for agent, paths in table.items()}
              for table in (agentpaths.HOME, agentpaths.PROJECT, agentpaths.SYSTEM)]
    rules = [SCOPE_VERSION, tables, agentpaths.PROJECT_ROOTS, agentpaths.PROJECT_RECORDS, sorted(SKIP_DIRS),
             sorted(HOOK_OUTPUT_DIRS), TRASH_DIR, MAX_FILE_BYTES, MAX_STATE_BYTES, MAX_PROJECTS,
             list(getattr(config, "agent_homes", ("/home/*", "/root"))),
             list(getattr(config, "agent_projects", ())), str(getattr(config, "agent_etc", None)),
             int(getattr(config, "agent_watch_max", 8000))]
    return hashlib.sha256(json.dumps(rules).encode()).hexdigest()[:16]


def _load(state_dir: Path) -> dict | None:
    try:
        data = json.loads((Path(state_dir) / STATE_FILE).read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load(state_dir: Path) -> tuple[dict, str] | None:
    """Return (files, scope) of the last run, or None without a baseline.

    Sensors before 0.4.0rc3 saved the files alone; their scope reads as "".
    """
    data = _load(state_dir)
    if data is None:
        return None
    if isinstance(data.get("files"), dict) and isinstance(data.get("scope"), str):
        return data["files"], data["scope"]
    return data, ""


def load_extra(state_dir: Path) -> tuple[list[str], dict | None]:
    """(projects, units) of the last run. Sensors before 0.4.1 saved neither."""
    data = _load(state_dir) or {}
    known, units = data.get("projects"), data.get("units")
    known = [p for p in known if isinstance(p, str)] if isinstance(known, list) else []
    return known, units if isinstance(units, dict) else None


def save(state_dir: Path, files: dict, watch_scope: str, projects: list[str] | None = None,
         units: dict | None = None) -> None:
    directory = Path(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / STATE_FILE
    tmp = directory / f".{STATE_FILE}.tmp"
    state = {"scope": watch_scope, "files": files}
    state |= {"projects": projects} if projects is not None else {}
    state |= {"units": units} if units is not None else {}
    tmp.write_text(json.dumps(state, sort_keys=True))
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


def hashed_another_way(old: dict, new: dict) -> bool:
    """True when 0.4.0 hashed the whole file and this sensor only a part of it.

    The two hashes cannot be compared, so the new one is a baseline.
    """
    return bool(new.get("selected")) and not old.get("selected") and not old.get("unparsed")
