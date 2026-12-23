"""systemd units that start an agent, or that a user can write without root.

A timer is the usual way to come back after a session ends. The sensor reads
the unit files, not systemctl: the files need no D-Bus access and also show a
unit that is not loaded yet.

What is watched, and why the rest is not:

- `user`: every service, timer, path and socket in a home's unit folders. Any
  program of that user can add one, and few programs do.
- `admin`: units in /etc and /usr/local that start an agent.
- `package`: units in /usr/lib that start an agent. Package updates write here.
- `transient`: units made with systemd-run: timers, and services that start an
  agent. Desktops make hundreds of the others.

Only hashes, the unit name and the path of the program leave this module. An
argument or an Environment line can hold a secret and stays here.
"""
import hashlib
import os
import re
import shlex
import stat as statmod
from pathlib import Path

USER_DIRS = (".config/systemd/user", ".config/systemd/user.control", ".local/share/systemd/user")
SYSTEM_DIRS = (
    ("admin", "etc/systemd/system"), ("admin", "etc/systemd/user"),
    ("admin", "usr/local/lib/systemd/system"), ("admin", "usr/local/lib/systemd/user"),
    ("package", "usr/lib/systemd/system"), ("package", "usr/lib/systemd/user"),
    ("transient", "run/systemd/transient"), ("transient", "run/user/*/systemd/transient"),
)
SUFFIXES = (".service", ".timer", ".path", ".socket")
MAX_UNIT_BYTES = 256 * 1024
MAX_SCRIPT_BYTES = 64 * 1024
MAX_UNITS = 1000
# A link into one of these is an alias of a unit that is read there. A link to
# any other place, such as a project's own systemd/ folder, is the unit itself.
_UNIT_HOMES = ("/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/", "/usr/local/lib/systemd/", "/run/systemd/",
               "/.config/systemd/user", "/.local/share/systemd/user")

COMMANDS = {
    "claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "cursor-agent": "Cursor",
    "opencode": "OpenCode", "openclaw": "OpenClaw", "qwen": "Qwen Code", "kiro-cli": "Kiro",
    "copilot": "Copilot", "windsurf": "Windsurf",
}
# Common words and names: they count only as the program itself. "/home/pi" is
# a home folder and not an agent.
SHORT_COMMANDS = {"pi": "Pi", "goose": "Goose", "goosed": "Goose", "crush": "Crush", "droid": "Factory"}
_EXEC = re.compile(r"^\s*Exec\w+\s*=\s*(.+)$", re.M)
_WORD = re.compile(r"(?<![\w.-])(" + "|".join(map(re.escape, COMMANDS)) + r")(?![\w./-])")


def _read(path: Path, limit: int, home: Path | None = None) -> bytes | None:
    """A regular file, or None. As in `agentcfg`: root does not read another
    owner's private file because a link in a home leads to it."""
    try:
        if not path.is_file():  # opening a device can have an effect
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as handle:
        stat = os.fstat(fd)
        if not statmod.S_ISREG(stat.st_mode) or stat.st_size > limit:
            return None
        if home is not None and stat.st_uid != home.stat().st_uid and not stat.st_mode & statmod.S_IROTH:
            return None
        return handle.read()


def _tokens(line: str) -> list[str]:
    try:
        return shlex.split(line)
    except ValueError:
        return line.split()


def started_agent(text: str, home: Path | None) -> tuple[str, str, str]:
    """(agent, "command" or "script" or "", program) of a unit's text."""
    program = ""
    scripts: list[str] = []
    for line in _EXEC.findall(re.sub(r"\\\n", " ", text)):
        tokens = _tokens(line.lstrip("-@:+!|"))
        if home is not None:
            tokens = [t.replace("%h", str(home)) for t in tokens]
        if not tokens:
            continue
        program = program or tokens[0]
        command = tokens[0]
        if os.path.basename(command) == "env":
            command = next((t for t in tokens[1:] if not t.startswith("-") and "=" not in t), "")
        if agent := SHORT_COMMANDS.get(os.path.basename(command)):
            return agent, "command", program
        for token in tokens:
            match = COMMANDS.get(os.path.basename(token)) or \
                (COMMANDS[m.group(1)] if " " in token and (m := _WORD.search(token)) else None)
            if match:
                return match, "command", program
        scripts.extend(t for t in tokens[:4] if t.startswith("/"))
    for name in scripts[:6]:
        raw = _read(Path(name), MAX_SCRIPT_BYTES, home)
        if raw is None or b"\0" in raw:
            continue
        body = "\n".join(line for line in raw.decode("utf-8", "replace").splitlines()
                         if not line.lstrip().startswith(("#", "//")))
        if match := _WORD.search(body):
            return COMMANDS[match.group(1)], "script", program
    return "", "", program


def _files(folder: Path) -> list[Path]:
    """Unit files and their drop-ins. A link is kept only when it leads to a unit elsewhere."""
    found = []
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name)
    except OSError:
        return []
    for entry in entries:
        path = Path(entry.path)
        if entry.name.endswith(SUFFIXES):
            real = os.path.realpath(path)
            if entry.is_symlink() and (real == "/dev/null" or any(h in real for h in _UNIT_HOMES)):
                continue  # masked, or an alias of a unit that is read in its own folder
            found.append(path)
        elif entry.name.endswith(tuple(f"{s}.d" for s in SUFFIXES)) and entry.is_dir():
            found.extend(sorted(path.glob("*.conf")))
    return found


def _enabled(folder: Path) -> set[str]:
    names: set[str] = set()
    for pattern in ("*.wants/*", "*.requires/*"):
        try:
            names.update(p.name for p in folder.glob(pattern))
        except OSError:
            continue
    return names


def scan(homes: list[Path], root: Path = Path("/")) -> tuple[dict[str, dict], list[str], bool]:
    """({path: record}, watched folders, capped). Reads files only."""
    places = [("user", home / name, home) for home in homes for name in USER_DIRS]
    for scope, pattern in SYSTEM_DIRS:
        places.extend((scope, folder, None) for folder in sorted(root.glob(pattern)))
    places = [(scope, folder, home) for scope, folder, home in places if folder.is_dir()]
    enabled: dict[bool, set[str]] = {True: set(), False: set()}  # by "is a user folder"
    for scope, folder, _ in places:
        enabled[scope == "user"] |= _enabled(folder)

    found: dict[str, dict] = {}
    for scope, folder, home in places:
        for path in _files(folder):
            raw = _read(path, MAX_UNIT_BYTES, home)
            if raw is None:
                continue
            agent, via, program = started_agent(raw.decode("utf-8", "replace"), home)
            wanted = scope == "user" or agent or (scope == "transient" and path.suffix == ".timer")
            if not wanted:
                continue
            if len(found) >= MAX_UNITS:
                return found, [str(f) for _, f, _ in places], True
            unit = path.parent.name.removesuffix(".d") if path.suffix == ".conf" else path.name
            found[str(path)[:256]] = {
                "sha256": hashlib.sha256(raw).hexdigest(), "scope": scope, "unit": unit[:128],
                "agent": agent, "via": via, "program": program[:200] if program.startswith("/") else "",
                "enabled": unit in enabled[scope == "user"],
            }
    return found, [str(f) for _, f, _ in places], False


def diff(old: dict, new: dict) -> list[tuple[str, str, dict]]:
    """[(change, path, record)]: added, changed, enabled, disabled or removed."""
    out = []
    for path in sorted(set(old) | set(new)):
        before, after = old.get(path), new.get(path)
        if before is None:
            out.append(("added", path, after))
        elif after is None:
            # Still there, but it does not start an agent any more: no finding.
            if not os.path.lexists(path):
                out.append(("removed", path, before))
        elif before.get("sha256") != after["sha256"]:
            out.append(("changed", path, after))
        elif bool(before.get("enabled")) != after["enabled"]:
            out.append(("enabled" if after["enabled"] else "disabled", path, after))
    return out


def severity(change: str, record: dict) -> str | None:
    """None: no finding.

    `medium` needs a unit that a person did not expect to change: one in a
    user's folder, or one that starts an agent. A package update is `low`, and
    a unit that went away starts nothing.
    """
    scope = record.get("scope")
    if scope == "package":
        return "low" if change in ("added", "changed") else None
    if scope == "transient":
        if change != "added":
            return None
        return "medium" if str(record.get("unit", "")).endswith(".timer") else "low"
    return "medium" if change in ("added", "changed") else "low"
