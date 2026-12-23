"""Which program wrote an agent file: fanotify, opt-in, and "unknown" without it.

The kernel names the process of each write when the sensor holds CAP_SYS_ADMIN
(Linux 5.15 or later). The sensor listens on the watched folders only, reads
the executable, the uid and the parents from /proc while the process lives, and
keeps them until the next pass.

What a record proves: a process with this executable closed or renamed the file.
What it does not prove: that the program acted for its user. A person can copy
any binary to a path with a known name, and an injected prompt can make a real
agent write. So a name can lower a finding only for a change that gives nothing
new. See `agentwatch`.

Arguments are never recorded. They can hold secrets.
"""
import ctypes
import errno
import os
import re
import signal
import struct
import threading
import time
from pathlib import Path

FAN_INIT = 0x1 | 0x2 | 0x80 | 0x400 | 0x800  # CLOEXEC, NONBLOCK, PIDFD, DIR_FID, NAME
FAN_OVERFLOW = 0x4000
# CLOSE_WRITE, MOVED_FROM, MOVED_TO, CREATE, DELETE, for the children of a folder.
FAN_EVENTS = 0x8 | 0x40 | 0x80 | 0x100 | 0x200 | 0x08000000
FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_ONLYDIR = 0x1, 0x2, 0x8
INFO_DFID_NAME, INFO_PIDFD = 2, 4
AT_FDCWD, AT_HANDLE_FID = -100, 0x200
METADATA = struct.Struct("=IBBHQii")
MAX_PATHS = 4000
MAX_WRITERS = 8  # for one path between two passes
MAX_PARENTS = 8

# The executable of each agent that ships as its own program.
_NAMES = {"claude": "Claude Code", "codex": "Codex", "opencode": "OpenCode", "goose": "Goose",
          "goosed": "Goose", "cursor": "Cursor", "windsurf": "Windsurf", "zed-editor": "Zed",
          "crush": "Crush", "droid": "Factory", "kiro-cli": "Kiro"}
_FOLDERS = (("/claude/versions/", "Claude Code"), ("/cursor-agent/versions/", "Cursor"),
            ("/share/code/", "VS Code"), ("/visual-studio-code/", "VS Code"))
# Agents that run inside node, bun or python. The script path comes from the
# arguments, which the process itself can rewrite.
_RUNTIMES = re.compile(r"^(node|bun|deno|python[\d.]*)$")
_SCRIPTS = (("/@google/gemini-cli/", "Gemini CLI"), ("/@anthropic-ai/claude-code/", "Claude Code"),
            ("/@openai/codex/", "Codex"), ("/pi-coding-agent/", "Pi"), ("/@github/copilot/", "Copilot"),
            ("/@qwen-code/qwen-code/", "Qwen Code"), ("/openclaw/", "OpenClaw"))
_TEMPORARY = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:")


def agent_of(exe: str, script: str = "") -> tuple[str, str]:
    """(agent, "executable" or "script" or ""). The process name is not used: it can lie."""
    path = exe.removesuffix(" (deleted)")
    for part, agent in _FOLDERS:
        if part in path:
            return agent, "executable"
    name = os.path.basename(path)
    if name in _NAMES:
        return _NAMES[name], "executable"
    if script and _RUNTIMES.match(name):
        for part, agent in _SCRIPTS:
            if part in script:
                return agent, "script"
    return "", ""


def _process(proc_root: Path, pid: int) -> dict | None:
    base = proc_root / str(pid)
    try:
        exe = os.readlink(base / "exe")
        status = (base / "status").read_text()
    except (OSError, ValueError):
        return None
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    script = ""
    if _RUNTIMES.match(os.path.basename(exe)):
        try:
            argv = (base / "cmdline").read_bytes()[:4096].split(b"\0")[1:6]
            script = next((a.decode("utf-8", "replace") for a in argv if a.startswith(b"/")), "")
        except OSError:
            pass
        script = os.path.realpath(script) if script else ""
    agent, via = agent_of(exe, script)
    try:
        # Files are created with the filesystem uid, the fourth value.
        uid, ppid = int(fields["Uid"].split()[3]), int(fields["PPid"])
        owner = (base / "exe").stat().st_uid
    except (OSError, KeyError, IndexError, ValueError):
        return None
    return {"exe": exe[:256], "uid": uid, "ppid": ppid, "agent": agent, "agent_via": via, "exe_owner": owner}


def describe(pid: int, proc_root: Path = Path("/proc")) -> dict | None:
    """The process and its parents, or None when it is gone."""
    first = _process(proc_root, pid)
    if first is None:
        return None
    parents: list[dict] = []
    ppid = first["ppid"]
    while ppid > 1 and len(parents) < MAX_PARENTS:
        parent = _process(proc_root, ppid)
        if parent is None:
            break
        parents.append({"exe": parent["exe"], "agent": parent["agent"]})
        ppid = parent["ppid"]
    return {**{k: v for k, v in first.items() if k != "ppid"}, "parents": parents,
            "started_by": next((p["agent"] for p in parents if p["agent"]), "")}


def is_agent_itself(record: dict, owner: int) -> bool:
    """The agent's own program, run by the owner of the file, from a normal place."""
    exe = record.get("exe", "")
    return (record.get("agent_via") == "executable" and record.get("uid") == owner
            and record.get("exe_owner") in (0, owner) and not exe.startswith(_TEMPORARY)
            and not exe.endswith(" (deleted)"))


def _identity(path: str) -> tuple | None:
    try:
        stat = os.lstat(path)
    except OSError:
        return None
    return stat.st_dev, stat.st_ino, stat.st_ctime_ns


class Recorder:
    """Keeps the writers of each path. The kernel part is in `Fanotify`."""

    source = "off"
    error = ""

    def __init__(self, proc_root: Path = Path("/proc")):
        self.proc_root = Path(proc_root)
        self.lock = threading.Lock()
        self.dirs: dict[str, set[str] | None] = {}
        self.seen: dict[str, list[dict]] = {}
        self.lost_at = 0.0

    def wants(self, folder: str, name: str) -> bool:
        with self.lock:
            names = self.dirs.get(folder, set())
        return names is None or name in names

    def note(self, folder: str, name: str, record: dict | None) -> None:
        path = os.path.join(folder, name)
        entry = {"at": time.time(), "file": _identity(path), "process": record}
        with self.lock:
            if path not in self.seen and len(self.seen) >= MAX_PATHS:
                self.lost_at = entry["at"]
                return
            entries = self.seen.setdefault(path, [])
            if len(entries) >= MAX_WRITERS:
                # Keep the newest, and one mark that says others were here.
                entries[:2] = [{**entries[1], "process": None}]
            entries.append(entry)

    def lost(self) -> None:
        """The kernel dropped events: what was recorded can miss a writer."""
        with self.lock:
            self.seen.clear()
            self.lost_at = time.time()

    def writers(self, path: str) -> tuple[list[dict], str]:
        """(processes, reason). An empty list and a reason when it is unknown."""
        if self.source == "off":
            return [], self.error or "off"
        places = {os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)),
                  os.path.realpath(path)}
        entries: list[dict] = []
        with self.lock:
            for place in places:
                entries.extend(self.seen.get(place, []))
            lost = bool(self.lost_at)
        if lost:  # what is left can miss a writer
            return [], "events were lost"
        if not entries:
            return [], "no event for this file"
        entries.sort(key=lambda e: e["at"])
        if entries[-1]["file"] not in {_identity(place) for place in places}:
            return [], "the file changed again without an event"
        if any(e["process"] is None for e in entries):
            return [], "a process ended before the sensor could read it"
        return [e["process"] for e in entries], ""

    def forget(self, before: float) -> None:
        """Drop what the pass that began at `before` has reported."""
        with self.lock:
            for path in list(self.seen):
                self.seen[path] = [e for e in self.seen[path] if e["at"] >= before]
                if not self.seen[path]:
                    del self.seen[path]
            if self.lost_at < before:
                self.lost_at = 0.0

    def watch(self, dirs: dict[str, set[str] | None]) -> None:
        """Listen on these folders from now on."""


class _FileHandle(ctypes.Structure):
    _fields_ = [("bytes", ctypes.c_uint), ("type", ctypes.c_int), ("data", ctypes.c_ubyte * 128)]


class Fanotify(Recorder):
    """The kernel part. Raises OSError when it is not allowed or not supported."""

    source = "fanotify"

    def __init__(self, proc_root: Path = Path("/proc")):
        super().__init__(proc_root)
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = (ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int,
                                            ctypes.c_char_p)
        self.handles: dict[bytes, str] = {}
        self.marked: dict[str, bytes] = {}
        self.unmarked = 0
        fd = self.libc.fanotify_init(FAN_INIT, os.O_RDONLY)
        if fd < 0:
            code = ctypes.get_errno()
            raise OSError(code, f"fanotify_init: {os.strerror(code)}")
        self.fd = fd
        # Without CAP_SYS_ADMIN the kernel also opens a group, but hides the PID.
        if not _has_sys_admin():
            os.close(fd)
            raise OSError(errno.EPERM, "fanotify needs CAP_SYS_ADMIN")

    def _handle(self, path: str) -> bytes | None:
        for flags in (AT_HANDLE_FID, 0):
            handle, mount = _FileHandle(bytes=128), ctypes.c_int()
            if self.libc.name_to_handle_at(AT_FDCWD, os.fsencode(path), ctypes.byref(handle),
                                           ctypes.byref(mount), flags | 0x400) == 0:  # AT_SYMLINK_FOLLOW
                return struct.pack("=Ii", handle.bytes, handle.type) + bytes(handle.data[:handle.bytes])
        return None

    def watch(self, dirs: dict[str, set[str] | None]) -> None:
        wanted: dict[str, set[str] | None] = {}
        for folder, names in dirs.items():
            real = os.path.realpath(folder)
            if not os.path.isdir(real):
                continue
            if names is None or wanted.get(real, set()) is None:
                wanted[real] = None
            else:
                wanted[real] = (wanted.get(real) or set()) | names
        failed = 0
        for folder in [f for f in self.marked if f not in wanted]:
            self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE | FAN_MARK_ONLYDIR, FAN_EVENTS, AT_FDCWD,
                                    os.fsencode(folder))
            self.handles.pop(self.marked.pop(folder), None)
        with self.lock:
            self.dirs = wanted
        for folder in wanted:
            handle = self._handle(folder)
            if handle is None:
                failed += 1
                continue
            if self.marked.get(folder) == handle:
                continue
            # The map comes first: an event can arrive before this call returns.
            self.handles[handle] = folder
            if self.libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR, FAN_EVENTS, AT_FDCWD,
                                       os.fsencode(folder)) != 0:
                self.handles.pop(handle, None)
                failed += 1
                continue
            self.marked[folder] = handle
        self.unmarked = failed

    def start(self) -> None:
        threading.Thread(target=self._loop, name="agent-writer", daemon=True).start()

    def _loop(self) -> None:
        import select
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        while True:
            poller.poll()
            try:
                self.handle(os.read(self.fd, 256 * 1024))
            except BlockingIOError:
                continue
            except OSError as exc:
                self.lost()
                self.source, self.error = "off", f"stopped: {exc.strerror}"
                return

    def handle(self, data: bytes) -> None:
        """Read the events of one buffer. Every pidfd in it is closed here."""
        offset = 0
        known: dict[int, dict | None] = {}
        while offset + METADATA.size <= len(data):
            length, version, _, header, mask, _fd, pid = METADATA.unpack_from(data, offset)
            if version != 3 or length < METADATA.size:
                self.lost()
                return
            place, pidfd = self._infos(data[offset + header:offset + length])
            offset += length
            try:
                if mask & FAN_OVERFLOW:
                    self.lost()
                elif place is not None and self.wants(*place):
                    # An agent saves a file with several events: one look is enough.
                    if pid not in known:
                        known[pid] = describe(pid, self.proc_root) if _alive(pidfd) else None
                        if not _alive(pidfd):  # the PID can belong to another process by now
                            known[pid] = None
                    self.note(*place, known[pid])
            finally:
                if pidfd >= 0:
                    os.close(pidfd)

    def _infos(self, data: bytes) -> tuple[tuple[str, str] | None, int]:
        place, pidfd, offset = None, -1, 0
        while offset + 4 <= len(data):
            kind, _, size = struct.unpack_from("=BBH", data, offset)
            if size < 4:
                break
            body = data[offset + 4:offset + size]
            offset += size
            if kind == INFO_PIDFD:
                pidfd = struct.unpack_from("=i", body)[0]
            elif kind == INFO_DFID_NAME:
                count = struct.unpack_from("=I", body, 8)[0]  # after the 8 bytes of the fsid
                folder = self.handles.get(body[8:16 + count])
                name = body[16 + count:].split(b"\0", 1)[0]
                if folder is not None and name not in (b"", b"."):
                    place = (folder, os.fsdecode(name))
        return place, pidfd


def _alive(pidfd: int) -> bool:
    if pidfd < 0:
        return False
    try:
        signal.pidfd_send_signal(pidfd, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it lives and belongs to another user
    return True


def _has_sys_admin(status: Path = Path("/proc/self/status")) -> bool:
    match = re.search(r"^CapEff:\s*([0-9a-f]+)", status.read_text(), re.M)
    return bool(match and int(match.group(1), 16) >> 21 & 1)


def start(cfg, log=print) -> Recorder:
    """The recorder that the config asks for. A failure leaves "unknown" and a reason."""
    if getattr(cfg, "agent_writer", "off") != "fanotify":
        return Recorder(cfg.proc_root)
    try:
        recorder = Fanotify(cfg.proc_root)
        recorder.start()
        return recorder
    except (OSError, AttributeError, MemoryError) as exc:
        log(f"photophore-host-sensor: agent_writer is off: {exc}")
        recorder = Recorder(cfg.proc_root)
        recorder.error = f"not available: {exc}"[:120]
        return recorder
