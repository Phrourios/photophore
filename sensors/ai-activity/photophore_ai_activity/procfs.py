"""Who holds the other end of a local socket, read from /proc.

Metadata only: addresses, inodes, process names, arguments with secrets
removed, cgroup and parents. Never environment values, open files or memory.
"""
import ipaddress
import os
import re
import socket
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ESTABLISHED = "01"
MAX_PARENTS = 8
MAX_ARGS = 64

SECRET_FLAG = re.compile(r"(api[-_]?key|access[-_]?key|token|secret|passw(or)?d|credential|bearer)", re.I)
_URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s]+@")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_CONTAINER = re.compile(r"(docker|libpod|cri-containerd|crio)[-/]([0-9a-f]{64})")


@dataclass(frozen=True)
class Conn:
    src_addr: str
    src_port: int
    dst_addr: str
    dst_port: int
    inode: str = ""


def clean(value, limit: int) -> str:
    return _CTRL.sub(" ", str(value or ""))[:limit]


def redact_argv(argv) -> tuple[str, ...]:
    """Copy of photophore_host.procs.redact_argv; a test keeps them equal."""
    out = []
    hide_next = False
    for token in argv:
        token = str(token)
        if hide_next:
            out.append("[redacted]")
            hide_next = False
            continue
        name, sep, _value = token.partition("=")
        if sep and SECRET_FLAG.search(name.lstrip("-")):
            out.append(f"{name}=[redacted]")
            continue
        if SECRET_FLAG.search(name) and token.startswith("-"):
            out.append(token)
            hide_next = not sep
            continue
        out.append(_URL_CREDENTIALS.sub(r"\1[redacted]@", token))
    return tuple(out)


# A caller's command line can hold the prompt itself: `ollama run m "why..."`,
# `curl -d '{"messages": ...}'`, `python -c "..."`. So arguments are kept by
# allowlist: flags, paths, model tags, numbers, the values of these flags, and
# one subcommand. Every other argument becomes "[text]".
_VALUE_FLAGS = frozenset((
    "-m", "--model", "--module", "--config", "--port", "--host", "--listen", "--profile", "--agent"))
_FLAG = re.compile(r"^--?[A-Za-z][A-Za-z0-9_-]{0,63}$")
_NUMBER = re.compile(r"^[0-9]{1,12}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
_PATHLIKE = re.compile(r"^(?:~?/|\.{1,2}/)[A-Za-z0-9._/@+=-]{1,255}$|^[A-Za-z0-9_-]+(?:[./:][A-Za-z0-9_-]+)+$")
TEXT = "[text]"


def safe_argv(argv) -> list[str]:
    """argv with secrets removed and free text replaced. Fails closed."""
    out: list[str] = []
    subcommand = False
    flag = ""
    for i, arg in enumerate(redact_argv(argv)):
        name, sep, value = arg.partition("=")
        if i == 0 or arg == "[redacted]":
            keep = arg
        elif _FLAG.match(name) and (sep or name == arg):
            ok = value == "[redacted]" or _NUMBER.match(value) or _PATHLIKE.match(value) \
                or (name in _VALUE_FLAGS and _NAME.match(value))
            keep = f"{name}={value if ok else TEXT}" if sep else arg
        elif _NUMBER.match(arg) or _PATHLIKE.match(arg) or (flag in _VALUE_FLAGS and _NAME.match(arg)):
            keep = arg
        elif not subcommand and not flag and re.match(r"^[a-z][a-z0-9-]{1,19}$", arg):
            keep, subcommand = arg, True
        else:
            keep = TEXT
        flag = arg if _FLAG.match(arg) else ""
        if keep != TEXT or not out or out[-1] != TEXT:  # do not count the words
            out.append(keep[:512])
    return out


def _address(text: str) -> tuple[str, int]:
    host, port = text.rsplit(":", 1)
    if len(host) == 8:
        return socket.inet_ntoa(struct.pack("<I", int(host, 16))), int(port, 16)
    raw = bytes.fromhex(host)
    ip = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
    # A dual-stack listener shows an IPv4 peer as ::ffff:a.b.c.d.
    return str(ip.ipv4_mapped or ip), int(port, 16)


def connections(proc_root: Path, port: int) -> tuple[list[Conn], list[Conn]]:
    """(local, remote) established connections to a service port on this host.

    A local client shows up twice: its own row and the service's row with the
    ends swapped. A client row without that mirror goes to another machine's
    port. A service row without a client row comes from another machine or from
    another network namespace. Raises OSError when neither table is readable.
    """
    client: dict[tuple, Conn] = {}
    served: set[tuple] = set()
    read = 0
    for name in ("tcp", "tcp6"):
        try:
            text = (Path(proc_root) / "net" / name).read_text()
        except OSError:
            continue
        read += 1
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[3] != ESTABLISHED:
                continue
            (a, ap), (b, bp) = _address(fields[1]), _address(fields[2])
            if bp == port:
                client[(a, ap, b, bp)] = Conn(a, ap, b, bp, fields[9])
            if ap == port:
                served.add((b, bp, a, ap))
    if not read:
        raise OSError("no readable tcp table")
    local = [conn for key, conn in sorted(client.items()) if key in served]
    remote = [Conn(*key) for key in sorted(served) if key not in client]
    return local, remote


def last_sent(port: int, timeout: float = 1.0) -> dict[str, int]:
    """Socket inode to milliseconds since it last sent data, for the client
    side of connections to `port`. Read from the kernel over sock_diag, which
    needs no privilege. Raises OSError when the kernel does not answer.
    """
    out: dict[str, int] = {}
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 4) as sock:  # NETLINK_SOCK_DIAG
        sock.settimeout(timeout)
        sock.bind((0, 0))
        for family in (socket.AF_INET, socket.AF_INET6):
            # inet_diag_req_v2 for established TCP sockets, with tcp_info.
            body = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 1 << 1, 0, 1 << 1) + bytes(48)
            sock.send(struct.pack("=IHHII", 16 + len(body), 20, 0x301, 1, 0) + body)
            done = False
            while not done:
                data = sock.recv(1 << 18)
                offset = 0
                while offset + 16 <= len(data):
                    length, kind = struct.unpack_from("=IH", data, offset)
                    if kind == 3:  # NLMSG_DONE
                        done = True
                        break
                    if kind == 2 or length < 16:  # NLMSG_ERROR
                        raise OSError("sock_diag refused")
                    _diag(data[offset + 16:offset + length], port, out)
                    offset += (length + 3) & ~3
    return out


def _diag(msg: bytes, port: int, out: dict[str, int]) -> None:
    if len(msg) < 72 or struct.unpack_from("!H", msg, 6)[0] != port:
        return
    inode = struct.unpack_from("=I", msg, 68)[0]
    offset = 72
    while offset + 4 <= len(msg):
        length, kind = struct.unpack_from("=HH", msg, offset)
        if length < 4:
            return
        if kind == 2 and length >= 4 + 48:  # INET_DIAG_INFO: tcpi_last_data_sent
            out[str(inode)] = struct.unpack_from("=I", msg, offset + 4 + 44)[0]
        offset += (length + 3) & ~3


def owners(proc_root: Path, inodes: set[str]) -> dict[str, int]:
    """Socket inode to PID. A process we may not read is simply absent."""
    found: dict[str, int] = {}
    if not inodes:
        return found
    want = {f"socket:[{inode}]": inode for inode in inodes}
    try:
        pids = sorted(int(p.name) for p in Path(proc_root).iterdir() if p.name.isdigit())
    except OSError:
        return found
    for pid in pids:
        try:
            for fd in os.scandir(Path(proc_root) / str(pid) / "fd"):
                inode = want.get(os.readlink(fd.path))
                if inode:
                    found.setdefault(inode, pid)
        except OSError:
            continue
        if len(found) == len(want):
            break
    return found


def _stat(proc_root: Path, pid: int) -> dict | None:
    try:
        text = (Path(proc_root) / str(pid) / "stat").read_text()
        # comm may hold spaces and brackets; it ends at the last ")".
        comm = text[text.index("(") + 1:text.rindex(")")]
        rest = text[text.rindex(")") + 2:].split()
        return {"comm": comm, "ppid": int(rest[1]), "tty": int(rest[4]), "ticks": int(rest[19])}
    except (OSError, ValueError, IndexError):
        return None


def _boot_time(proc_root: Path) -> int:
    try:
        for line in (Path(proc_root) / "stat").read_text().splitlines():
            if line.startswith("btime "):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return 0


def _started(proc_root: Path, ticks: int) -> str:
    hz = os.sysconf("SC_CLK_TCK")
    return datetime.fromtimestamp(_boot_time(proc_root) + ticks // hz, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _link(proc_root: Path, pid: int, name: str) -> str:
    try:
        return clean(os.readlink(Path(proc_root) / str(pid) / name), 512)
    except OSError:
        return ""


def unit_of(cgroup: str) -> str:
    """The innermost systemd service or scope in a cgroup path."""
    for part in reversed(cgroup.split("/")):
        if part.endswith((".service", ".scope")) and not part.startswith("user@"):
            return part[:128]
    return ""


def describe(proc_root: Path, pid: int) -> tuple[dict | None, dict, list[str]]:
    """(process, automation, not_checked) for one PID."""
    stat = _stat(proc_root, pid)
    if stat is None:
        return None, {"class": "unknown", "scheduler": "", "unit": "", "schedule_key": ""}, ["process_exited"]
    skipped: list[str] = []
    base = Path(proc_root) / str(pid)
    exe = _link(proc_root, pid, "exe")
    if not exe:
        skipped.append("proc_permission_denied")
    try:
        argv = [clean(a.decode("utf-8", "replace"), 512)
                for a in (base / "cmdline").read_bytes().split(b"\0") if a][:MAX_ARGS]
    except OSError:
        argv = []
    try:
        lines = (base / "cgroup").read_text().splitlines()
        cgroup = clean((lines[-1] if lines else "").split(":", 2)[-1], 512)
    except OSError:
        cgroup = ""
    try:
        uid = base.stat().st_uid
    except OSError:
        uid = 0
        skipped.append("uid")
    parents: list[dict] = []
    names: list[str] = []
    seen, ppid = {pid}, stat["ppid"]
    while ppid > 0 and ppid not in seen:
        if len(parents) == MAX_PARENTS:
            skipped.append("parent_chain_clipped")
            break
        seen.add(ppid)
        parent = _stat(proc_root, ppid)
        if parent is None:
            skipped.append("parent_chain")
            break
        names.append(parent["comm"])
        parents.append({"pid": ppid, "started_at": _started(proc_root, parent["ticks"]),
                        "comm": clean(parent["comm"], 64) or "?",
                        "exe": _link(proc_root, ppid, "exe") or "?"})
        ppid = parent["ppid"]
    unit = unit_of(cgroup)
    match = _CONTAINER.search(cgroup)
    container = None
    if match:
        container = {"name": match.group(2)[:12], "runtime": match.group(1), "image_digest": ""}
        skipped.append("container_labels")
    process = {
        "pid": pid, "started_at": _started(proc_root, stat["ticks"]), "uid": uid,
        "comm": clean(stat["comm"], 64) or "?", "exe": exe or "?",
        "argv": safe_argv(argv), "cwd": _link(proc_root, pid, "cwd"),
        "parent_chain": parents, "cgroup": cgroup, "systemd_unit": unit, "container": container,
    }
    cron = next((n for n in names if n in ("cron", "crond", "atd", "anacron")), "")
    if cron:
        kind = {"class": "scheduled", "scheduler": cron, "unit": unit, "schedule_key": ""}
    elif stat["tty"]:
        kind = {"class": "interactive", "scheduler": "", "unit": unit, "schedule_key": ""}
    elif unit.endswith(".service"):
        # A timer starts a .service too. Reading the timer list needs D-Bus,
        # which this sensor does not have, so it says so.
        kind = {"class": "service", "scheduler": "", "unit": unit, "schedule_key": ""}
        skipped.append("systemd_timer")
    else:
        kind = {"class": "unknown", "scheduler": "", "unit": unit, "schedule_key": ""}
    return process, kind, skipped
