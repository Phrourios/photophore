"""Listening TCP sockets from procfs, with the owning PID when the kernel
lets us read it (the sensor runs as root). Read only."""
import ipaddress
import socket
import struct
from dataclasses import dataclass, replace
from pathlib import Path

LISTEN_STATE = "0A"


@dataclass(frozen=True)
class Listener:
    protocol: str
    address: str
    port: int
    inode: str
    pid: int | None = None
    process: str = ""

    def wildcard(self) -> bool:
        return ipaddress.ip_address(self.address).is_unspecified


def _ipv4(hex_text: str) -> str:
    return socket.inet_ntoa(struct.pack("<I", int(hex_text, 16)))


def _ipv6(hex_text: str) -> str:
    raw = bytes.fromhex(hex_text)
    # The kernel prints four 32-bit words, each in host byte order.
    packed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, packed)


def parse_tcp(text: str, protocol: str = "tcp") -> list[Listener]:
    """Parse /proc/net/tcp or tcp6. Keep listening sockets only."""
    out = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10 or fields[3] != LISTEN_STATE:
            continue
        addr_hex, port_hex = fields[1].rsplit(":", 1)
        address = _ipv6(addr_hex) if protocol == "tcp6" else _ipv4(addr_hex)
        out.append(Listener(protocol, address, int(port_hex, 16), fields[9]))
    return out


def socket_owners(proc_root: Path = Path("/proc")) -> dict[str, tuple[int, str]]:
    """Map socket inode to (pid, command name) from /proc/<pid>/fd.

    One inode can be shared by threads of one process; the lowest PID wins,
    which keeps the output stable.
    """
    owners: dict[str, tuple[int, str]] = {}
    try:
        pids = sorted((p for p in proc_root.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    except OSError:
        return owners
    for pid_dir in pids:
        fd_dir = pid_dir / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            continue
        try:
            comm = (pid_dir / "comm").read_text().strip()[:64]
        except OSError:
            comm = ""
        for fd in fds:
            try:
                target = fd.readlink()
            except OSError:
                continue
            text = str(target)
            if text.startswith("socket:[") and text.endswith("]"):
                inode = text[len("socket:["):-1]
                owners.setdefault(inode, (int(pid_dir.name), comm))
    return owners


def listeners(proc_root: Path = Path("/proc")) -> list[Listener]:
    found: list[Listener] = []
    for name, protocol in (("tcp", "tcp"), ("tcp6", "tcp6")):
        try:
            text = (proc_root / "net" / name).read_text()
        except OSError:
            continue
        found.extend(parse_tcp(text, protocol))
    owners = socket_owners(proc_root)
    detailed = []
    for item in found:
        owner = owners.get(item.inode)
        detailed.append(replace(item, pid=owner[0], process=owner[1]) if owner else item)
    return sorted(detailed, key=lambda lis: (lis.port, lis.protocol, lis.address))
