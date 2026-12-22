"""Turn socket evidence and request claims into one origin with a confidence.

Kernel facts decide the origin. A header is a claim: it is stored as one and
never raises the confidence. Two processes that both fit are both listed; the
sensor does not pick one.
"""
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
from pathlib import Path

from . import procfs

MAX_CANDIDATES = 4
SEND_SLACK_S = 1.0  # the body can finish sending just before the request starts
_TRACE = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
_CLAIMS = {
    "x-photophore-agent": "agent", "x-photophore-session": "session",
    "x-photophore-run": "run", "x-photophore-parent": "parent_agent",
    "x-photophore-schedule": "schedule", "user-agent": "user_agent",
}


def pseudonym_key(state_dir: Path) -> bytes:
    """A key that never leaves this host. Origin keys are stable but opaque."""
    path = Path(state_dir) / "origin.key"
    try:
        return bytes.fromhex(path.read_text().strip())
    except (OSError, ValueError):
        pass
    Path(state_dir).mkdir(parents=True, exist_ok=True)
    value = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(value.hex())
    return value


def claims(headers) -> dict | None:
    """The allowlisted request headers. Every other header is dropped here."""
    out = dict.fromkeys(("agent", "session", "run", "parent_agent", "schedule",
                         "trace_id", "span_id", "user_agent", "api_key_id"), "")
    for name, value in (headers or {}).items() if isinstance(headers, dict) else ():
        field = _CLAIMS.get(str(name).lower())
        if field:
            out[field] = procfs.clean(value, 128)
        elif str(name).lower() == "traceparent":
            match = _TRACE.match(str(value))
            if match:
                out["trace_id"], out["span_id"] = match.groups()
    return out if any(out.values()) else None


def _ip(value: str):
    try:
        ip = ipaddress.ip_address(str(value).strip("[]").split("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


class Resolver:
    def __init__(self, host: str, key: bytes, proc_root: Path = Path("/proc"), hash_paths=False,
                 last_sent=procfs.last_sent):
        self.last_sent = last_sent
        self.pid = os.getpid()
        self.host, self.key, self.proc_root, self.hash_paths = host, key, Path(proc_root), hash_paths

    def _hmac(self, *parts) -> str:
        text = "\x1f".join(str(p) for p in parts).encode()
        return "hmac-sha256:" + hmac.new(self.key, text, hashlib.sha256).hexdigest()

    def _hidden(self, process: dict) -> dict:
        if not self.hash_paths:
            return process
        out = dict(process)
        for field in ("exe", "cwd"):
            out[field] = self._hmac("path", out[field])
        out["argv"] = []
        out["parent_chain"] = [dict(p, exe=self._hmac("path", p["exe"])) for p in out["parent_chain"]]
        return out

    def blank(self, claimed=None, skipped=()) -> dict:
        return {"schema": 1, "key": None, "kind": "unknown", "method": "none",
                "confidence": "unattributed", "candidate_count": 0, "process": None,
                "socket": None, "remote": None, "claimed": claimed, "automation": None,
                "not_checked": sorted(set(skipped))[:16]}

    def resolve(self, service, remote_ip: str = "", headers=None, busy=frozenset(),
                age: float = 0.0) -> dict:
        """The origin of a request the service is handling right now.

        `busy` holds the (address, port) of sockets that other requests in
        flight already hold. HTTP/1.1 carries one request at a time, so such a
        socket cannot be the source of this one. `age` is how many seconds ago
        the request started: a socket that sent nothing since then is only
        listening, such as a dashboard on the event stream.
        """
        claimed = claims(headers)
        agent = (claimed or {}).get("agent", "")
        source = _ip(remote_ip)
        try:
            local, remote = procfs.connections(self.proc_root, service.port)
        except OSError:
            return self.blank(claimed, ["proc_net"])
        local = [c for c in local if (c.src_addr, c.src_port) not in busy]
        if source is not None:
            local = [c for c in local if _ip(c.src_addr) == source]
            remote = [c for c in remote if _ip(c.src_addr) == source]
        if local:
            found = procfs.owners(self.proc_root, {c.inode for c in local})
            # This sensor's own event stream is a client of the service too.
            local = [c for c in local if found.get(c.inode) != self.pid]
        idle_unknown = False
        if len({found.get(c.inode, c.inode) for c in local}) > 1:
            try:
                sent = self.last_sent(service.port)
                window = (max(0.0, age) + SEND_SLACK_S) * 1000
                local = [c for c in local if sent.get(c.inode, 0) <= window]
            except OSError:
                idle_unknown = True
        if local:
            return self._local(service, local, found, claimed, agent, idle_unknown)
        if source is None:
            return self.blank(claimed, ["runtime_client_address", "short_lived_connection"])
        if source.is_loopback:
            # A row with no visible client: another network namespace, or gone.
            return self.blank(claimed, ["container_netns" if remote else "short_lived_connection"])
        out = self.blank(claimed)
        out.update(kind="remote", remote={"addr": str(source), "port": 0},
                   key=self._hmac(self.host, service.id, "remote", source, agent),
                   candidate_count=min(16, len(remote)))
        if remote:
            out.update(method="socket_window", confidence="strong")
            if len(remote) == 1:
                out["remote"]["port"] = remote[0].src_port
        else:
            # The runtime can take this address from a proxy header, so without
            # a matching socket it is only what the runtime said.
            out.update(method="runtime_field", confidence="probable", not_checked=["remote_socket"])
        return out

    def _local(self, service, conns, found, claimed, agent, idle_unknown) -> dict:
        pids = sorted({found[c.inode] for c in conns if c.inode in found})
        skipped = ["runtime_client_port"]
        if idle_unknown:
            skipped.append("socket_activity")
        hidden = sum(c.inode not in found for c in conns)
        if hidden:
            skipped.append("proc_permission_denied")
        if not pids:
            return self.blank(claimed, skipped)
        out = self.blank(claimed)
        count = len(pids) + (1 if hidden else 0)
        if count > 1:
            # Gateways hold idle connections, so more than one process often
            # fits. Name them all and claim none.
            rows = []
            for pid in pids[:MAX_CANDIDATES]:
                process, _auto, _skip = procfs.describe(self.proc_root, pid)
                if process:
                    rows.append({k: process[k] for k in ("pid", "comm", "systemd_unit")})
            out.update(kind="process", method="socket_window", confidence="probable",
                       candidate_count=min(16, count), candidates=rows, not_checked=sorted(skipped))
            return out
        process, automation, extra = procfs.describe(self.proc_root, pids[0])
        if process is None:
            return self.blank(claimed, skipped + extra)
        if automation["class"] == "unknown" and agent:
            automation["class"] = "agent"
        unit = automation["unit"]
        if unit.endswith(".scope"):
            unit = ""  # a scope name carries a number that changes per run
        program = process["exe"] if process["exe"] != "?" else process["comm"]
        script = next((a for a in process["argv"][1:] if not a.startswith("-")), "") \
            if re.match(r"^(python|node|bash|sh|ruby|perl|bun|deno)", os.path.basename(program)) else ""
        container = (process["container"] or {}).get("name", "")
        mine = [c for c in conns if found.get(c.inode) == pids[0]]
        out.update(
            kind="process", method="socket_window", confidence="strong", candidate_count=1,
            process=self._hidden(process), automation=automation,
            key=self._hmac(self.host, service.id, program, script, unit, container, agent),
            not_checked=sorted(set(skipped + extra))[:16])
        if len(mine) == 1:
            c = mine[0]
            out["method"] = "socket_inode"
            out["socket"] = {"protocol": "tcp", "src_addr": c.src_addr, "src_port": c.src_port,
                             "dst_addr": c.dst_addr, "dst_port": c.dst_port}
        return out


def label(origin: dict) -> str:
    """A short generated name for a summary line."""
    if origin.get("candidates"):
        names = ", ".join(sorted({c["systemd_unit"] or c["comm"] for c in origin["candidates"]}))
        return f"one of {origin['candidate_count']} processes ({names[:120]})"
    process = origin.get("process")
    if process:
        unit = process["systemd_unit"]
        name = unit if unit.endswith(".service") else process["comm"]
        return f"{name} (pid {process['pid']})"
    if origin.get("remote"):
        return origin["remote"]["addr"]
    return "unknown origin"
