"""Sessions, canaries and events for the honeypot.

A session is one source address inside a time window. Each session gets a
canary string that goes into every reply, so the string can be traced if
the endpoint is resold or its output is reposted.

Event rules (docs/PLATFORM.md): summary and target hold only text the
sensor writes. Text an attacker sent goes only in data fields named raw_*,
capped, and a session stops storing raw text past its byte cap.
"""
import hashlib
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

RAW_CAP = 4000  # the ingest app rejects raw_* fields over 4096 characters

# Paths a client uses to look around. They count toward the session, but
# raise no event of their own.
ENUM_PATHS = {"/", "/api/version", "/api/tags", "/api/ps", "/v1/models", "/api/v0/models", "/api/show"}
SUSPICIOUS = ("..", "%2e", "%2f", "/etc/", "/proc/", "\\", "cmd=", "exec", "/.env", "/.git", "passwd", "shadow")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def raw(text, session: "Session", cap: int) -> str:
    """Cap attacker text and charge it to the session's raw byte budget."""
    if text is None:
        return ""
    text = str(text)[:RAW_CAP]
    room = cap - session.raw_bytes
    if room <= 0:
        session.raw_truncated = True
        return ""
    if len(text.encode()) > room:
        text = text.encode()[:room].decode(errors="ignore")
        session.raw_truncated = True
    session.raw_bytes += len(text.encode())
    return text


@dataclass
class Session:
    source: str
    started: float
    last: float
    canary: str
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    requests: int = 0
    by_route: dict = field(default_factory=dict)
    prompts: int = 0
    pulls: int = 0
    creates: int = 0
    tool_calls: int = 0
    decoy_hits: int = 0
    odd: int = 0
    hits_sent: int = 0
    suppressed: int = 0
    rate_limited: int = 0
    raw_bytes: int = 0
    raw_truncated: bool = False
    first_ua: str = ""
    ports: set = field(default_factory=set)


class Recorder:
    def __init__(self, cfg, outbox, clock=time.time):
        self.cfg = cfg
        self.outbox = outbox
        self.clock = clock
        self.sessions: dict[str, Session] = {}
        self.lock = threading.Lock()

    # ------------------------------------------------------------ events
    def _event(self, kind: str, severity: str, target: str, summary: str, data: dict) -> None:
        self.outbox.enqueue({
            "v": 1, "sensor_id": self.cfg.sensor_name, "event_id": str(uuid.uuid4()), "ts": now_iso(),
            "kind": kind, "severity": severity, "target": target[:256], "summary": summary[:512], "data": data,
        })

    # ------------------------------------------------------------ sessions
    def session(self, source: str, port: int, ua: str = "") -> Session:
        with self.lock:
            now = self.clock()
            s = self.sessions.get(source)
            if s is not None and now - s.last > self.cfg.session_window_s:
                self._close(s)
                s = None
            if s is None:
                while len(self.sessions) >= self.cfg.max_sessions:  # cap memory: close the stalest
                    self._close(min(self.sessions.values(), key=lambda x: x.last))
                s = Session(source=source, started=now, last=now, canary="pp" + secrets.token_hex(6))
                self.sessions[source] = s
                s.first_ua = raw(ua, s, self.cfg.session_raw_cap)[:300]
                self._event("pot.canary", "info", source, "canary issued to a new session",
                            {"canary": s.canary, "session": s.session_id, "port": port})
            s.last = now
            s.requests += 1
            s.ports.add(port)
            return s

    def expire(self) -> int:
        """Close sessions idle past the window. Returns how many closed."""
        with self.lock:
            now = self.clock()
            done = [s for s in self.sessions.values() if now - s.last > self.cfg.session_window_s]
            for s in done:
                self._close(s)
            return len(done)

    def health(self) -> None:
        """A heartbeat, so the hub can tell a quiet honeypot from a dead one."""
        with self.lock:
            self._event("sensor.health", "info", self.cfg.sensor_name,
                        f"honeypot up: {len(self.sessions)} open session(s)",
                        {"open_sessions": len(self.sessions), "ports": sorted(self.cfg.ports)})

    def close_all(self) -> None:
        with self.lock:
            for s in list(self.sessions.values()):
                self._close(s)

    def _close(self, s: Session) -> None:
        self.sessions.pop(s.source, None)
        acts = [name for name, n in (("prompts", s.prompts), ("pulls", s.pulls),
                                     ("create attempts", s.creates), ("tool calls", s.tool_calls)) if n]
        what = ", ".join(acts) if acts else "enumeration only"
        severity = "high" if s.decoy_hits else ("medium" if acts else "low")
        known = self.cfg.known_sources.get(s.source)
        if known and not s.decoy_hits:
            severity, what = "info", f"{what}, from known source {known}"
        self._event("pot.session", severity, s.source,
                    f"session closed: {s.requests} requests, {what}",
                    {"session": s.session_id, "canary": s.canary, "requests": s.requests,
                     "routes": dict(sorted(s.by_route.items())), "prompts": s.prompts, "pulls": s.pulls,
                     "creates": s.creates, "tool_calls": s.tool_calls,
                     "decoy_key_uses": s.decoy_hits, "odd_requests": s.odd, "rate_limited": s.rate_limited,
                     "suppressed_hits": s.suppressed, "truncated": s.raw_truncated,
                     "ports": sorted(s.ports), "seconds": round(s.last - s.started),
                     "raw_user_agent": s.first_ua})

    # ------------------------------------------------------------ hits
    def route(self, s: Session, route: str) -> None:
        with self.lock:
            s.by_route[route] = s.by_route.get(route, 0) + 1

    def hit(self, s: Session, severity: str, summary: str, data: dict) -> None:
        """One pot.hit event, unless the session is over its hit cap."""
        with self.lock:
            if s.source in self.cfg.known_sources and severity != "high":
                s.suppressed += 1  # your own tools: counted in the session, no event each
                return
            if s.hits_sent >= self.cfg.session_hit_cap:
                s.suppressed += 1
                return
            s.hits_sent += 1
            capped = {}
            for k, v in data.items():
                capped[k] = raw(v, s, self.cfg.session_raw_cap) if k.startswith("raw_") else v
            capped["session"] = s.session_id
            self._event("pot.hit", severity, s.source, summary, capped)

    def decoy_label(self, presented: str) -> str | None:
        if not presented:
            return None
        return self.cfg.decoy_keys.get(hashlib.sha256(presented.encode()).hexdigest())

    @staticmethod
    def suspicious(path: str) -> bool:
        low = path.lower()
        return any(marker in low for marker in SUSPICIOUS)
