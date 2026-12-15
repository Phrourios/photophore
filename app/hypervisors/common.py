"""Shared helpers for the read-only hypervisor integrations.

One ReadOnlyClient per endpoint. It sends only GET requests through
app/egress.py, reads the token file for each call, keeps the response cap,
the timeout and at most one request per second. Events go through
app/platform_store.py under the keyless sensor row integ-<kind>-<name>.
"""
from __future__ import annotations

import json
import re
import time

from .. import db as dbmod
from .. import egress
from .. import platform_store as store
from . import config as hvconfig

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT_S = 20.0
DEFAULT_RETRIES = 1
RETRY_DELAY_S = 0.5
MIN_REQUEST_INTERVAL_S = 1.0
MAX_LOG_LINE = 500
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


class HypervisorError(RuntimeError):
    """A read failed. `status` is the visible Integrations page state."""

    def __init__(self, status: str, message: str):
        super().__init__(message[:300])
        self.status = status


def clean_text(value, limit: int = 200) -> str:
    """Remote text is data: strip control characters, collapse spaces, cap."""
    if value is None:
        return ""
    text = _CTRL_RE.sub(" ", str(value))
    text = " ".join(text.split())
    return text[:limit]


def clean_log_line(value, limit: int = MAX_LOG_LINE) -> str:
    """One log line: control characters removed, capped at 500 characters."""
    if value is None:
        return ""
    text = _CTRL_RE.sub(" ", str(value))
    return " ".join(text.split())[:limit]


def classify_exception(exc: BaseException) -> tuple[str, str]:
    """(visible status, short note) for an exception from egress.fetch."""
    cause = getattr(exc, "__cause__", None)
    name = type(cause).__name__ if cause is not None else type(exc).__name__
    text = str(exc)
    low = text.lower()
    if isinstance(exc, egress.EgressRefused):
        return "unreachable", f"refused: {text}"
    if ("ssl" in name.lower() or "certificate" in low or "pin" in low
            or "certificate_verify_failed" in low or "wrong version number" in low):
        return "tls_mismatch", f"TLS check failed: {name}"
    if any(k in name for k in ("Connect", "Timeout", "Network", "Read")) or "name or service" in low:
        return "unreachable", f"unreachable: {name}"
    return "error", f"{name}: {text[:160]}"


class ReadOnlyClient:
    """GET-only HTTP client for one endpoint, through the egress ledger."""

    def __init__(self, conn, endpoint: hvconfig.Endpoint, user_id, *,
                 client_factory=None, clock=time.monotonic, sleep=time.sleep,
                 min_interval: float = MIN_REQUEST_INTERVAL_S,
                 timeout: float = DEFAULT_TIMEOUT_S,
                 max_bytes: int = MAX_RESPONSE_BYTES, retries: int = DEFAULT_RETRIES):
        self.conn = conn
        self.endpoint = endpoint
        self.user_id = user_id
        self.client_factory = client_factory
        self.clock = clock
        self.sleep = sleep
        self.min_interval = min_interval
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.retries = max(0, int(retries))
        self._last_call = None
        self.requests = 0

    def _headers(self) -> dict:
        headers = {"User-Agent": "Photophore/1.0 (self-hosted)", "Accept": "application/json"}
        if self.endpoint.kind in ("proxmox", "pbs"):
            token = hvconfig.read_token(self.endpoint)
            if any(ord(c) < 32 or ord(c) == 127 for c in token):
                raise HypervisorError("auth_failed", "token file holds a control character")
            prefix = "PVEAPIToken=" if self.endpoint.kind == "proxmox" else "PBSAPIToken="
            if not token.startswith(prefix):
                token = prefix + token
            headers["Authorization"] = token
        return headers

    def _wait(self) -> None:
        if self._last_call is not None:
            elapsed = self.clock() - self._last_call
            if elapsed < self.min_interval:
                self.sleep(self.min_interval - elapsed)
        self._last_call = self.clock()

    def get_json(self, path: str, params: dict | None = None):
        """One GET through egress.fetch. Returns parsed JSON.

        A transient connect failure (a timeout or refused connection on the
        read-only GET) is retried once, because a hypervisor node can drop
        one SYN under load and the next attempt succeeds. Every attempt is a
        separate egress ledger row."""
        scheme = "http" if self.endpoint.scheme == "unix" else self.endpoint.scheme
        full_path = self.endpoint.path + path
        ledger_url = None
        if self.endpoint.scheme == "unix":
            ledger_url = f"unix://{self.endpoint.unix_socket}{full_path}"
        verify = hvconfig.read_ca(self.endpoint) or None
        try:
            headers = self._headers()
        except hvconfig.SecretFileError as exc:
            raise HypervisorError("auth_failed", str(exc)) from None
        except hvconfig.HypervisorConfigError as exc:
            raise HypervisorError("tls_mismatch", str(exc)) from None
        attempt = 0
        while True:
            self._wait()
            self.requests += 1
            try:
                resp = egress.fetch(
                    self.conn, self.user_id, self.endpoint.host,
                    f"hypervisor {self.endpoint.label} {path}",
                    method="GET", path=full_path, params=params,
                    headers=headers, timeout=self.timeout,
                    client_factory=self.client_factory, scheme=scheme,
                    ledger_url=ledger_url, verify=verify,
                    tls_fingerprint=self.endpoint.tls_fingerprint,
                    max_bytes=self.max_bytes,
                    client_cert=self.endpoint.client_cert_file or None,
                    client_key=self.endpoint.client_key_file or None,
                    unix_socket=self.endpoint.unix_socket or None,
                )
                break
            except HypervisorError:
                raise
            except egress.EgressError as exc:
                status, note = classify_exception(exc)
                cause = getattr(exc, "__cause__", None)
                cause_name = type(cause).__name__ if cause is not None else type(exc).__name__
                transient = (
                    not isinstance(exc, egress.EgressRefused)
                    and status == "unreachable"
                    and any(k in cause_name for k in ("Connect", "Timeout", "Network"))
                )
                if transient and attempt < self.retries:
                    attempt += 1
                    self.sleep(RETRY_DELAY_S)
                    continue
                raise HypervisorError(status, note) from None
            except hvconfig.HypervisorConfigError as exc:
                raise HypervisorError("tls_mismatch", str(exc)) from None
        if resp.status_code in (401, 403):
            raise HypervisorError("auth_failed", f"http {resp.status_code}")
        if resp.status_code >= 400:
            raise HypervisorError("error", f"http {resp.status_code}")
        try:
            return resp.json()
        except ValueError:
            raise HypervisorError("error", "response is not JSON") from None


def egress_rows_for(conn, endpoint: hvconfig.Endpoint):
    return conn.execute(
        "SELECT * FROM ledger WHERE host=? ORDER BY id DESC LIMIT 50", (endpoint.host,)
    ).fetchall()


# ---------------------------------------------------------------- settings state

def cursor_key(endpoint: hvconfig.Endpoint) -> str:
    return f"hv.cursor.{endpoint.label}"


def state_key(endpoint: hvconfig.Endpoint) -> str:
    return f"hv.state.{endpoint.label}"


def load_json_setting(conn, key: str, default):
    raw = dbmod.setting(conn, key, None)
    if not raw:
        return default
    try:
        value = json.loads(raw)
    except ValueError:
        return default
    return value if isinstance(value, type(default)) else default


def save_json_setting(conn, key: str, value, limit: int = 60000) -> None:
    text = json.dumps(value, separators=(",", ":"), sort_keys=True)
    if len(text.encode("utf-8")) > limit:
        # Keep the keys bounded: drop list tails before writing.
        if isinstance(value, dict):
            trimmed = {}
            for k, v in value.items():
                trimmed[k] = v[-100:] if isinstance(v, list) else v
                if isinstance(v, dict):
                    trimmed[k] = {kk: vv for kk, vv in list(v.items())[:100]}
            text = json.dumps(trimmed, separators=(",", ":"), sort_keys=True)[:limit]
        else:
            text = text[:limit]
    dbmod.set_setting(conn, key, text)


# ---------------------------------------------------------------- events and assets

def event(kind: str, severity: str, target: str, summary: str, data: dict | None = None) -> tuple:
    return (kind, severity, clean_text(target, 256), clean_text(summary, 512), data or {})


def posture(code: str, severity: str, target: str, title: str, data: dict | None = None,
            fix: str = "", **extra) -> tuple:
    body = {"source": "hypervisor", "code": code}
    if isinstance(data, dict):
        body.update(data)
    body.update(extra)
    if fix:
        body["fix"] = fix
    return event("hv.posture", severity, target, title, body)


def record_events(conn, endpoint: hvconfig.Endpoint, events: list) -> dict:
    if not events:
        return {"accepted": 0, "rejected": []}
    return store.record_integration_events(conn, endpoint.label, events)


class Assets:
    """Join a hypervisor guest to one existing asset by MAC or address."""

    def __init__(self, conn):
        self.conn = conn
        self.by_address: dict[str, int] = {}
        for row in conn.execute("SELECT id, address FROM assets WHERE site_id=?", (store.SITE_ID,)):
            self.by_address[str(row["address"])] = int(row["id"])
        self.mac_to_address: dict[str, str] = {}
        try:
            inventory = store.current_inventory(conn)
        except Exception:
            inventory = []
        for host in inventory:
            mac = str(host.get("mac") or "").strip().lower()
            address = str(host.get("address") or "").strip()
            if mac and address:
                self.mac_to_address[mac] = address

    def upsert(self, ip: str = "", mac: str = "", ts: str | None = None) -> str:
        """Return 'asset:<id>' for one asset row, creating one only when needed."""
        ip = str(ip or "").strip()
        mac = str(mac or "").strip().lower()
        address = ""
        if mac and mac in self.mac_to_address:
            address = self.mac_to_address[mac]
        elif ip and ip in self.by_address:
            address = ip
        elif ip:
            address = ip
        elif mac:
            address = mac
        if not address:
            return ""
        ts = ts or store.now_iso()
        if address in self.by_address:
            asset_id = self.by_address[address]
            self.conn.execute(
                "UPDATE assets SET last_seen=MAX(last_seen, ?), first_seen=MIN(first_seen, ?) WHERE id=?",
                (ts, ts, asset_id),
            )
        else:
            cur = self.conn.execute(
                "INSERT INTO assets (site_id, address, first_seen, last_seen) VALUES (?,?,?,?) "
                "ON CONFLICT(site_id, address) DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)",
                (store.SITE_ID, address, ts, ts),
            )
            row = self.conn.execute(
                "SELECT id FROM assets WHERE site_id=? AND address=?", (store.SITE_ID, address)
            ).fetchone()
            asset_id = int(row["id"])
            if cur.rowcount == 0:
                self.conn.execute(
                    "UPDATE assets SET first_seen=MIN(first_seen, ?) WHERE id=?", (ts, asset_id))
        self.conn.commit()
        self.by_address[address] = asset_id
        if mac:
            self.mac_to_address.setdefault(mac, address)
        if ip:
            self.by_address.setdefault(ip, asset_id)
        return f"asset:{asset_id}"
