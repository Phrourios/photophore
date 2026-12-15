"""Operator-only hypervisor config loaded from a TOML file.

The file is named by PHOTOPHORE_HYPERVISORS. It is operator-only: the hub
never edits it and the web UI never shows secrets. The file must be mode 0640
or stricter (no group or other write, no access by others). Secrets never live
in the TOML. Each token is named by a token_file key and read with the sensor
secret-file checks (owner-only mode 0600, regular file, no symlink).

Each [[hypervisor]] block names one read-only endpoint:

    kind = "proxmox" | "pbs" | "libvirt" | "incus"
    name, url, token_file (proxmox, pbs), ca_file or tls_fingerprint
    interval_s = 300, syslog = false

Every network host must be localhost, a loopback address or a private LAN
address. A public address is refused at load time, before any connection.
Hosts join the egress allowlist from this file only. Nothing a browser sends
can add an endpoint.
"""
from __future__ import annotations

import errno
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .. import config
from .. import egress
from ..alert_channels.secretfile import SecretFileError, read_secret_file

KINDS = ("proxmox", "pbs", "libvirt", "incus")
MAX_CONFIG_BYTES = 65536
MAX_NAME = 32
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
_ALLOWED = {
    "kind", "name", "url", "token_file", "ca_file", "tls_fingerprint",
    "interval_s", "syslog", "client_cert_file", "client_key_file",
}
_DEFAULT_INTERVAL = 300
_MIN_INTERVAL = 60
_MAX_INTERVAL = 86400


class HypervisorConfigError(ValueError):
    """The hypervisor config file or one block is invalid."""


@dataclass
class Endpoint:
    kind: str
    name: str
    url: str
    host: str = ""
    scheme: str = "https"
    path: str = ""
    unix_socket: str = ""
    token_file: str = ""
    ca_file: str = ""
    tls_fingerprint: str = ""
    client_cert_file: str = ""
    client_key_file: str = ""
    interval_s: int = _DEFAULT_INTERVAL
    syslog: bool = False
    options: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"{self.kind}-{self.name}"

    @property
    def sensor_name(self) -> str:
        return f"integ-{self.kind}-{self.name}"

    @property
    def is_local_process(self) -> bool:
        return self.kind == "libvirt" and self.scheme == "local"


def _read_config_file(path: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise HypervisorConfigError(f"hypervisors {path} is a symlink") from None
        raise HypervisorConfigError(
            f"hypervisors {path} cannot be read ({exc.strerror or exc})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise HypervisorConfigError(f"hypervisors {path} is not a regular file")
        if stat.S_IMODE(info.st_mode) & 0o137:
            raise HypervisorConfigError(
                f"hypervisors {path} must be mode 0640 or stricter: no group or "
                "other write, and no access by others")
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise HypervisorConfigError(
            f"hypervisors {path} cannot be read ({exc.strerror or exc})") from None
    finally:
        os.close(fd)
    if len(data) > MAX_CONFIG_BYTES:
        raise HypervisorConfigError(f"hypervisors {path} is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise HypervisorConfigError(f"hypervisors {path} is not UTF-8 text") from None


def _require_str(raw: dict, key: str, label: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise HypervisorConfigError(f"hypervisor {label}: {key} must be a non-empty string")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise HypervisorConfigError(f"hypervisor {label}: {key} has a control character")
    return value.strip()


def _abs_path(raw: dict, key: str, label: str) -> str:
    value = _require_str(raw, key, label)
    if not value.startswith("/"):
        raise HypervisorConfigError(f"hypervisor {label}: {key} must be an absolute path")
    return value


def _network_url(raw_url: str, label: str):
    """(scheme, host, path) for a safe https, or local-only http, base URL."""
    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        raise HypervisorConfigError(f"hypervisor {label}: url is not valid") from None
    if parts.username or parts.password or parts.query or parts.fragment:
        raise HypervisorConfigError(f"hypervisor {label}: url must not hold userinfo or a query")
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http") or not parts.hostname:
        raise HypervisorConfigError(f"hypervisor {label}: url must be https (or http to a local address)")
    hostname = parts.hostname.lower()
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port:
        host = f"{host}:{port}"
    if not egress.is_local_host(host):
        raise HypervisorConfigError(
            f"hypervisor {label}: host {host} is not a local or private LAN address")
    path = parts.path or ""
    if path == "/":
        path = ""
    return scheme, host, path


def _build_endpoint(raw: dict) -> Endpoint:
    if not isinstance(raw, dict):
        raise HypervisorConfigError("each hypervisor entry must be a table")
    kind = raw.get("kind")
    name = raw.get("name")
    if not isinstance(kind, str) or kind not in KINDS:
        raise HypervisorConfigError(
            f"hypervisor kind {kind!r}; known kinds: {', '.join(KINDS)}")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise HypervisorConfigError(f"hypervisor name {name!r} must match {_NAME_RE.pattern}")
    label = f"{kind}-{name}"
    unknown = sorted(set(raw) - _ALLOWED)
    if unknown:
        raise HypervisorConfigError(
            f"hypervisor {label}: unknown keys {', '.join(unknown)}. Secrets must be named by "
            "*_file keys, never written in the TOML")
    url = _require_str(raw, "url", label)
    interval_s = raw.get("interval_s", _DEFAULT_INTERVAL)
    if isinstance(interval_s, bool) or not isinstance(interval_s, int) or not _MIN_INTERVAL <= interval_s <= _MAX_INTERVAL:
        raise HypervisorConfigError(
            f"hypervisor {label}: interval_s must be an integer from {_MIN_INTERVAL} to {_MAX_INTERVAL}")
    syslog = raw.get("syslog", False)
    if not isinstance(syslog, bool):
        raise HypervisorConfigError(f"hypervisor {label}: syslog must be true or false")

    ep = Endpoint(kind=kind, name=name, url=url, interval_s=interval_s, syslog=syslog)
    if "token_file" in raw:
        ep.token_file = _abs_path(raw, "token_file", label)
    if "ca_file" in raw:
        ep.ca_file = _abs_path(raw, "ca_file", label)
    if "tls_fingerprint" in raw:
        value = _require_str(raw, "tls_fingerprint", label)
        try:
            ep.tls_fingerprint = egress.normalize_fingerprint(value)
        except ValueError as exc:
            raise HypervisorConfigError(f"hypervisor {label}: {exc}") from None
    if "client_cert_file" in raw:
        ep.client_cert_file = _abs_path(raw, "client_cert_file", label)
    if "client_key_file" in raw:
        ep.client_key_file = _abs_path(raw, "client_key_file", label)
    if bool(ep.client_cert_file) != bool(ep.client_key_file):
        raise HypervisorConfigError(
            f"hypervisor {label}: client_cert_file and client_key_file go together")
    if ep.client_key_file:
        try:
            read_secret_file(ep.client_key_file, f"hypervisor {label}: client_key_file")
        except SecretFileError as exc:
            raise HypervisorConfigError(str(exc)) from None

    if kind in ("proxmox", "pbs"):
        if not ep.token_file:
            raise HypervisorConfigError(f"hypervisor {label}: {kind} needs token_file")
        scheme, host, path = _network_url(url, label)
        if scheme != "https":
            raise HypervisorConfigError(f"hypervisor {label}: {kind} url must be https")
        if not (ep.ca_file or ep.tls_fingerprint):
            raise HypervisorConfigError(
                f"hypervisor {label}: set ca_file or tls_fingerprint for the server certificate")
        path = path.rstrip("/")
        if not path.endswith("/api2/json"):
            path = path + "/api2/json"
        ep.scheme, ep.host, ep.path = scheme, host, path
    elif kind == "libvirt":
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme == "qemu" and parts.netloc == "" and parts.path == "/system":
            ep.scheme, ep.path, ep.host = "local", "/system", ""
        elif scheme == "qemu+tls":
            hostname = (parts.hostname or "").lower()
            if not hostname:
                raise HypervisorConfigError(f"hypervisor {label}: qemu+tls url needs a host")
            host = f"{hostname}:{parts.port}" if parts.port else hostname
            if not egress.is_local_host(host):
                raise HypervisorConfigError(
                    f"hypervisor {label}: host {host} is not a local or private LAN address")
            ep.scheme, ep.host, ep.path = "qemu+tls", host, parts.path or "/system"
            if not (ep.ca_file or ep.tls_fingerprint):
                raise HypervisorConfigError(
                    f"hypervisor {label}: qemu+tls needs ca_file or tls_fingerprint")
        else:
            raise HypervisorConfigError(
                f"hypervisor {label}: libvirt url must be qemu:///system or qemu+tls://HOST/system")
    elif kind == "incus":
        if url.startswith("unix://"):
            path = url[len("unix://"):]
            if not path.startswith("/"):
                raise HypervisorConfigError(f"hypervisor {label}: unix url needs an absolute socket path")
            ep.scheme, ep.unix_socket, ep.host, ep.path = "unix", path, "localhost", ""
        else:
            scheme, host, path = _network_url(url, label)
            if scheme != "https":
                raise HypervisorConfigError(f"hypervisor {label}: incus url must be https or unix://")
            ep.scheme, ep.host, ep.path = scheme, host, path
            if not (ep.ca_file or ep.tls_fingerprint):
                raise HypervisorConfigError(
                    f"hypervisor {label}: incus https needs ca_file or tls_fingerprint")
    return ep


def _register_hosts(endpoint: Endpoint) -> None:
    if endpoint.host:
        config.EGRESS_ALLOWLIST.setdefault(
            endpoint.host, f"hypervisor {endpoint.label} ({endpoint.kind})")


def _read_blocks(path: str) -> list:
    text = _read_config_file(path)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise HypervisorConfigError(f"hypervisors {path} is not valid TOML") from None
    unknown = sorted(set(data) - {"hypervisor"})
    if unknown:
        raise HypervisorConfigError(f"hypervisors {path}: unknown top-level keys {', '.join(unknown)}")
    raw_items = data.get("hypervisor", [])
    if not isinstance(raw_items, list):
        raise HypervisorConfigError(f"hypervisors {path}: hypervisor must be an array of tables")
    return raw_items


def load_endpoints(path: str | None = None) -> list[Endpoint]:
    """Load the hypervisor TOML and register its hosts on the egress allowlist."""
    if path is None:
        path = getattr(config, "HYPERVISORS", "") or os.environ.get(
            "PHOTOPHORE_HYPERVISORS", "").strip()
    if not path:
        return []
    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    for raw in _read_blocks(path):
        endpoint = _build_endpoint(raw)
        if endpoint.label in seen:
            raise HypervisorConfigError(f"hypervisors {path}: duplicate endpoint {endpoint.label}")
        seen.add(endpoint.label)
        _register_hosts(endpoint)
        endpoints.append(endpoint)
    return endpoints


def load_all(path: str | None = None) -> tuple[list[Endpoint], list[str]]:
    """All endpoints and any config errors. A bad block is skipped; the rest load."""
    if path is None:
        path = getattr(config, "HYPERVISORS", "") or os.environ.get(
            "PHOTOPHORE_HYPERVISORS", "").strip()
    if not path:
        return [], []
    try:
        raw_items = _read_blocks(path)
    except HypervisorConfigError as exc:
        return [], [str(exc)[:300]]
    endpoints: list[Endpoint] = []
    errors: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        try:
            endpoint = _build_endpoint(raw)
            if endpoint.label in seen:
                raise HypervisorConfigError(
                    f"hypervisors {path}: duplicate endpoint {endpoint.label}")
        except HypervisorConfigError as exc:
            errors.append(str(exc)[:300])
            continue
        seen.add(endpoint.label)
        _register_hosts(endpoint)
        endpoints.append(endpoint)
    return endpoints, errors


def read_token(endpoint: Endpoint, name: str = "token_file") -> str:
    """Read one endpoint's secret file with the owner-only mode check."""
    path = getattr(endpoint, name)
    if not path:
        return ""
    return read_secret_file(path, f"hypervisor {endpoint.label}: {name}")


def read_ca(endpoint: Endpoint) -> str:
    """Read the CA certificate file (not a secret) and cap its size."""
    path = endpoint.ca_file
    if not path:
        return ""
    try:
        with open(path, "rb") as handle:
            data = handle.read(65536 + 1)
    except OSError as exc:
        raise HypervisorConfigError(f"hypervisor {endpoint.label}: ca_file cannot be read ({type(exc).__name__})") from None
    if len(data) > 65536:
        raise HypervisorConfigError(f"hypervisor {endpoint.label}: ca_file is too large")
    return path


__all__ = [
    "Endpoint", "HypervisorConfigError", "SecretFileError", "KINDS",
    "load_all", "load_endpoints", "read_token", "read_ca",
]
