"""Docker port bindings and container config over the unix socket. No docker CLI, stdlib only."""
import http.client
import ipaddress
import json
import os
import re
import socket
import stat
from pathlib import Path


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: Path, timeout: float = 5.0):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def socket_usable(path: Path) -> bool:
    """True only for a unix socket the sensor can open for reading."""
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return stat.S_ISSOCK(mode) and os.access(path, os.R_OK)


MAX_DOCKER_BYTES = 4 * 1024 * 1024
MAX_INSPECT_BYTES = 1024 * 1024
_CONTAINER_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _read_bounded(response: http.client.HTTPResponse, limit: int) -> bytes:
    """Read a response body of at most `limit` bytes, or refuse it."""
    length = response.getheader("Content-Length")
    if length is not None:
        try:
            declared = int(length)
        except ValueError:
            declared = None
        if declared is not None and declared > limit:
            raise ValueError("docker answer is too large")
    body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError("docker answer is too large")
    return body


def _get_json(socket_path: Path, path: str, timeout: float, limit: int):
    conn = UnixConnection(socket_path, timeout)
    try:
        conn.request("GET", path, headers={"Host": "docker"})
        response = conn.getresponse()
        body = _read_bounded(response, limit)
        if response.status != 200:
            raise ValueError(f"docker answered {response.status}")
        return json.loads(body or b"[]")
    finally:
        conn.close()


def containers(socket_path: Path, timeout: float = 5.0) -> list[dict]:
    """Running containers from GET /containers/json. Raises OSError or
    ValueError on a bad, oversized or unreadable answer."""
    data = _get_json(socket_path, "/containers/json?all=0", timeout, MAX_DOCKER_BYTES)
    if not isinstance(data, list):
        raise ValueError("docker answer is not a list")
    return data


def inspect(socket_path: Path, container_id: str, timeout: float = 5.0) -> dict:
    """One container from GET /containers/<id>/json, bounded."""
    if not isinstance(container_id, str) or not _CONTAINER_ID.fullmatch(container_id):
        raise ValueError("bad container id")
    data = _get_json(socket_path, f"/containers/{container_id}/json", timeout, MAX_INSPECT_BYTES)
    if not isinstance(data, dict):
        raise ValueError("docker answer is not an object")
    return data


def _wildcard(address: str) -> bool:
    if address in ("", "0.0.0.0", "::"):
        return True
    try:
        return ipaddress.ip_address(address).is_unspecified
    except ValueError:
        return False


def published(container_list: list[dict]) -> list[dict]:
    """One record per published port."""
    out = []
    for container in container_list:
        names = container.get("Names") or []
        name = (names[0] if names else container.get("Id", ""))[:80].lstrip("/")
        image = str(container.get("Image", ""))[:120]
        for port in container.get("Ports") or []:
            public = port.get("PublicPort")
            if not public:
                continue
            out.append({
                "container": name,
                "image": image,
                "address": str(port.get("IP", "")),
                "public_port": int(public),
                "private_port": int(port.get("PrivatePort", 0)),
                "protocol": str(port.get("Type", "tcp")),
                "wildcard": _wildcard(str(port.get("IP", ""))),
            })
    return out
