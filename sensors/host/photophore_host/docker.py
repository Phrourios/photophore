"""Docker port bindings over the unix socket. No docker CLI, stdlib only."""
import http.client
import ipaddress
import json
import os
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


def containers(socket_path: Path, timeout: float = 5.0) -> list[dict]:
    """Running containers from GET /containers/json. Raises OSError or
    ValueError on a bad or unreadable answer."""
    conn = UnixConnection(socket_path, timeout)
    try:
        conn.request("GET", "/containers/json?all=0", headers={"Host": "docker"})
        response = conn.getresponse()
        body = response.read(MAX_DOCKER_BYTES)
        if response.status != 200:
            raise ValueError(f"docker answered {response.status}")
        data = json.loads(body or b"[]")
        if not isinstance(data, list):
            raise ValueError("docker answer is not a list")
        return data
    finally:
        conn.close()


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
