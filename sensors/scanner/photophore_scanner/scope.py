"""Scope: what the scanner may touch. Rules S1 and S2 in docs/PLATFORM.md.

- A target outside `include` is refused before any packet leaves.
- `deny` wins over every include.
- `no_probe` ports are found by the SYN scan only: no version detection and
  no HTTP request, because a full connection can wake something (for
  example a socket-activated service that loads a model on the GPU).
"""
import ipaddress
from dataclasses import dataclass, field


class OutOfScope(Exception):
    pass


@dataclass
class Scope:
    include: list = field(default_factory=list)
    deny: list = field(default_factory=list)
    no_probe: dict = field(default_factory=dict)  # ip -> set of ports, or "*" for all

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        include = [ipaddress.ip_network(x, strict=False) for x in data.get("include", [])]
        if not include:
            raise ValueError("scope.include is empty: the scanner has nothing it may touch")
        for net in include:
            if net.prefixlen == 0:
                raise ValueError(f"scope.include {net} covers every address")
            if not (net.is_private or net.is_loopback):
                raise ValueError(f"scope.include {net} is not a private range")
            if net.num_addresses > 65536:
                raise ValueError(f"scope.include {net} is larger than a /16")
        deny = [ipaddress.ip_network(x, strict=False) for x in data.get("deny", [])]
        no_probe: dict = {}
        for item in data.get("no_probe", []):
            ip = str(ipaddress.ip_address(item["target"]))
            ports = item.get("ports", "*")
            no_probe[ip] = "*" if ports == "*" else {int(p) for p in ports}
        return cls(include=include, deny=deny, no_probe=no_probe)

    def allows(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if any(ip in net for net in self.deny):
            return False
        return any(ip in net for net in self.include)

    def require(self, address: str) -> str:
        if not self.allows(address):
            raise OutOfScope(f"{address} is outside the scan scope")
        return address

    def may_probe(self, address: str, port: int) -> bool:
        if not self.allows(address):
            return False
        rule = self.no_probe.get(address)
        return not (rule == "*" or (rule and port in rule))

    def nmap_targets(self) -> list[str]:
        return [str(n) for n in self.include]

    def nmap_excludes(self) -> list[str]:
        return [str(n) for n in self.deny]
