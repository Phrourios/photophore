"""Native discovery and TCP connect scan. No nmap binary, no raw sockets.

Feature-flagged with `scan.native = true`. Each probed port gets one complete
TCP connection, so this mode skips `no_probe` ports entirely: only the
optional nmap SYN scan can see them without connecting. A host counts as up
when one probed port answers, because ICMP and ARP discovery need a raw
socket.

The scope rules still decide every address and port: `deny` wins, and an
address outside `include` is never touched.
"""
import socket
from concurrent.futures import ThreadPoolExecutor

from .nmapscan import Host, Port
from .probe import Prober
from .serviceprobe import TLS_PORTS, fingerprint

# The most common TCP ports plus the AI ports in `scan.extra_ports`. A user
# who installs nmap gets the full nmap-services list instead.
COMMON_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
    631, 636, 993, 995, 1080, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3128,
    3306, 3389, 5000, 5001, 5432, 5900, 5985, 5986, 6379, 7001, 7860, 8000,
    8008, 8080, 8081, 8088, 8188, 8443, 8888, 9000, 9090, 9200, 9443, 11211,
    11434, 27017,
]


def target_ports(cfg) -> list[int]:
    return sorted(set(COMMON_TCP_PORTS) | set(cfg.extra_ports))


def _scope_hosts(scope, limit: int) -> list[str]:
    """Every address in scope, up to the cap. Raises rather than scan a subset."""
    out: list[str] = []
    seen: set[str] = set()
    for net in scope.include:
        for address in net.hosts():
            text = str(address)
            if text in seen or not scope.allows(text):
                continue
            if len(out) >= limit:
                raise RuntimeError(
                    f"native scan covers at most {limit} hosts; narrow scope.include "
                    f"or raise scan.native_max_hosts")
            seen.add(text)
            out.append(text)
    return out


def _connect(ip: str, port: int, timeout: float) -> bool:
    """One TCP connect. Closed immediately; no data is sent."""
    with socket.create_connection((ip, port), timeout):
        return True


def connect_scan(ip: str, ports: list[int], timeout: float, connect=None) -> list[int]:
    connect = connect or _connect
    opened = []
    for port in ports:
        try:
            if connect(ip, port, timeout):
                opened.append(port)
        except (OSError, TimeoutError):
            continue
    return opened


def _probe_port(prober, ip: str, port: int, cfg, greeting) -> dict | None:
    hint = "ssl" if port in TLS_PORTS else ""
    return fingerprint(prober, ip, port, hint, cfg.native_timeout, greeting)


def discover(cfg, ports: list[int], log=print, connect=None, prober=None, greeting=None):
    """Return ({ip: Host}, {ip: native evidence}), hosts with at least one open port."""
    if not 0 < len(ports) <= 65535:
        raise ValueError("native scan needs 1 to 65535 TCP ports")
    targets = _scope_hosts(cfg.scope, cfg.native_max_hosts)
    jobs = [(ip, port) for ip in targets for port in ports if cfg.scope.may_probe(ip, port)]
    workers = max(1, min(int(cfg.native_workers), 256))
    open_by_ip: dict[str, list[int]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(connect_scan, ip, [port], cfg.native_timeout, connect): (ip, port)
                   for ip, port in jobs}
        for future, (ip, port) in futures.items():
            try:
                if future.result():
                    open_by_ip.setdefault(ip, []).append(port)
            except Exception:  # a failed probe is a closed port, never a failed run
                continue
        # One lost packet must not look like a closed port, so a host that is up
        # gets a second try. nmap does the same with --max-retries.
        again = {pool.submit(connect_scan, ip, [port], cfg.native_timeout * 2, connect): (ip, port)
                 for ip, port in jobs if ip in open_by_ip and port not in open_by_ip[ip]}
        for future, (ip, port) in again.items():
            if future.exception() is None and future.result():
                open_by_ip[ip].append(port)
    prober = prober or Prober(cfg.scope, cfg.http_timeout)
    hosts: dict[str, Host] = {}
    details: dict[str, dict] = {}
    for ip, opened in sorted(open_by_ip.items()):
        host = Host(ip=ip)
        evidence = {"engine": "native-connect", "ports": {},
                    "not_tested": ["no_probe_ports", "icmp-and-arp-discovery", "credentialed-state"]}
        for number in sorted(opened):
            found = _probe_port(prober, ip, number, cfg, greeting)
            entry = Port(port=number)
            if found:
                entry.service = found["service"]
                entry.tunnel = "ssl" if found["service"] in ("https", "tls") or found.get("tunnel") else ""
                entry.product = found.get("product", "") or found.get("evidence", {}).get("server", "")
                entry.version = found.get("version", "")
                entry.confidence = float(found.get("confidence", 0.0))
                entry.basis = found.get("basis", "")
                evidence["ports"][str(number)] = found
            host.ports[number] = entry
        hosts[ip] = host
        details[ip] = evidence
    log(f"native: {len(jobs) + len(again)} connect attempts, {len(hosts)} hosts with open ports, "
        f"{sum(len(h.ports) for h in hosts.values())} open ports")
    return hosts, details
