"""Native scanner: TCP connect discovery, HTTP/TLS probes and fingerprints.

Every server in this file is local (127.0.0.1), started by the test and
stopped at teardown. No test touches the network outside loopback and no
test needs nmap.
"""
import ipaddress
import json
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner import native, serviceprobe  # noqa: E402
from photophore_scanner.config import Config, load  # noqa: E402
from photophore_scanner.run import scan  # noqa: E402
from photophore_scanner.scope import Scope  # noqa: E402
from photophore_scanner.state import changes  # noqa: E402

CHECKS = ROOT / "sensors" / "scanner" / "checks"
# A checked-in table, so a test that takes the nmap path never reads the
# host's nmap services file. The suite must pass on a host with no nmap.
NMAP_SERVICES = Path(__file__).resolve().parent / "fixtures" / "nmap-services"


# ------------------------------------------------------------------ local servers

class _Handler(BaseHTTPRequestHandler):
    server_version = "test-http/1.0"
    sys_version = ""
    extra_headers = {
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        for name, value in self.extra_headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def http_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _write_cert(tmp_path: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path, cert_path = tmp_path / "key.pem", tmp_path / "cert.pem"
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _banner_server(banner: bytes):
    """A socket that sends an SSH banner and closes. Returns (port, stop)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(banner)
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1], stop, srv


@pytest.fixture()
def ssh_server():
    port, stop, srv = _banner_server(b"SSH-2.0-OpenSSH_9.6p1 Debian-2\r\n")
    yield port
    stop.set()
    srv.close()


@pytest.fixture()
def tls_server(tmp_path):
    cert_path, key_path = _write_cert(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def serve_one(conn):
        try:
            tls = context.wrap_socket(conn, server_side=True)
            tls.recv(4096)  # read the request, or EOF after a TLS-only probe
            tls.sendall(b"HTTP/1.1 200 OK\r\nServer: tls-test/1.0\r\nX-Frame-Options: DENY\r\n"
                        b"Content-Length: 2\r\n\r\nok")
            tls.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=serve_one, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()


def cfg_for(tmp_path, **kw) -> Config:
    cfg = Config(sensor_name="scanner-1", hub_url="http://hub", key="k" * 20,
                 state_dir=tmp_path / "state", scope=Scope.from_dict({"include": ["127.0.0.1/32"]}),
                 checks_dir=CHECKS, nmap_services=NMAP_SERVICES)
    for key, value in kw.items():
        setattr(cfg, key, value)
    return cfg


# ------------------------------------------------------------------ feature flag

def test_native_is_off_by_default_and_an_injected_nmap_runner_still_wins(tmp_path):
    assert Config(sensor_name="s", hub_url="http://h", key="k", state_dir=tmp_path,
                  scope=Scope.from_dict({"include": ["192.168.1.0/24"]})).native is False
    cfg = cfg_for(tmp_path)
    cfg.native = True
    cfg.scope = Scope.from_dict({"include": ["192.168.1.0/24"]})
    calls = []

    def fake_nmap(cmd):
        calls.append(cmd)
        return '<nmaprun><host><status state="up"/><address addr="192.168.1.5" addrtype="ipv4"/>' \
               '<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>' \
               '</ports></host></nmaprun>'

    events, snap = scan(cfg, run_nmap=fake_nmap, log=lambda *_: None)
    assert calls and snap["_meta"]["engine"] == "nmap"


def test_config_parses_native_switches_and_refuses_bad_limits(tmp_path):
    key = tmp_path / "key"
    key.write_text("secret-key-value\n")
    key.chmod(0o600)
    base = (f'[sensor]\nname="s"\nhub_url="http://hub"\nallow_plaintext=true\nkey_file="{key}"\nstate_dir="{tmp_path}"\n'
            '[scope]\ninclude=["192.168.1.0/24"]\n')
    path = tmp_path / "c.toml"
    path.write_text(base + "[scan]\nnative=true\nnative_workers=32\nnative_timeout=0.4\n")
    cfg = load(path)
    assert cfg.native is True and cfg.native_workers == 32 and cfg.native_timeout == 0.4
    path.write_text(base + "[scan]\nnative=true\nnative_workers=0\n")
    with pytest.raises(ValueError):
        load(path)


# ------------------------------------------------------------------ discovery and probes

def test_native_discovery_finds_local_http_with_evidence(tmp_path, http_server):
    cfg = cfg_for(tmp_path)
    hosts, details = native.discover(cfg, [http_server], log=lambda *_: None)
    assert list(hosts) == ["127.0.0.1"]
    found = hosts["127.0.0.1"].ports[http_server]
    assert (found.service, found.basis) == ("http", "http-response")
    assert found.confidence >= 0.7
    http = details["127.0.0.1"]["ports"][str(http_server)]["http"]
    assert http["status"] == 200 and http["server"].startswith("test-http")
    assert set(http["security_headers"]) == set(serviceprobe.SECURITY_HEADERS)
    assert http["security_headers"]["x-content-type-options"] == "nosniff"
    assert "icmp-and-arp-discovery" in details["127.0.0.1"]["not_tested"]


def test_native_tls_summary_has_certificate_protocol_and_cipher(tmp_path, tls_server):
    cfg = cfg_for(tmp_path)
    hosts, details = native.discover(cfg, [tls_server], log=lambda *_: None)
    found = hosts["127.0.0.1"].ports[tls_server]
    assert found.service == "https" and found.confidence >= 0.7 and found.tunnel == "ssl"
    entry = details["127.0.0.1"]["ports"][str(tls_server)]
    tls = entry["tls"]
    assert tls["ok"] is True and tls["protocol"].startswith("TLS")
    assert tls["cipher"]["name"] and tls["cipher"]["bits"] > 0
    cert = tls["certificate"]
    assert "CN=localhost" in cert["subject"] and cert["issuer"]
    assert "localhost" in cert["sans"] and "127.0.0.1" in cert["sans"]
    assert cert["not_after"].endswith("Z") and cert["expired"] is False
    assert entry["http"]["security_headers"]["x-frame-options"] == "DENY"


def test_native_ssh_banner_names_the_product_with_high_confidence(tmp_path, ssh_server):
    cfg = cfg_for(tmp_path)
    hosts, _ = native.discover(cfg, [ssh_server], log=lambda *_: None)
    found = hosts["127.0.0.1"].ports[ssh_server]
    assert (found.service, found.basis) == ("ssh", "ssh-banner")
    assert found.confidence == 0.9 and found.product == "OpenSSH" and found.version.startswith("9.6p1")


def test_port_only_guess_carries_low_confidence():
    class Nothing:
        def get(self, scheme, ip, port, path):
            return None

    fp = serviceprobe.fingerprint(Nothing(), "127.0.0.1", 8080, greeting=lambda *a: "")
    assert (fp["service"], fp["confidence"], fp["basis"]) == ("http", 0.3, "port-only")


def test_native_respects_deny_and_skips_no_probe_ports(tmp_path):
    cfg = cfg_for(tmp_path)
    cfg.scope = Scope.from_dict({
        "include": ["127.0.0.0/29"],
        "deny": ["127.0.0.1/32"],
        "no_probe": [{"target": "127.0.0.2", "ports": [2222]}],
    })
    attempted = []

    def fake_connect(ip, port, timeout):
        attempted.append((ip, port))
        return False

    hosts, _ = native.discover(cfg, [2222, 9999], log=lambda *_: None,
                               connect=fake_connect, greeting=lambda *a: "")
    assert hosts == {}
    assert attempted
    assert not any(ip == "127.0.0.1" for ip, _ in attempted)  # denied
    assert ("127.0.0.2", 2222) not in attempted  # no_probe
    assert ("127.0.0.2", 9999) in attempted
    assert ("127.0.0.3", 2222) in attempted


def test_native_refuses_a_scope_larger_than_the_host_cap(tmp_path):
    cfg = cfg_for(tmp_path)
    cfg.scope = Scope.from_dict({"include": ["10.0.0.0/24"]})
    cfg.native_max_hosts = 3
    with pytest.raises(RuntimeError, match="native_max_hosts"):
        native.discover(cfg, [22], log=lambda *_: None, connect=lambda *a: False)


# ------------------------------------------------------------------ full run, engine flag

def test_scan_uses_the_native_engine_and_emits_evidence(tmp_path, http_server):
    cfg = cfg_for(tmp_path, native=True, extra_ports=[http_server])
    cfg.scope = Scope.from_dict({"include": ["127.0.0.1/32"]})
    events, snap = scan(cfg, log=lambda *_: None)
    assert snap["_meta"]["engine"] == "native"
    port = snap["hosts"]["127.0.0.1"]["ports"][str(http_server)]
    assert (port["service"], port["basis"]) == ("http", "http-response")
    assert port["confidence"] >= 0.7
    assert snap["native"]["127.0.0.1"]["ports"][str(http_server)]["http"]["status"] == 200
    runs = [e for e in events if e["kind"] == "scan.run"]
    assert {r["data"]["check"]: r["data"]["engine"] for r in runs} == {
        "discovery": "native", "service-detection": "native", "ai-services": "native", "web-exposure": "native"}
    # the inventory event carries capped native evidence in a raw_* field
    host_events = [e for e in changes(None, snap) if e[0] == "scan.host"]
    assert host_events and "raw_native" in host_events[0][4]
    assert json.loads(host_events[0][4]["raw_native"])["engine"] == "native-connect"
