"""Native TLS: the local CA tool, the server context and a real round trip."""
import http.server
import importlib.util
import json
import socket
import ssl
import stat
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))
sys.path.insert(0, str(ROOT / "sensors" / "host"))

from app import tls  # noqa: E402
from photophore_host import config as hostconfig  # noqa: E402
from photophore_sdk import Client  # noqa: E402
from photophore_sdk import tlsclient  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        type(self).seen.append((self.connection.version(), self.connection.cipher()[0]))
        body = json.dumps({"accepted": 1, "duplicates": 0, "rejected": []}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep the test output quiet
        pass


class _TlsServer:
    def __init__(self, cert: Path, key: Path):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        context = tls.server_context(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)


@pytest.fixture()
def material(tmp_path):
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    key, cert = tls.issue_server(directory, "hub", dns_names=["photophore.test"],
                                 ip_addresses=["127.0.0.1"])
    return directory, key, cert


def _key_file(tmp_path) -> Path:
    path = tmp_path / "sensor.key"
    path.write_text("k" * 40 + "\n")
    path.chmod(0o600)
    return path


def test_ca_and_server_certificates_are_private_and_bounded(material):
    directory, key_path, cert_path = material
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE((directory / tls.CA_KEY_NAME).stat().st_mode) == 0o600
    assert stat.S_IMODE(cert_path.stat().st_mode) == 0o644

    ca = x509.load_pem_x509_certificate((directory / tls.CA_CERT_NAME).read_bytes())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca is False
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "photophore.test" in san.get_values_for_type(x509.DNSName)
    days = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
    assert 0 < days <= tls.SERVER_MAX_DAYS
    assert cert.signature_hash_algorithm.name == "sha384"


def test_ca_refuses_to_overwrite_and_to_issue_before_init(tmp_path):
    directory = tmp_path / "tls"
    with pytest.raises(tls.TlsConfigError):
        tls.issue_server(directory, "hub", ip_addresses=["127.0.0.1"])
    tls.init_ca(directory)
    with pytest.raises(tls.TlsConfigError):
        tls.init_ca(directory)
    with pytest.raises(tls.TlsConfigError):
        tls.issue_server(directory, "hub", ip_addresses=["127.0.0.1"], days=398)
    with pytest.raises(tls.TlsConfigError):
        tls.issue_server(directory, "hub")


def test_server_context_is_tls13_only(material):
    _directory, key_path, cert_path = material
    context = tls.server_context(cert_path, key_path)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3


def test_tls_files_from_env_needs_both(tmp_path):
    cert = str(tmp_path / "a.pem")
    key = str(tmp_path / "b.pem")
    assert tls.tls_files_from_env({}) is None
    assert tls.tls_files_from_env({tls.CERT_ENV: cert, tls.KEY_ENV: key}) == (cert, key)
    with pytest.raises(tls.TlsConfigError):
        tls.tls_files_from_env({tls.CERT_ENV: cert})
    with pytest.raises(tls.TlsConfigError):
        tls.tls_files_from_env({tls.KEY_ENV: key})


def test_round_trip_with_pinned_ca_negotiates_tls13(tmp_path, material):
    directory, _key, cert = material
    _Handler.seen = []
    with _TlsServer(cert, directory / "hub.key.pem") as server:
        client = Client(f"https://127.0.0.1:{server.port}", "sensor-1",
                        _key_file(tmp_path), ca_file=directory / tls.CA_CERT_NAME)
        client.health()
        result = client.send()
    assert result["sent"] == 1 and result["pending"] == 0 and "error" not in result
    assert _Handler.seen and _Handler.seen[0][0] == "TLSv1.3"


def test_wrong_ca_is_refused(tmp_path, material):
    directory, _key, cert = material
    other = tmp_path / "other-ca"
    tls.init_ca(other)
    with _TlsServer(cert, directory / "hub.key.pem") as server:
        client = Client(f"https://127.0.0.1:{server.port}", "sensor-1",
                        _key_file(tmp_path), ca_file=other / tls.CA_CERT_NAME)
        client.health()
        result = client.send()
    assert "error" in result
    assert "CERTIFICATE_VERIFY_FAILED" in result["error"]
    assert result["pending"] == 1


def test_tls12_client_is_refused(material):
    directory, _key, cert = material
    with _TlsServer(cert, directory / "hub.key.pem") as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", server.port), timeout=5) as raw:
            with pytest.raises(ssl.SSLError):
                context.wrap_socket(raw, server_hostname="photophore.test")


def test_hostname_must_match(material):
    directory, _key, cert = material
    with _TlsServer(cert, directory / "hub.key.pem") as server:
        context = tlsclient.client_context(directory / tls.CA_CERT_NAME)
        with socket.create_connection(("127.0.0.1", server.port), timeout=5) as raw:
            # 127.0.0.1 is a SAN; "wrong.example" is not.
            with pytest.raises(ssl.SSLCertVerificationError):
                context.wrap_socket(raw, server_hostname="wrong.example")


def test_plaintext_hub_is_refused_off_loopback(tmp_path):
    key = tmp_path / "key"
    key.write_text("secret-value\n")
    key.chmod(0o600)
    path = tmp_path / "host.toml"
    base = (f'[sensor]\nname="host-1"\nhub_url="http://192.168.1.10:8421"\n'
            f'key_file="{key}"\nstate_dir="{tmp_path}"\n')
    path.write_text(base)
    with pytest.raises(ValueError, match="plaintext|https"):
        hostconfig.load(path)
    path.write_text(base.replace("hub_url=", "allow_plaintext=true\nhub_url="))
    assert hostconfig.load(path).allow_plaintext is True


def test_loopback_plaintext_stays_allowed():
    assert tlsclient.check_hub_url("http://127.0.0.1:8421") == "http"
    assert tlsclient.check_hub_url("http://[::1]:8421") == "http"
    assert tlsclient.check_hub_url("https://192.168.1.10:8421") == "https"


def _run_ingest_module():
    spec = importlib.util.spec_from_file_location(
        "run_ingest", ROOT / "scripts" / "run_ingest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ingest_refuses_plaintext_on_a_lan_bind():
    mod = _run_ingest_module()
    with pytest.raises(ValueError, match="plain HTTP on non-loopback"):
        mod.check_tls_for_bind("192.168.1.10", None, False)
    assert mod.check_tls_for_bind("192.168.1.10", None, True) is None
    assert mod.check_tls_for_bind("192.168.1.10", ("cert", "key"), False) is None
    assert mod.check_tls_for_bind("127.0.0.1", None, False) is None


def test_run_ingest_main_refuses_plaintext_lan_without_opt_in(monkeypatch, capsys):
    mod = _run_ingest_module()
    monkeypatch.setenv("PHOTOPHORE_INGEST_BIND", "192.168.1.10")
    monkeypatch.delenv("PHOTOPHORE_INGEST_PORT", raising=False)
    monkeypatch.delenv("PHOTOPHORE_TLS_CERT", raising=False)
    monkeypatch.delenv("PHOTOPHORE_TLS_KEY", raising=False)
    monkeypatch.delenv(mod.ALLOW_PLAINTEXT_ENV, raising=False)
    assert mod.main() == 2
    assert "plain HTTP on non-loopback 192.168.1.10" in capsys.readouterr().err


def test_tlsclient_copies_match_the_sdk():
    # host, honeypot and scanner install without the SDK, so each carries a
    # copy. The copies must stay byte-identical to the SDK module.
    root = Path(__file__).resolve().parent.parent
    sdk = (root / "sdk" / "photophore_sdk" / "tlsclient.py").read_bytes()
    copies = sorted(root.glob("sensors/*/photophore_*/tlsclient.py"))
    assert len(copies) == 3
    for copy in copies:
        assert copy.read_bytes() == sdk, f"{copy} differs from the SDK tlsclient.py"
