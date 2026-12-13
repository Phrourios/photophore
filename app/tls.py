"""Native TLS for the ingest app and the hub UI, plus the local CA helpers.

The server stays on plain HTTP unless both env vars are set:

- ``PHOTOPHORE_TLS_CERT``: PEM certificate chain, leaf first.
- ``PHOTOPHORE_TLS_KEY``: PEM private key for the leaf.

When set, the socket serves TLS 1.3 only. Plain HTTP remains the default so
an existing install keeps working. The local CA is made with
``scripts/photophore_ca.py`` (``init`` then ``issue``).

``cryptography`` is only imported by the CA helpers, so the server path needs
the standard library alone.
"""
import logging
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

CERT_ENV = "PHOTOPHORE_TLS_CERT"
KEY_ENV = "PHOTOPHORE_TLS_KEY"

CA_KEY_NAME = "ca.key.pem"
CA_CERT_NAME = "ca.crt.pem"
CA_DAYS = 3650
SERVER_MAX_DAYS = 397

LOGGER = logging.getLogger("photophore.tls")


class TlsConfigError(ValueError):
    """The TLS environment or a certificate request is not usable."""


def tls_files_from_env(environ=None) -> tuple[str, str] | None:
    """Return (cert, key) when both env vars are set, else None.

    One set without the other is a mistake, never a silent fall back to
    plain HTTP.
    """
    env = os.environ if environ is None else environ
    cert = (env.get(CERT_ENV) or "").strip()
    key = (env.get(KEY_ENV) or "").strip()
    if cert and key:
        return cert, key
    if cert or key:
        missing = KEY_ENV if cert else CERT_ENV
        raise TlsConfigError(f"{missing} is not set; set both {CERT_ENV} and {KEY_ENV}")
    return None


class _LoggedSslObject:
    """SSLObject proxy that logs the negotiated protocol once per connection.

    Python 3.15 adds ``SSLSocket.group()``. On 3.14 the group is not exposed,
    so the log line carries the protocol and cipher and says so.
    """

    def __init__(self, obj):
        self._obj = obj
        self._logged = False

    def __getattr__(self, name):
        return getattr(self._obj, name)

    def do_handshake(self):
        result = self._obj.do_handshake()
        if not self._logged:
            self._log()
        return result

    def _log(self) -> None:
        self._logged = True
        try:
            version = self._obj.version()
            cipher = self._obj.cipher()
        except (ValueError, AttributeError):
            return
        cipher_name = cipher[0] if cipher else "unknown cipher"
        group = getattr(self._obj, "group", None)
        group_name = group() if callable(group) else None
        if group_name:
            LOGGER.info("TLS connection: %s %s group %s", version, cipher_name, group_name)
        else:
            LOGGER.info("TLS connection: %s %s (key-exchange group not exposed on "
                        "this Python; see SSLSocket.group in 3.15)", version, cipher_name)


class _LoggingContext(ssl.SSLContext):
    """Server context that wraps SSLObject so a handshake is logged once."""

    def wrap_bio(self, *args, **kwargs):  # noqa: D102 - ssl API
        return _LoggedSslObject(super().wrap_bio(*args, **kwargs))


def _ensure_log_handler() -> None:
    """Give the per-connection log somewhere to go when nothing else is set.

    uvicorn configures only its own loggers, so an INFO record from this
    module would otherwise be dropped by the root lastResort handler.
    """
    if LOGGER.handlers or logging.getLogger().handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    LOGGER.addHandler(handler)
    LOGGER.setLevel(logging.INFO)


def server_context(certfile, keyfile) -> ssl.SSLContext:
    """TLS 1.3 server context for the ingest app and the hub UI."""
    _ensure_log_handler()
    context = _LoggingContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Hybrid post-quantum key exchange (X25519MLKEM768) comes from OpenSSL
    # 3.5 and later as the default group list; do not pin it here.
    context.options |= ssl.OP_NO_COMPRESSION
    context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
    return context


def uvicorn_context_factory(config, default_factory):  # noqa: ARG001 - uvicorn API
    """uvicorn ``ssl_context_factory``: 1.3 only and a per-connection log."""
    return server_context(config.ssl_certfile, config.ssl_keyfile)


# --------------------------------------------------------------- local CA


def _write(path: Path, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _pem_private(key) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _pem_cert(cert) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.PEM)


def _new_key():
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.generate_private_key(ec.SECP384R1())


def ca_paths(directory: Path) -> tuple[Path, Path]:
    return Path(directory) / CA_KEY_NAME, Path(directory) / CA_CERT_NAME


def init_ca(directory, days: int = CA_DAYS) -> tuple[Path, Path]:
    """Create an ECDSA P-384 CA key and self-signed certificate.

    Returns (key_path, cert_path). Keys are mode 0600 and never printed.
    Existing files are never overwritten.
    """
    if not 1 <= days <= CA_DAYS:
        raise TlsConfigError(f"CA lifetime must be 1 to {CA_DAYS} days")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    key_path, cert_path = ca_paths(directory)
    for path in (key_path, cert_path):
        if path.exists():
            raise TlsConfigError(f"{path} exists; keep the current CA or remove it by hand")

    key = _new_key()
    now = datetime.now(timezone.utc)
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Photophore"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Photophore local CA"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                          content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False,
                          encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
        .sign(key, hashes.SHA384())
    )

    _write(key_path, _pem_private(key), 0o600)
    _write(cert_path, _pem_cert(cert), 0o644)
    return key_path, cert_path


def issue_server(directory, name: str, dns_names=(), ip_addresses=(), days: int = 90,
                 force: bool = False) -> tuple[Path, Path]:
    """Issue a P-384 server certificate signed by the local CA.

    SANs come from ``dns_names`` and ``ip_addresses``. Returns
    (key_path, cert_path). The key is mode 0600 and never printed.
    """
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    if not 1 <= days <= SERVER_MAX_DAYS:
        raise TlsConfigError(f"server certificate lifetime must be 1 to {SERVER_MAX_DAYS} days")
    if not name or len(name) > 40 or not all(c.isalnum() or c in "-_" for c in name):
        raise TlsConfigError("certificate name must be 1 to 40 letters, digits, dash or underscore")
    if name.lower() == "ca":
        raise TlsConfigError("certificate name must not be 'ca'")
    if not dns_names and not ip_addresses:
        raise TlsConfigError("give at least one --dns or --ip name for the certificate")

    directory = Path(directory)
    ca_key_path, ca_cert_path = ca_paths(directory)
    if not (ca_key_path.exists() and ca_cert_path.exists()):
        raise TlsConfigError(f"no CA in {directory}; run the init command first")

    with open(ca_key_path, "rb") as handle:
        ca_key = serialization.load_pem_private_key(handle.read(), password=None)
    with open(ca_cert_path, "rb") as handle:
        ca_cert = x509.load_pem_x509_certificate(handle.read())

    sans: list[x509.GeneralName] = [x509.DNSName(str(d)) for d in dns_names]
    for value in ip_addresses:
        sans.append(x509.IPAddress(ipaddress.ip_address(str(value))))

    key_path = directory / f"{name}.key.pem"
    cert_path = directory / f"{name}.crt.pem"
    if not force:
        for path in (key_path, cert_path):
            if path.exists():
                raise TlsConfigError(f"{path} exists; pass --force to replace it")

    key = _new_key()
    now = datetime.now(timezone.utc)
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Photophore"),
        x509.NameAttribute(NameOID.COMMON_NAME, name),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False,
                          encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA384())
    )

    if force:
        key_path.unlink(missing_ok=True)
        cert_path.unlink(missing_ok=True)
    _write(key_path, _pem_private(key), 0o600)
    _write(cert_path, _pem_cert(cert), 0o644)
    return key_path, cert_path
