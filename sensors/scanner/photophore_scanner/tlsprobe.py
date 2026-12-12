"""One TLS handshake against an in-scope host: protocol, cipher, certificate.

Read-only: no certificate verification, no credentials and no HTTP request.
Every certificate field is remote-controlled text, so it belongs in a
`raw_*` event field and never in `summary` or `target`.
"""
import socket
import ssl
from datetime import datetime, timezone

try:
    from cryptography import x509
except ImportError:  # cryptography is a runtime dependency; never fail a scan over it
    x509 = None

MAX_TEXT = 200


def _clean(value) -> str:
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text[:MAX_TEXT]


def _cert_summary(der: bytes) -> dict:
    """Subject, issuer, SANs and expiry, or {} when cryptography cannot read it."""
    if not der or x509 is None:
        return {}
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return {}
    out = {
        "subject": _clean(cert.subject.rfc4514_string()),
        "issuer": _clean(cert.issuer.rfc4514_string()),
        "sans": [],
        "expired": False,
    }
    try:
        out["not_after"] = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        out["expired"] = cert.not_valid_after_utc < datetime.now(timezone.utc)
    except (ValueError, AttributeError):
        out["not_after"] = ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        out["sans"] = [_clean(name.value) for name in san][:50]
    except (x509.ExtensionNotFound, ValueError):
        pass
    return out


def summarize(ip: str, port: int, timeout: float = 4.0) -> dict:
    """Handshake once and return a certificate and cipher summary.

    The result is evidence, not a verdict: `expired` and a protocol name say
    what the host showed, not whether it is safe.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        raw = socket.create_connection((ip, port), timeout)
    except OSError as exc:
        return {"ok": False, "error": _clean(exc)}
    try:
        with context.wrap_socket(raw, server_hostname=ip) as conn:
            der = conn.getpeercert(binary_form=True)
            cipher = conn.cipher() or ("", "", 0)
            return {
                "ok": True,
                "protocol": conn.version() or "",
                "cipher": {"name": _clean(cipher[0]), "bits": int(cipher[2] or 0)},
                "certificate": _cert_summary(der),
            }
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"ok": False, "error": _clean(exc)}
    finally:
        try:
            raw.close()
        except OSError:
            pass
