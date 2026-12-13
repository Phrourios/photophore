"""TLS for a sensor that pushes batches to the hub. Standard library only.

The same file ships with the SDK and with the standalone sensors (host,
honeypot, scanner) that install without the SDK; keep the copies identical.

Rules:

- ``https://`` hub URLs are verified against the CA in ``ca_file``, with
  hostname checking on and TLS 1.3 as the floor.
- ``http://`` is accepted only for a loopback hub, or when the operator sets
  ``allow_plaintext = true``. The second case logs a warning on every load.
- Signing is not touched here. TLS is a second layer under the HMAC.
"""
import ipaddress
import logging
import ssl
import urllib.parse

MIN_TLS = ssl.TLSVersion.TLSv1_3
LOOPBACK_NAMES = frozenset({"localhost"})

LOGGER = logging.getLogger("photophore.sensor")


def is_loopback_host(hostname) -> bool:
    """True for localhost, 127.0.0.0/8 and ::1. Not for a LAN or public IP."""
    if not hostname:
        return False
    host = str(hostname).strip("[]").lower()
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def client_context(ca_file=None) -> ssl.SSLContext:
    """TLS 1.3 client context. With a CA file, only that CA is trusted."""
    if ca_file:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cafile=str(ca_file))
    else:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.minimum_version = MIN_TLS
    return context


def check_hub_url(hub_url: str, allow_plaintext: bool = False) -> str:
    """Return the scheme, or raise ValueError for a refused plaintext hub.

    ``hub_url`` has already been parsed by the sensor config; this is the one
    place that decides whether sending to it is allowed.
    """
    parts = urllib.parse.urlsplit(str(hub_url))
    if parts.scheme == "https":
        return "https"
    if parts.scheme != "http":
        raise ValueError("sensor.hub_url must be an http or https URL")
    if is_loopback_host(parts.hostname):
        return "http"
    if not allow_plaintext:
        raise ValueError(
            "sensor.hub_url uses http to a non-loopback host; use https with "
            "sensor.ca_file, or set sensor.allow_plaintext = true to accept "
            "cleartext on the LAN"
        )
    LOGGER.warning("sensor.hub_url %s is plain HTTP on the LAN; batches cross "
                   "the network in cleartext", hub_url)
    return "http"


def context_for(hub_url: str, ca_file=None) -> ssl.SSLContext | None:
    """A client context for an https hub, else None (plain HTTP)."""
    if urllib.parse.urlsplit(str(hub_url)).scheme == "https":
        return client_context(ca_file)
    return None
