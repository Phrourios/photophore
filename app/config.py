"""Instance configuration. Tunables live here; operator choices live in settings."""
import os
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PHOTOPHORE_DATA", str(BASE_DIR / "data")))
DB_PATH = DATA_DIR / "photophore.db"
DROPS_DIR = DATA_DIR / "drops"

HOST = "127.0.0.1"
PORT = int(os.environ.get("PHOTOPHORE_PORT", "8420"))

SESSION_COOKIE = "photophore_session"
SECURE_SESSION_COOKIE = "__Host-photophore_session"
# Set PHOTOPHORE_HTTPS=1 when the hub itself terminates TLS. The request
# scheme is checked too, so a reverse proxy that sets X-Forwarded-Proto works.
HTTPS_ONLY = os.environ.get("PHOTOPHORE_HTTPS", "").strip().lower() in ("1", "true", "yes", "on")
# Set when a local reverse proxy (tailscale serve, Caddy on the same host)
# sits in front of the loopback bind. Only then does a loopback peer's
# X-Forwarded-For header name the real client. Off by default so a LAN
# client cannot spoof its address.
TRUST_PROXY = os.environ.get("PHOTOPHORE_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
SESSION_IDLE_USER_MINUTES = 15
SESSION_IDLE_ADMIN_MINUTES = 10
SESSION_ABSOLUTE_HOURS = 12
BCRYPT_ROUNDS = 12

# Login throttle: lock after this many failures inside the window.
LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_MINUTES = 15

MIN_PASSWORD_LEN = 15
USERNAME_RE = r"^[a-z0-9_.-]{3,32}$"

# Drop limits
MAX_UPLOAD_BYTES = 200 * 1024 * 1024  # 200 MB ciphertext per drop
KDF_ITERS = 600_000  # PBKDF2-SHA256 iterations for new password-linked drops; existing drops keep their stored count
EXPIRY_CHOICES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}

# Hosts the server may call through app/egress.py, with the reason.
# Browser egress is a separate, enumerated list (see docs/DESIGN.md).
EGRESS_ALLOWLIST = {
    "haveibeenpwned.com": "HIBP breach API (scorecard email check, watch)",
    "dns.google": "DNS-over-HTTPS resolver (domain posture checks)",
    "api.osv.dev": "OSV advisories for the package versions the scanner saw (ExploitGraph integration)",
    "api.github.com": "GitHub read-only integration (PHOTOPHORE_GIT_GITHUB_TOKEN)",
}

def webhook_parts(value: str):
    """(host[:port], path with query) for a valid https webhook, else None.

    Userinfo is refused, so a URL cannot smuggle credentials past the
    allowlist. The port is kept: https://host:8443 is a different host to the
    egress check than https://host.
    """
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return None
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, path


# Optional alert webhook. The operator sets it, never the UI, so an admin
# session cannot turn the hub into a request proxy. Only https is accepted;
# an invalid value is disabled rather than queued forever.
_raw_webhook = os.environ.get("PHOTOPHORE_ALERT_WEBHOOK", "").strip()
ALERT_WEBHOOK = _raw_webhook if _raw_webhook and webhook_parts(_raw_webhook) else ""
if ALERT_WEBHOOK:
    EGRESS_ALLOWLIST.setdefault(
        webhook_parts(ALERT_WEBHOOK)[0],
        "alert webhook (PHOTOPHORE_ALERT_WEBHOOK)",
    )

# Optional alert channel config (TOML, mode 0640 or stricter). The file
# holds no secrets: each secret is named by a *_file key. Channel hosts join
# EGRESS_ALLOWLIST from that file only (app/alert_channels).
ALERT_CHANNELS = os.environ.get("PHOTOPHORE_ALERT_CHANNELS", "").strip()

# Optional hypervisor integration config (TOML, mode 0640 or stricter). The
# file holds no secrets: each token is named by a token_file key. Endpoint
# hosts join EGRESS_ALLOWLIST from that file only (app/hypervisors).
HYPERVISORS = os.environ.get("PHOTOPHORE_HYPERVISORS", "").strip()

# Browser egress the UI must announce before making (host, purpose).
BROWSER_EGRESS = {
    "api.pwnedpasswords.com": "Password breach lookup: only a 5-char SHA-1 prefix is sent (k-anonymity). No password leaves your browser.",
}