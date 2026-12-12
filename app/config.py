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
SESSION_DAYS = 30
BCRYPT_ROUNDS = 12

MIN_PASSWORD_LEN = 10
USERNAME_RE = r"^[a-z0-9_.-]{3,32}$"

# Drop limits
MAX_UPLOAD_BYTES = 200 * 1024 * 1024  # 200 MB ciphertext per drop
KDF_ITERS = 200_000  # PBKDF2-SHA256 iterations for password-linked drops
EXPIRY_CHOICES = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}

# Hosts the server may call through app/egress.py, with the reason.
# Browser egress is a separate, enumerated list (see docs/DESIGN.md).
EGRESS_ALLOWLIST = {
    "haveibeenpwned.com": "HIBP breach API (scorecard email check, watch)",
    "dns.google": "DNS-over-HTTPS resolver (domain posture checks)",
    "api.osv.dev": "OSV advisories for the package versions the scanner saw (ExploitGraph integration)",
}

# Optional alert webhook. The operator sets it, never the UI, so an admin
# session cannot turn the hub into a request proxy. Only https is accepted.
ALERT_WEBHOOK = os.environ.get("PHOTOPHORE_ALERT_WEBHOOK", "").strip()
if ALERT_WEBHOOK:
    _parts = urlsplit(ALERT_WEBHOOK)
    if _parts.scheme == "https" and _parts.hostname:
        EGRESS_ALLOWLIST.setdefault(
            _parts.hostname, "alert webhook (PHOTOPHORE_ALERT_WEBHOOK)"
        )

# Browser egress the UI must announce before making (host, purpose).
BROWSER_EGRESS = {
    "api.pwnedpasswords.com": "Password breach lookup: only a 5-char SHA-1 prefix is sent (k-anonymity). No password leaves your browser.",
}