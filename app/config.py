"""Instance configuration. Tunables live here; operator choices live in settings."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("NOEYES_DATA", str(BASE_DIR / "data")))
DB_PATH = DATA_DIR / "noeyes.db"
DROPS_DIR = DATA_DIR / "drops"

HOST = "127.0.0.1"
PORT = int(os.environ.get("NOEYES_PORT", "8420"))

SESSION_COOKIE = "noeyes_session"
SESSION_DAYS = 30
BCRYPT_ROUNDS = 12

MIN_PASSWORD_LEN = 10
USERNAME_RE = r"^[a-z0-9_.-]{3,32}$"

# Hosts the server may call through app/egress.py, with the reason.
# Browser egress is a separate, enumerated list (see docs/DESIGN.md).
EGRESS_ALLOWLIST = {
    "haveibeenpwned.com": "HIBP breach API (scorecard email check, watch)",
    "dns.google": "DNS-over-HTTPS resolver (domain posture checks)",
}

# Browser egress the UI must announce before making (host, purpose).
BROWSER_EGRESS = {
    "api.pwnedpasswords.com": "Password breach lookup: only a 5-char SHA-1 prefix is sent (k-anonymity). No password leaves your browser.",
}