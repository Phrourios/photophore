"""Key wrapping: AES-256-GCM under a key-encryption key (KEK) that lives
outside the database.

The hub stores every secret it can unwrap as one versioned string:

    v1:<base64 nonce>:<base64 ciphertext>

The KEK is 32 random bytes in a file the database never points at. Path
resolution, in order:

1. ``$CREDENTIALS_DIRECTORY/photophore.kek`` (systemd-creds), when set.
2. ``$PHOTOPHORE_KEK_FILE``, when set.
3. ``~/.config/photophore/hub.kek`` (user install default).

The file must be mode 0600. The hub refuses to start when the mode lets
group or other in, when the file holds the wrong number of bytes, or when
a wrapped value does not open.

Every wrap binds the value to a purpose string with GCM associated data,
for example ``sensor_key:4`` or ``user_secret:2:hibp_api_key``. A wrapped
value copied to another row or another purpose fails to open.

This module owns every AES call in the hub. Nothing here logs or prints a
key. See docs/SECURITY.md, "Key wrapping and rotation".
"""
import base64
import os
import secrets
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CREDENTIALS_DIR_ENV = "CREDENTIALS_DIRECTORY"
CREDENTIALS_NAME = "photophore.kek"
KEK_ENV = "PHOTOPHORE_KEK_FILE"
DEFAULT_KEK = Path(".config/photophore/hub.kek")
KEK_BYTES = 32
NONCE_BYTES = 12
VERSION = "v1"


class KeystoreError(Exception):
    """The KEK is missing, has a wrong mode or size, or a value will not open."""


def kek_path() -> Path:
    creds = os.environ.get(CREDENTIALS_DIR_ENV, "").strip()
    if creds:
        return Path(creds) / CREDENTIALS_NAME
    env = os.environ.get(KEK_ENV, "").strip()
    if env:
        return Path(env)
    return Path.home() / DEFAULT_KEK


def create_kek(path: Path | str) -> bytes:
    """Write a new random KEK with mode 0600. Refuses an existing file."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    kek = secrets.token_bytes(KEK_BYTES)
    # Write the whole key to a private temp file, then link it into place.
    # link() fails when the target exists, so a second process that starts
    # at the same moment never reads a half-written key.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, kek)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return kek


def _check_mode(path: Path) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise KeystoreError(
            f"refusing to use {path}: mode {mode:04o} allows group or other access; "
            f"run chmod 600 {path}"
        )


def load_kek(path: Path | str | None = None) -> bytes:
    """Read the KEK, creating it with mode 0600 on first use."""
    path = kek_path() if path is None else Path(path)
    if not path.exists():
        try:
            create_kek(path)
        except FileExistsError:
            pass  # another process won the race; read what it wrote
    _check_mode(path)
    data = path.read_bytes()
    if len(data) != KEK_BYTES:
        raise KeystoreError(f"{path}: expected {KEK_BYTES} bytes, found {len(data)}")
    return data


class KeyStore:
    """Wrap and unwrap values under one KEK. A wrong purpose or a copied
    database raises KeystoreError and never returns a value."""

    def __init__(self, kek: bytes):
        if len(kek) != KEK_BYTES:
            raise KeystoreError(f"KEK must be {KEK_BYTES} bytes, got {len(kek)}")
        self._aes = AESGCM(kek)

    def wrap(self, value: str, purpose: str) -> str:
        nonce = os.urandom(NONCE_BYTES)
        ct = self._aes.encrypt(nonce, value.encode(), purpose.encode())
        return "{}:{}:{}".format(
            VERSION,
            base64.b64encode(nonce).decode(),
            base64.b64encode(ct).decode(),
        )

    def unwrap(self, stored: str, purpose: str) -> str:
        parts = stored.split(":") if isinstance(stored, str) else []
        if len(parts) != 3 or parts[0] != VERSION:
            raise KeystoreError("value is not a wrapped v1 value; plaintext secrets are not accepted")
        try:
            nonce = base64.b64decode(parts[1], validate=True)
            ct = base64.b64decode(parts[2], validate=True)
        except (ValueError, TypeError) as exc:
            raise KeystoreError("wrapped value is malformed") from exc
        if len(nonce) != NONCE_BYTES:
            raise KeystoreError("wrapped value has a wrong nonce size")
        try:
            return self._aes.decrypt(nonce, ct, purpose.encode()).decode()
        except (InvalidTag, ValueError) as exc:
            raise KeystoreError(
                "value does not open: wrong KEK, wrong purpose, or the row changed"
            ) from exc


def is_wrapped(value) -> bool:
    return isinstance(value, str) and value.startswith(VERSION + ":")


_store: KeyStore | None = None
_store_path: Path | None = None


def get_store() -> KeyStore:
    """The store for the current KEK path. Cached; reset() drops the cache."""
    global _store, _store_path
    path = kek_path()
    if _store is None or _store_path != path:
        _store = KeyStore(load_kek(path))
        _store_path = path
    return _store


def reset() -> None:
    global _store, _store_path
    _store = None
    _store_path = None