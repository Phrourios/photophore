"""State, locking and the SDK outbox for the Wazuh bridge.

Wazuh integratord starts one process per matching alert, and several alerts
can be in flight at once. Every state read-modify-write runs under an
exclusive `flock`, so two alerts cannot both send the first finding for the
same rule.

State and outbox are owner-only files in an owner-only directory. Writes are
atomic: a crash leaves the previous file, never half a line.
"""
import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path

MODE_DIR = 0o700
MODE_FILE = 0o600
MAX_STATE_BYTES = 1024 * 1024
MAX_OUTBOX_BYTES = 32 * 1024 * 1024


class StateError(RuntimeError):
    """The state directory or file could not be used."""


def ensure_dir(path) -> Path:
    path = Path(path)
    try:
        path.mkdir(parents=True, exist_ok=True, mode=MODE_DIR)
        os.chmod(path, MODE_DIR)
    except OSError as exc:
        raise StateError(f"state_dir {path} is not usable ({exc.strerror})") from None
    return path


@contextmanager
def lock(state_dir):
    """Exclusive lock for one state transaction."""
    state_dir = ensure_dir(state_dir)
    path = state_dir / "wazuh.lock"
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, MODE_FILE)
        os.chmod(path, MODE_FILE)
    except OSError as exc:
        raise StateError(f"lock file {path} is not usable ({exc.strerror})") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load(path) -> dict:
    """Read state under a size cap. A corrupt or oversized file is moved
    aside, not fatal."""
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return {"version": 1, "open": {}}
    except OSError as exc:
        raise StateError(f"state file {path} could not be read ({exc.strerror})") from None
    if len(raw) > MAX_STATE_BYTES:
        quarantine(path)
        return {"version": 1, "open": {}}
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        quarantine(path)
        return {"version": 1, "open": {}}
    if not isinstance(value, dict) or not isinstance(value.get("open"), dict):
        quarantine(path)
        return {"version": 1, "open": {}}
    return value


def quarantine(path) -> None:
    path = Path(path)
    try:
        os.replace(path, path.with_suffix(".corrupt"))
    except OSError as exc:
        raise StateError(
            f"state file {path} is corrupt and cannot be moved ({exc.strerror})"
        ) from None


def _write_text(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, MODE_FILE)
        os.chmod(tmp, MODE_FILE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, MODE_FILE)
    except OSError as exc:
        raise StateError(f"{path} could not be written ({exc.strerror})") from None


def save(path, value: dict) -> None:
    _write_text(Path(path), json.dumps(value, sort_keys=True))


def secure(path) -> None:
    """Best-effort owner-only mode on a file we just wrote."""
    try:
        os.chmod(path, MODE_FILE)
    except OSError:
        return


def trim_outbox(path, max_rows: int) -> int:
    """Keep the newest `max_rows` event lines. Returns the number dropped.

    The read is capped at MAX_OUTBOX_BYTES from the end, so an oversized
    file cannot fill RAM; the oldest events go first.
    """
    path = Path(path)
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - MAX_OUTBOX_BYTES)
            handle.seek(start)
            blob = handle.read()
    except FileNotFoundError:
        return 0
    except OSError as exc:
        raise StateError(f"outbox {path} could not be read ({exc.strerror})") from None
    text = blob.decode("utf-8", "replace")
    if start:
        text = text.split("\n", 1)[-1]  # the cap can cut the first line
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) <= max_rows:
        return 0
    keep = lines[-max_rows:]
    valid = []
    for line in keep:
        try:
            json.loads(line)
        except ValueError:
            continue
        valid.append(line)
    _write_text(path, "\n".join(valid) + ("\n" if valid else ""))
    return len(lines) - len(valid)
