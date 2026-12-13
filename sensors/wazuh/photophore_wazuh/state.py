"""State, locking and the SDK outbox for the Wazuh bridge.

Wazuh integratord starts one process per matching alert, and several alerts
plus the heartbeat timer can run at once. Every transaction that touches
state or the outbox holds one exclusive `flock` for its whole length,
including the hub push, so events cannot be lost or the outbox torn by a
second writer.

State and outbox are owner-only files in an owner-only directory. Reads and
writes use `O_NOFOLLOW`, so a planted symlink is refused instead of followed
with root's rights. Writes are atomic: a crash leaves the previous file.
"""
import errno
import fcntl
import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path

MODE_DIR = 0o700
MODE_FILE = 0o600
MAX_STATE_BYTES = 1024 * 1024
MAX_OUTBOX_BYTES = 32 * 1024 * 1024
MAX_OPEN_ROWS = 5000


class StateError(RuntimeError):
    """The state directory or file could not be used."""


def ensure_dir(path) -> Path:
    path = Path(path)
    if path.is_symlink():
        raise StateError(f"state_dir {path} is a symlink")
    try:
        path.mkdir(parents=True, exist_ok=True, mode=MODE_DIR)
        os.chmod(path, MODE_DIR)
    except OSError as exc:
        raise StateError(f"state_dir {path} is not usable ({exc.strerror})") from None
    return path


@contextmanager
def lock(state_dir):
    """Exclusive lock for one state and outbox transaction. Never nest it."""
    state_dir = ensure_dir(state_dir)
    path = state_dir / "wazuh.lock"
    fd = -1
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, MODE_FILE)
        os.chmod(path, MODE_FILE)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        if exc.errno == errno.ELOOP:
            raise StateError(f"lock file {path} is a symlink") from None
        raise StateError(f"lock file {path} is not usable ({exc.strerror})") from None
    try:
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _open_read(path):
    """Open a file for reading without following a symlink."""
    try:
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StateError(f"{path} is a symlink") from None
        raise


def _read_fd(fd, limit: int) -> bytes:
    chunks, remaining = [], limit
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_head(path, limit: int) -> bytes:
    fd = _open_read(path)
    try:
        return _read_fd(fd, limit + 1)
    finally:
        os.close(fd)


def _last_seen(entry) -> float:
    try:
        return float(entry.get("last_sent"))
    except (TypeError, ValueError, AttributeError):
        return float("-inf")


def cap_rows(value: dict) -> int:
    """Drop the oldest open rows above MAX_OPEN_ROWS. Returns the count."""
    rows = value.get("open")
    if not isinstance(rows, dict) or len(rows) <= MAX_OPEN_ROWS:
        return 0
    ordered = sorted(rows.items(), key=lambda item: _last_seen(item[1]))
    dropped = len(rows) - MAX_OPEN_ROWS
    for key, _entry in ordered[:dropped]:
        rows.pop(key, None)
    return dropped


def load(path) -> dict:
    """Read state under a size cap. A corrupt, oversized or symlinked file is
    moved aside or refused, never fatal to the caller."""
    path = Path(path)
    try:
        raw = _read_head(path, MAX_STATE_BYTES)
    except FileNotFoundError:
        return {"version": 1, "open": {}}
    except OSError as exc:
        raise StateError(f"state file {path} could not be read ({exc.strerror})") from None
    if len(raw) > MAX_STATE_BYTES:
        quarantine(path)
        return {"version": 1, "open": {}}
    try:
        value = json.loads(raw.decode("utf-8"))
    except ValueError:
        quarantine(path)
        return {"version": 1, "open": {}}
    if not isinstance(value, dict) or not isinstance(value.get("open"), dict):
        quarantine(path)
        return {"version": 1, "open": {}}
    dropped = cap_rows(value)
    if dropped:
        _log(f"state: dropped {dropped} old open rows")
    return value


def quarantine(path) -> None:
    path = Path(path)
    try:
        os.replace(path, path.with_suffix(".corrupt"))
    except OSError as exc:
        raise StateError(
            f"state file {path} is corrupt and cannot be moved ({exc.strerror})"
        ) from None


def _encoded_size(text: str) -> int:
    return len(text.encode("utf-8"))


def _write_text(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, MODE_FILE)
        os.fchmod(fd, MODE_FILE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        raise StateError(f"{path} could not be written ({exc.strerror})") from None


def save(path, value: dict) -> None:
    """Write state, staying under the load cap.

    A state file over MAX_STATE_BYTES would be quarantined on the next read
    and every open finding would be lost. Drop the oldest open rows until
    the serialized form fits; if one row alone is too large, refuse to write
    instead of leaving a file the next load rejects.
    """
    cap_rows(value)
    rows = value.get("open")
    text = json.dumps(value, sort_keys=True)
    dropped = 0
    while _encoded_size(text) > MAX_STATE_BYTES and isinstance(rows, dict) and rows:
        ordered = sorted(rows.items(), key=lambda item: _last_seen(item[1]))
        step = max(1, len(rows) // 10)
        for key, _entry in ordered[:step]:
            rows.pop(key, None)
        dropped += len(ordered[:step])
        text = json.dumps(value, sort_keys=True)
    if dropped:
        _log(f"state: dropped {dropped} open rows to fit {MAX_STATE_BYTES} bytes")
    if _encoded_size(text) > MAX_STATE_BYTES:
        raise StateError(f"state is larger than {MAX_STATE_BYTES} bytes")
    _write_text(Path(path), text)


def secure(path) -> None:
    """Put the owner-only mode on a file we just wrote.

    The mode is set through a descriptor opened with O_NOFOLLOW, so there is
    no check-then-chmod window and a symlink is never followed.
    """
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StateError(f"outbox {path} is a symlink") from None
        return
    try:
        os.fchmod(fd, MODE_FILE)
    except OSError:
        return
    finally:
        os.close(fd)


def _log(message: str) -> None:
    print(f"photophore-wazuh: {message}", file=sys.stderr)


def trim_outbox(path, max_rows: int) -> int:
    """Keep at most `max_rows` events, clears last. Returns the count dropped.

    The oldest findings go first so a queued `ext.clear` survives a hub
    outage and can still resolve its finding. Only when nothing but clears
    is left do the oldest clears go. The read is capped from the end so an
    oversized file cannot fill RAM.
    """
    path = Path(path)
    try:
        fd = _open_read(path)
    except FileNotFoundError:
        return 0
    except OSError as exc:
        raise StateError(f"outbox {path} could not be read ({exc.strerror})") from None
    try:
        size = os.lseek(fd, 0, os.SEEK_END)
        start = max(0, size - MAX_OUTBOX_BYTES)
        os.lseek(fd, start, os.SEEK_SET)
        blob = _read_fd(fd, MAX_OUTBOX_BYTES)
    except OSError as exc:
        raise StateError(f"outbox {path} could not be read ({exc.strerror})") from None
    finally:
        os.close(fd)
    text = blob.decode("utf-8", "replace")
    if start:
        text = text.split("\n", 1)[-1]  # the byte cap can cut the first line
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) <= max_rows:
        return 0

    rows = []
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        rows.append((line, event if isinstance(event, dict) else None))
    overflow = len(rows) - max_rows
    drop = set()
    for index, (_line, event) in enumerate(rows):  # oldest first
        if overflow <= 0:
            break
        if event is None or event.get("kind") != "ext.clear":
            drop.add(index)
            overflow -= 1
    if overflow:
        for index in range(len(rows)):
            if overflow <= 0:
                break
            if index not in drop:
                drop.add(index)
                overflow -= 1
    kept = [line for index, (line, _event) in enumerate(rows) if index not in drop]
    _write_text(path, "\n".join(kept) + ("\n" if kept else ""))
    return len(drop)
