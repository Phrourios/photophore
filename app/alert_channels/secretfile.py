"""Read alert secret files with owner-only permissions.

The same checks as the sensor secret-file helper (sdk/photophore_sdk/
secretfile.py): open refuses symlinks and does not block on a FIFO, the file
must be regular, group and other permission bits must be clear, and the
content must be small UTF-8 text that is not empty. The hub keeps its own
copy because it never imports the SDK.
"""
import errno
import os
import stat


class SecretFileError(ValueError):
    """A secret file is missing, a symlink, not regular, too wide, or bad."""


def read_secret_file(value, name: str, limit: int = 8192) -> str:
    path = str(value)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecretFileError(f"{name} {path} is a symlink") from None
        raise SecretFileError(f"{name} {path} cannot be read ({exc.strerror or exc})") from None
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise SecretFileError(f"{name} {path} is not a regular file")
        if stat.S_IMODE(mode) & 0o077:
            raise SecretFileError(
                f"{name} {path} must not be readable by group or others (mode 0600 or stricter)")
        chunks, remaining = [], limit + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise SecretFileError(f"{name} {path} cannot be read ({exc.strerror or exc})") from None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > limit:
        raise SecretFileError(f"{name} {path} is larger than {limit} bytes")
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise SecretFileError(f"{name} {path} is not UTF-8 text") from None
    if not text:
        raise SecretFileError(f"{name} {path} is empty")
    return text
