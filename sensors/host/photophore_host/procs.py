"""Find the processes that serve the local AI stack, and the names of
secret-looking environment variables on the host.

The sensor reads argv, uid and variable NAMES. It never reads or stores an
environment value.
"""
import os
import re
from dataclasses import dataclass
from pathlib import Path

# Executable names and module names to look for. Matching is by whole name or
# by a name prefix with a dash or a dot, so "lms" does not match "lmsensor".
AI_PATTERNS = (
    "ollama",
    "llama-server",
    "llama-swap",
    "lms",
    "vllm",
    "open-webui",
    "comfyui",
    "jupyter",
)

SECRET_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    uid: int
    pattern: str
    argv: tuple[str, ...]


SECRET_FLAG = re.compile(r"(api[-_]?key|access[-_]?key|token|secret|passw(or)?d|credential|bearer)", re.I)
_URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s]+@")


def redact_argv(argv) -> tuple[str, ...]:
    """argv with secret values replaced. A server started as
    `vllm --api-key sk-...` must not carry that key into an event."""
    out = []
    hide_next = False
    for token in argv:
        token = str(token)
        if hide_next:
            out.append("[redacted]")
            hide_next = False
            continue
        name, sep, _value = token.partition("=")
        if sep and SECRET_FLAG.search(name.lstrip("-")):
            out.append(f"{name}=[redacted]")
            continue
        if SECRET_FLAG.search(name) and token.startswith("-"):
            out.append(token)
            hide_next = not sep
            continue
        out.append(_URL_CREDENTIALS.sub(r"\1[redacted]@", token))
    return tuple(out)


def looks_like_ai(argv: tuple[str, ...]) -> str | None:
    for arg in argv:
        name = os.path.basename(arg).lower().replace("_", "-")
        lowered = arg.lower()
        for pattern in AI_PATTERNS:
            if name == pattern or name == pattern + ".exe" or name.startswith(pattern + "-") \
                    or name.startswith(pattern + ".") or f"/{pattern}/" in lowered:
                return pattern
    return None


PATH_SUFFIXES = ("_FILE", "_PATH", "_DIR", "_DIRECTORY")


def _is_path_reference(name: str, value: bytes) -> bool:
    """A variable that points at a file holds no secret itself.

    True when the name ends in _FILE, _PATH, _DIR or _DIRECTORY (systemd's
    CREDENTIALS_DIRECTORY, TLS_KEY_FILE), or when the value is an absolute path
    that exists on this host (PHOTOPHORE_TLS_KEY=/var/lib/...). The existence
    check keeps a base64 secret that starts with "/" in the list.
    """
    if name.upper().endswith(PATH_SUFFIXES):
        return True
    if not value.startswith(b"/") or len(value) > 4096 or b"\n" in value:
        return False
    try:
        return Path(value.decode("utf-8", "strict")).exists()
    except (UnicodeDecodeError, OSError, ValueError):
        return False


def secret_names(environ: bytes) -> list[str]:
    """Return only the variable names that look secret. Values are dropped."""
    names = []
    for item in environ.split(b"\0"):
        if not item or b"=" not in item:
            continue
        raw_name, value = item.split(b"=", 1)
        name = raw_name.decode("utf-8", "replace")
        if not any(marker in name.upper() for marker in SECRET_MARKERS):
            continue
        if _is_path_reference(name, value):
            continue
        names.append(name[:128])
    return sorted(set(names))


def _pid_dirs(proc_root: Path) -> list[Path]:
    try:
        return sorted((p for p in proc_root.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    except OSError:
        return []


def processes(proc_root: Path = Path("/proc")) -> list[ProcessInfo]:
    found = []
    for pid_dir in _pid_dirs(proc_root):
        try:
            argv = tuple(
                part.decode("utf-8", "replace")
                for part in (pid_dir / "cmdline").read_bytes().split(b"\0")
                if part
            )
        except OSError:
            continue
        if not argv:
            continue
        pattern = looks_like_ai(argv)
        if pattern is None:
            continue
        try:
            uid = pid_dir.stat().st_uid
        except OSError:
            continue
        found.append(ProcessInfo(int(pid_dir.name), uid, pattern, argv))
    return found


def harvest_secret_names(proc_root: Path = Path("/proc")) -> list[str]:
    """Names only, from every process the kernel lets the sensor read."""
    found: set[str] = set()
    for pid_dir in _pid_dirs(proc_root):
        try:
            found.update(secret_names((pid_dir / "environ").read_bytes()))
        except OSError:
            continue
    return sorted(found)
