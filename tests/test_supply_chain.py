"""Supply-chain checks for the hash-pinned dependency locks.

The locks are the only install path in the container image and in CI.
These tests keep them honest: every package pinned with ==, every
package carrying at least one sha256 hash, and the Containerfile
installing with --require-hashes.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME_LOCK = ROOT / "requirements.lock.txt"
DEV_LOCK = ROOT / "requirements-dev.lock.txt"
REQUIREMENTS = ROOT / "requirements.txt"
CONTAINERFILE = ROOT / "Containerfile"

PKG_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][^ ]*( \\)?$")


def _entries(path: Path) -> list[tuple[str, list[str]]]:
    """Parse a uv lock into (requirement line, continuation lines)."""
    entries: list[tuple[str, list[str]]] = []
    current: list[str] | None = None
    for raw in path.read_text().splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            current = [line]
            entries.append((line, []))
        elif current is not None:
            entries[-1][1].append(line)
    return entries


def _check_lock(path: Path) -> list[str]:
    problems: list[str] = []
    entries = _entries(path)
    if not entries:
        problems.append(f"{path.name}: no package entries found")
    for name, rest in entries:
        if not PKG_LINE.match(name):
            problems.append(f"{path.name}: {name!r} is not a pinned name==version")
            continue
        hashes = [l for l in rest if "--hash=sha256:" in l]
        if not hashes:
            problems.append(f"{path.name}: {name} has no --hash=sha256: line")
    return problems


def test_runtime_lock_is_hash_pinned():
    problems = _check_lock(RUNTIME_LOCK)
    assert not problems, "\n".join(problems)


def test_dev_lock_is_hash_pinned():
    problems = _check_lock(DEV_LOCK)
    assert not problems, "\n".join(problems)


def test_locks_cover_the_requirements_names():
    names = set()
    for raw in REQUIREMENTS.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        names.add(line.split(">=")[0].split("==")[0].strip().lower())
    runtime_names = names - {"pytest"}
    for lock, expected in ((RUNTIME_LOCK, runtime_names), (DEV_LOCK, names)):
        locked = {n.split("==")[0].lower() for n, _ in _entries(lock)}
        missing = expected - locked
        assert not missing, f"{lock.name} is missing {sorted(missing)}"


def test_runtime_lock_has_no_pytest():
    locked = {n.split("==")[0].lower() for n, _ in _entries(RUNTIME_LOCK)}
    assert "pytest" not in locked


def test_containerfile_installs_with_require_hashes():
    text = CONTAINERFILE.read_text()
    assert "pip install --require-hashes -r requirements.lock.txt" in text
    assert "grep -v '^pytest'" not in text


WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SHA_USE = re.compile(r"uses:\s*([\w.-]+/[\w.-]+(?:/[\w.-]+)*)@([0-9a-f]{40})\b")


def test_workflow_actions_are_pinned_by_full_sha():
    assert WORKFLOWS, "no workflow files found"
    problems = []
    for wf in WORKFLOWS:
        text = wf.read_text()
        for line in text.splitlines():
            if "uses:" not in line:
                continue
            if not SHA_USE.search(line):
                problems.append(f"{wf.name}: unpinned action: {line.strip()}")
    assert not problems, "\n".join(problems)


def test_security_workflow_has_the_three_checks():
    text = (ROOT / ".github" / "workflows" / "security.yml").read_text()
    assert "pip-audit --no-deps -r requirements.lock.txt" in text
    assert "ruff check app sensors" in text
    assert "gitleaks git ." in text
    assert "permissions:" in text
    assert "contents: read" in text