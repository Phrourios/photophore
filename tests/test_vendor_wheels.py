"""The vendored ExploitGraph wheel matches its pin and goes into the image."""
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_supply_chain import _check_lock, _entries  # noqa: E402

LOCK = ROOT / "requirements.vendor.lock.txt"
WHEELS = ROOT / "vendor" / "wheels"


def test_vendor_lock_is_hash_pinned():
    problems = _check_lock(LOCK)
    assert not problems, "\n".join(problems)


def test_every_pinned_wheel_is_present_with_the_pinned_hash():
    for name, rest in _entries(LOCK):
        project, version = name.split(" ")[0].split("==")
        stem = project.replace("-", "_")
        wheels = list(WHEELS.glob(f"{stem}-{version}-*.whl"))
        assert len(wheels) == 1, f"expected one wheel for {project} {version}, found {wheels}"
        digest = hashlib.sha256(wheels[0].read_bytes()).hexdigest()
        pinned = {re.search(r"sha256:([0-9a-f]{64})", l).group(1) for l in rest}
        assert digest in pinned, f"{wheels[0].name} sha256 {digest} is not the pinned hash"
        assert digest in (WHEELS / "README.md").read_text()


def test_containerfile_installs_vendor_wheels_offline():
    text = (ROOT / "Containerfile").read_text()
    assert "COPY vendor/wheels/ /tmp/wheels/" in text
    assert ("pip install --require-hashes --no-index --no-deps --find-links /tmp/wheels" in text)
    assert "-r requirements.vendor.lock.txt" in text
    assert "scripts/migrate.py" in text


def test_dockerignore_does_not_drop_vendor():
    lines = (ROOT / ".dockerignore").read_text().split()
    assert "vendor" not in lines and "vendor/" not in lines
