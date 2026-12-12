"""End-to-end exposure proof: run scripts/smoke.py and require exit 0."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_smoke_proves_the_exposure_path():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "smoke.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output
    assert "smoke: all checks passed" in output
    assert "6 of 6 services identified" in output
