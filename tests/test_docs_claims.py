"""Claims in the docs must match the code."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_hardware_marks_disk_protection_as_planned():
    text = (ROOT / "docs" / "HARDWARE.md").read_text()
    assert "The hub stops writing before" not in text
    assert "75 percent" in text and "planned" in text.lower()
    assert "STORAGE.md" in text


def test_stated_test_count_is_current():
    stale = ("1122", "1289", "1307", "1308", "1443", "1450", "1452", "1457", "1466", "1492", "1509", "1548", "1598")
    files = [
        ROOT / "README.md",
        ROOT / "docs" / "HARDWARE.md",
        ROOT / "web" / "index.html",
        ROOT / "web" / "data" / "site.json",
    ]
    for path in files:
        text = path.read_text()
        for old in stale:
            assert not re.search(rf"\b{old}\b", text), f"{path.name} still says {old} tests"
    readme = (ROOT / "README.md").read_text()
    hardware = (ROOT / "docs" / "HARDWARE.md").read_text()
    site = json.loads((ROOT / "web" / "data" / "site.json").read_text())
    match = re.search(r"collects (\d+) tests", readme)
    assert match, "README test count line is missing"
    count = match.group(1)
    assert f"{count} tests" in hardware
    assert site["metrics"]["tests"] == count
