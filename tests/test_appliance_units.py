"""Hardening baseline for the appliance systemd units."""
from pathlib import Path

import pytest

UNITS = sorted((Path(__file__).resolve().parent.parent / "deploy" / "appliance").glob("*.service"))

REQUIRED = (
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "SystemCallFilter=@system-service",
    "SystemCallArchitectures=native",
    "ProtectProc=invisible",
)


def _service_lines(path: Path) -> set[str]:
    return {line.strip() for line in path.read_text().splitlines()}


def test_units_exist():
    assert len(UNITS) >= 4


@pytest.mark.parametrize("unit", UNITS, ids=lambda p: p.name)
def test_unit_has_hardening_baseline(unit):
    lines = _service_lines(unit)
    missing = [key for key in REQUIRED if key not in lines]
    assert not missing, f"{unit.name} lacks {missing}"


def test_backup_unit_has_no_ip_network():
    lines = _service_lines(UNITS[0].parent / "photophore-backup.service")
    assert "IPAddressDeny=any" in lines
