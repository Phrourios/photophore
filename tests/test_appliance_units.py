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


def test_integrations_unit_reaches_configured_hosts():
    # Dogfood 2026-12-15: AF_UNIX only blocked every hypervisor sync.
    # 2026-12-27: the git server integration reads GitHub and Forgejo over
    # HTTPS, so the unit must reach them; app/egress.py still allowlists hosts.
    unit = (Path(__file__).resolve().parent.parent / "deploy" / "appliance"
            / "photophore-integrations.service").read_text()
    families = [ln for ln in unit.splitlines() if ln.startswith("RestrictAddressFamilies=")]
    assert families and "AF_INET" in families[0] and "AF_INET6" in families[0]
    assert "IPAddressDeny=any" not in unit
    assert "0.0.0.0/0" not in unit and "::/0" not in unit


def test_etc_photophore_is_group_readable_by_the_service():
    # Dogfood 2026-12-15: root:root 0750 hid photophore.env and integration
    # configs from the services that run as photophore.
    script = (Path(__file__).resolve().parent.parent / "scripts" / "install-appliance.sh").read_text()
    assert "install -d -m 0750 -o root -g photophore /etc/photophore" in script
    assert script.index("useradd --system") < script.index("-g photophore /etc/photophore")


def test_appliance_installer_generates_and_enables_tls():
    script = (Path(__file__).resolve().parent.parent / "scripts" / "install-appliance.sh").read_text()
    assert "scripts/photophore_ca.py" in script
    assert "PHOTOPHORE_TLS_CERT=$TLS_CERT_FILE" in script
    assert "PHOTOPHORE_TLS_KEY=$TLS_KEY_FILE" in script
    assert "PHOTOPHORE_HTTPS=1" in script
    assert "https://127.0.0.1:$PORT/setup" in script
    assert "sensor.ca_file" in script


def test_user_timers_do_not_miss_their_first_run_after_boot():
    # Dogfood 2026-12-17: after a host rebooted, the user manager started at
    # 10:59 MST, more than 2 minutes after boot. OnBootSec was already past,
    # OnUnitActiveSec had no previous active time, and Persistent= does not
    # apply to monotonic timers, so the code node timer never fired.
    root = Path(__file__).resolve().parent.parent
    for rel in ("deploy/code-node/photophore-code-node.timer",
                "deploy/standalone/photophore-node-sync.timer"):
        text = (root / rel).read_text()
        assert "OnBootSec=" not in text, rel
        assert "OnActiveSec=" in text, rel
        assert "OnUnitActiveSec=15min" in text, rel
        assert "Persistent=" not in text, rel
