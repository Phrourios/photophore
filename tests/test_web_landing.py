"""Static checks for the photophore.dev landing page."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"


def site():
    return json.loads((WEB / "data" / "site.json").read_text(encoding="utf-8"))


def index():
    return (WEB / "index.html").read_text(encoding="utf-8")


def test_landing_header_shows_the_released_version():
    data = site()
    assert data["version"] == "v0.3.0"
    html = index()
    assert '<span class="version-tag">v0.3.0</span>' in html
    assert '<span class="version-tag">v0.4.0rc' not in html


def test_landing_marks_rc_only_features():
    data = site()
    tiers = {row["tier"]: row["adds"] for row in data["tiers"]}
    assert "0.4 rc" in tiers["Intermediate"]
    assert "0.4 rc" in tiers["Advanced (SOC)"]
    status = {row["state"]: row for row in data["status"]}
    assert status["In review"]["badge"] == "0.4 rc"
    assert "scoped API tokens" in status["In review"]["body"]
    assert "scoped API tokens" not in status["Planned"]["body"]
    assert "has not been soaked" in status["Soak tested"]["body"]
    assert "2 GB limit" in data["sizing"]["anchor"]
    hardware = (ROOT / "docs" / "HARDWARE.md").read_text(encoding="utf-8")
    assert "2 GB limit" in hardware
    assert "started 2026-12-16" in hardware


def test_landing_install_paths_match_quickstart():
    data = site()
    tabs = {tab["id"]: tab for tab in data["hero"]["install_tabs"]}
    compose = "docker compose -f deploy/docker/compose.published.yaml up -d"
    assert tabs["compose"]["command"] == compose
    assert data["install"]["options"][0]["command"] == compose
    debian = [line.strip() for line in tabs["debian"]["command"].splitlines() if line.strip()]
    assert debian == [
        "./scripts/install.sh --port 8420",
        "~/.local/share/photophore/venv/bin/pip install --require-hashes -r requirements.lock.txt",
        "./scripts/install.sh --port 8420",
    ]
    html = index()
    assert "Linux only." in html
    assert "Docker Desktop on macOS or Windows is not supported." in html
    assert "podman compose up -d" not in html


def test_landing_has_real_sensor_buttons_and_hit_targets():
    html = index()
    for name in ("scanner", "host", "decoy"):
        assert f'data-sensor-button="{name}"' in html
    assert html.count('class="sensor-hit-box"') == 3
    css = (WEB / "styles" / "sections.css").read_text(encoding="utf-8")
    assert ".sensor-line .sensor-hit-box" in css
    assert "pointer-events: all;" in css


def test_landing_screenshots_exist_and_are_linked():
    html = index()
    for name in ("overview", "findings", "finding", "ai-activity", "case", "alerts", "fleet"):
        path = WEB / "assets" / "screenshots" / f"{name}.webp"
        assert path.is_file(), f"missing screenshot {path}"
        data = path.read_bytes()
        assert data[:4] == b"RIFF" and data[8:12] == b"WEBP"
        assert len(data) > 20_000
        assert f"/assets/screenshots/{name}.webp" in html


def test_landing_pulls_security_onion_comparison_up():
    data = site()
    assert len(data["onion"]["rows"]) >= 4
    html = index()
    assert 'id="onion"' in html
    assert "Why not Security Onion?" in html
    assert "24 GB RAM" in html
    assert "https://docs.photophore.dev/WHY/" in html
