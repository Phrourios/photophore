"""deploy/standalone: the same bind and hardening rules as the published compose."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
D = ROOT / "deploy" / "standalone"


def body() -> str:
    text = (D / "compose.yaml").read_text()
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))


def test_no_wildcard_bind_and_no_published_ports():
    b = body()
    assert "0.0.0.0" not in b and "::" not in b
    assert not re.search(r"^\s*ports:", b, re.M)
    assert "network_mode: host" in b
    assert '"--host", "127.0.0.1", "--port", "8420"' in b
    assert "PHOTOPHORE_INGEST_BIND: ${PHOTOPHORE_INGEST_BIND:-127.0.0.1}" in b


def test_hardening_and_named_volume():
    b = body()
    assert "read_only: true" in b
    assert "cap_drop:\n    - ALL" in b
    assert "no-new-privileges:true" in b
    assert 'user: "10001:10001"' in b
    assert re.search(r"^volumes:\n  photophore-data:", b, re.M)
    assert "    - photophore-data:/data" in b


def test_integration_paths_point_into_the_data_volume():
    b = body()
    assert "PHOTOPHORE_REPOGRAPH_STORE_DIR: /data/integrations/repograph-store" in b
    assert "PHOTOPHORE_EXPLOITGRAPH_REACH_PATH: /data/integrations/repograph-reach.json" in b
    assert "PHOTOPHORE_KEK_FILE: /data/.config/photophore/hub.kek" in b
    # the image tag is pinned to a version, not latest
    assert re.search(r"photophore:\$\{PHOTOPHORE_TAG:-\d+\.\d+\.\d+\}", b)


def test_ingest_healthcheck_uses_the_bound_address():
    assert "os.environ.get('PHOTOPHORE_INGEST_BIND','127.0.0.1')" in body()


def test_env_example_has_no_secret_values():
    for line in (D / ".env.example").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        key, _, value = line.partition("=")
        assert "WEBHOOK" not in key and "KEY" not in key or not value


def test_node_sync_is_valid_bash_and_never_opens_the_hub_db():
    script = (D / "node-sync.sh").read_text()
    subprocess.run(["bash", "-n", str(D / "node-sync.sh")], check=True)
    assert "photophore.db" not in script
    assert "set -uo pipefail" in script
    assert (D / "node-sync.sh").stat().st_mode & 0o111


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_node_sync_shellcheck():
    subprocess.run(["shellcheck", "-S", "warning", str(D / "node-sync.sh")], check=True)


def test_dotenv_is_ignored():
    assert ".env" in (ROOT / ".gitignore").read_text().split()
