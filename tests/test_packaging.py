"""Checks on the release packaging: container files, CI and community docs.

These are text checks with the standard library only, so they run without
a container engine or a YAML parser.
"""
import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Files written for the public launch. They must stay free of lab details.
PUBLIC_FILES = [
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "docs/QUICKSTART.md",
    "Containerfile",
    "compose.yaml",
    ".dockerignore",
    ".github/workflows/ci.yml",
    ".github/ISSUE_TEMPLATE/bug.yml",
    ".github/ISSUE_TEMPLATE/feature.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/pull_request_template.md",
]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def run_ingest_module():
    spec = importlib.util.spec_from_file_location("run_ingest", ROOT / "scripts" / "run_ingest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("rel", PUBLIC_FILES)
def test_public_file_exists(rel):
    assert (ROOT / rel).is_file(), rel


@pytest.mark.parametrize("rel", PUBLIC_FILES)
def test_public_file_has_no_lab_details(rel):
    text = read(rel)
    for pattern in (
        r"ts\.net",                    # tailnet names
        r"/home/(?!you\b)",            # personal paths
        r"\b10\.0\.0\.\d+",            # the lab's real address range
        r"\bCT ?\d{3}\b",              # lab container ids
        r"\bTODO\b",
    ):
        assert not re.search(pattern, text), f"{rel}: matches {pattern}"


@pytest.mark.parametrize("rel", [f for f in PUBLIC_FILES if f.endswith(".md")])
def test_public_docs_follow_writing_rules(rel):
    text = read(rel)
    assert "\u2014" not in text, f"{rel} has an em dash"
    for word in ("delve", "robust", "seamless", "leverage", "crucial"):
        assert word not in text.lower(), f"{rel} uses {word!r}"


def test_readme_has_scope_rule_status_and_license():
    text = read("README.md")
    assert "Only scan networks you own or may assess" in text
    assert "sensors/scanner/README.md" in text
    assert "Apache-2.0" in text
    # honest status for each pillar
    for pillar in ("Exposure", "Deception", "Evidence", "Privacy", "Extensions", "Analyst"):
        assert f"| **{pillar}** |" in text
    assert "Built" in text
    assert "Planned" in text


def test_security_and_readme_share_the_official_domain():
    readme = re.findall(r"mailto:([\w.+-]+@[\w.-]+)", read("README.md"))
    security = re.findall(r"mailto:([\w.+-]+@[\w.-]+)", read("SECURITY.md"))
    assert readme and security
    assert {a.split("@")[1] for a in readme} == {a.split("@")[1] for a in security}


def test_changelog_has_a_dated_section_for_the_hub_version():
    version = re.search(r'^VERSION = "([^"]+)"', read("app/version.py"), re.M).group(1)
    changelog = read("CHANGELOG.md")
    assert re.search(r"^## \[Unreleased\]$", changelog, re.M)
    assert re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", changelog, re.M)


def test_pyproject_and_sensors_match_the_hub_version():
    version = re.search(r'^VERSION = "([^"]+)"', read("app/version.py"), re.M).group(1)
    assert re.search(rf'^version = "{re.escape(version)}"$', read("pyproject.toml"), re.M)
    for init in sorted(Path(ROOT, "sensors").glob("*/photophore_*/__init__.py")):
        assert f'__version__ = "{version}"' in init.read_text(), init


# --- CI -----------------------------------------------------------------

def test_ci_pins_every_action_by_full_sha_with_tag_comment():
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", read(".github/workflows/ci.yml"), re.M)
    assert uses
    for ref, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"#\s*v\d+\.\d+\.\d+", rest), f"{ref} has no tag comment"


def test_ci_runs_pytest_on_both_pythons_with_node():
    text = read(".github/workflows/ci.yml")
    assert re.search(r'python-version:\s*\["3\.12",\s*"3\.13"\]', text)
    assert "actions/setup-node@" in text
    assert "python -m pytest" in text
    assert "permissions:\n  contents: read" in text


def test_ci_runs_tests_hermetically_with_read_only_home():
    text = read(".github/workflows/ci.yml")
    assert "unshare --map-root-user --mount --net" in text
    assert "mount -o remount,ro,bind" in text
    assert "ip link set lo up" in text
    assert "-p no:cacheprovider" in text


# --- Container files ------------------------------------------------------

def test_containerfile_base_pinned_and_non_root():
    text = read("Containerfile")
    froms = re.findall(r"^FROM\s+(\S+)", text, re.M)
    assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms)
    users = re.findall(r"^USER\s+(\S+)", text, re.M)
    assert users, "no USER line"
    last = users[-1].split(":")[0]
    assert last not in ("0", "root")
    # pytest stays out of the runtime image: the image installs the
    # runtime lock, and tests/test_supply_chain.py proves it has no pytest.
    assert "pip install --require-hashes -r requirements.lock.txt" in text
    assert "PHOTOPHORE_DATA=/data" in text


def test_containerfile_default_command_binds_loopback():
    cmd = re.findall(r"^CMD\s+(.+)$", read("Containerfile"), re.M)[-1]
    assert '"--host", "127.0.0.1"' in cmd and '"--port", "8420"' in cmd


def test_compose_binds_only_loopback_or_one_address():
    text = read("compose.yaml")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "0.0.0.0" not in body and "::" not in body
    # nothing is published through a port mapping; apps bind host addresses
    assert not re.search(r"^\s*ports:", body, re.M)
    assert "network_mode: host" in body
    assert '"--host", "127.0.0.1", "--port", "8420"' in body
    assert "PHOTOPHORE_INGEST_BIND: ${PHOTOPHORE_INGEST_BIND:-127.0.0.1}" in body
    assert "PHOTOPHORE_INGEST_PORT: ${PHOTOPHORE_INGEST_PORT:-8421}" in body
    assert '["python", "scripts/run_ingest.py"]' in body


def test_compose_ingest_default_passes_the_bind_check():
    default = re.search(r"\$\{PHOTOPHORE_INGEST_BIND:-([^}]+)\}", read("compose.yaml")).group(1)
    mod = run_ingest_module()
    assert mod.check_bind(default) == "127.0.0.1"
    # the documented LAN example is accepted, a wildcard is not
    assert mod.check_bind("192.168.1.10") == "192.168.1.10"
    with pytest.raises(ValueError):
        mod.check_bind("0.0.0.0")


def test_user_installer_generates_tls_and_uses_run_hub():
    script = read("scripts/install.sh")
    assert "scripts/photophore_ca.py" in script
    assert "write_launcher photophore scripts/run_hub.py" in script
    assert "PHOTOPHORE_TLS_CERT=$TLS_DIR/hub.crt.pem" in script
    assert "PHOTOPHORE_TLS_KEY=$TLS_DIR/hub.key.pem" in script
    assert "PHOTOPHORE_HTTPS=1" in script
    assert "https://127.0.0.1:$PORT/setup" in script


def test_compose_uses_named_volume_and_non_root_user():
    body = read("compose.yaml")
    assert re.search(r"^\s*- photophore-data:/data$", body, re.M)
    assert re.search(r"^volumes:\n  photophore-data:", body, re.M)
    users = re.findall(r'^\s*user:\s*"?([^"\n]+)"?', body, re.M)
    assert users and all(u.split(":")[0] not in ("0", "root") for u in users)
    assert "cap_drop:\n    - ALL" in body
    assert "no-new-privileges:true" in body


def test_dockerignore_keeps_data_and_secrets_out():
    lines = set(read(".dockerignore").split())
    assert {"data", ".venv", ".git", ".env"} <= lines


def test_gitignore_keeps_env_file_out():
    assert ".env" in read(".gitignore").split()
