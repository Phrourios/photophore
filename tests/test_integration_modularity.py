"""The integrations compose by files, and each module is independent."""
from pathlib import Path

from app import integrations
from app.integrations import exploitgraph, repograph

SOURCE = Path(__file__).resolve().parent.parent / "app" / "integrations"


def test_neither_integration_imports_the_other():
    assert "import exploitgraph" not in (SOURCE / "repograph.py").read_text()
    assert "import repograph" not in (SOURCE / "exploitgraph.py").read_text()
    assert set(integrations.REGISTRY) == {"repograph", "exploitgraph", "strix", "git"}


def test_each_integration_has_its_own_environment_prefix():
    assert integrations.env_key("repograph", "store_dir") == "PHOTOPHORE_REPOGRAPH_STORE_DIR"
    assert integrations.env_key("exploitgraph", "command") == "PHOTOPHORE_EXPLOITGRAPH_COMMAND"
    assert "store_dir" in repograph.HOST_SETTINGS
    assert "store_dir" not in exploitgraph.HOST_SETTINGS
    assert "command" in exploitgraph.HOST_SETTINGS
    assert "command" not in repograph.HOST_SETTINGS


def test_the_repograph_export_is_one_known_file():
    path = repograph.export_path({})
    assert path.name == "observed-inventory.json"
    assert path.parent.name == "integrations"


def test_the_exploitgraph_inputs_are_separate_files(tmp_path):
    cfg = {"osv_path": str(tmp_path / "osv.json")}
    out = exploitgraph.out_dir(cfg)
    assert out.name == "exploitgraph"
    assert exploitgraph.osv_file(cfg).name == "osv.json"
    assert "repograph" not in str(out)
