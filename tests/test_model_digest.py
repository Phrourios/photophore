"""Model tag digests: stored per name, and a moved tag is one medium change."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sensors" / "scanner"))

from photophore_scanner.state import changes, snapshot  # noqa: E402
from tests.test_scanner import checker_for  # noqa: E402

OLLAMA = {
    "/": (200, b"Ollama is running"),
    "/api/version": (200, {"version": "0.17.1"}),
    "/api/tags": (200, {"models": [{"name": "helper:latest", "digest": "sha256:aaa"}]}),
}


def test_digest_is_read_without_authentication():
    ck, _ = checker_for({("192.168.1.7", 11434): OLLAMA})
    svc = ck.inspect("192.168.1.7", 11434)
    assert svc.service == "ollama"
    assert svc.model_digests == {"helper:latest": "sha256:aaa"}


def test_a_moved_tag_is_one_medium_change_with_the_model_name():
    ck, net = checker_for({("192.168.1.7", 11434): dict(OLLAMA)})
    before = snapshot({}, {ck.inspect("192.168.1.7", 11434).key(): ck.inspect("192.168.1.7", 11434)})
    net.services[("192.168.1.7", 11434)]["/api/tags"] = (
        200, {"models": [{"name": "helper:latest", "digest": "sha256:bbb"}]})
    ck, _ = checker_for({("192.168.1.7", 11434): net.services[("192.168.1.7", 11434)]})
    svc = ck.inspect("192.168.1.7", 11434)
    after = snapshot({}, {svc.key(): svc})
    found = [c for c in changes(before, after) if c[4].get("change") == "model-digest-changed"]
    assert len(found) == 1
    assert found[0][1] == "medium"
    assert found[0][4]["raw_models"] == "helper:latest"
