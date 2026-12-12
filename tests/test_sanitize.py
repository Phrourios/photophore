def test_sanitize_page_requires_auth(client):
    r = client.get("/sanitize", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_sanitize_page_renders(admin_client):
    r = admin_client.get("/sanitize")
    assert r.status_code == 200
    assert "Strip metadata" in r.text
    assert "Redact" in r.text


def test_sanitize_serves_no_upload_endpoint(admin_client):
    # invariant: there is no server-side upload route for sanitize
    r = admin_client.post("/sanitize", data={})
    assert r.status_code == 405


def test_sanitize_core_js_is_served(admin_client):
    r = admin_client.get("/static/js/sanitize-core.js")
    assert r.status_code == 200
    assert "stripJpeg" in r.text


def test_sanitize_core_node_tests():
    # the strip logic is verified against synthetic JPEG/PNG fixtures in node
    import shutil
    import subprocess
    from pathlib import Path

    import pytest

    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run(
        [node, "tests/js/sanitize.test.mjs"], capture_output=True, text=True, cwd=root
    )
    assert r.returncode == 0, r.stderr
    assert "all assertions passed" in r.stdout


def test_drop_crypto_node_tests():
    # the drop crypto contract (iv||ct layout, PBKDF2 constants, GCM auth)
    # is verified in node against the same operations the browser performs
    import shutil
    import subprocess
    from pathlib import Path

    import pytest

    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run(
        [node, "tests/js/drop-crypto.test.mjs"], capture_output=True, text=True, cwd=root
    )
    assert r.returncode == 0, r.stderr
    assert "all assertions passed" in r.stdout