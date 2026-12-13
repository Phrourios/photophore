"""PWA support: manifest, icons, service worker and the security headers.

The checks read the repository files and the app routes. They need no network.
"""
import json
import struct
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
ICONS = ROOT / "static" / "icons"


def png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), f"{path} is not a PNG"
    return struct.unpack(">II", data[16:24])


def ico_sizes(path: Path) -> set[int]:
    data = path.read_bytes()
    count = struct.unpack("<H", data[4:6])[0]
    sizes = set()
    for index in range(count):
        entry = 6 + index * 16
        width = data[entry] or 256
        height = data[entry + 1] or 256
        assert width == height
        sizes.add(width)
    return sizes


def test_manifest_route_serves_json(client):
    response = client.get("/manifest.webmanifest")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/manifest+json")
    manifest = json.loads(response.text)
    assert manifest["name"] == "Photophore"
    assert manifest["short_name"] == "Photophore"
    assert manifest["start_url"] == "/dashboard"
    assert manifest["scope"] == "/"
    assert manifest["display"] == "standalone"
    assert manifest["background_color"] == "#050d1a"
    assert manifest["theme_color"] == "#050d1a"


def test_manifest_icons_exist_with_stated_size():
    manifest = json.loads((ROOT / "static" / "manifest.webmanifest").read_text())
    purposes = set()
    for icon in manifest["icons"]:
        path = ROOT / icon["src"].lstrip("/")
        assert path.is_file(), f"missing icon {icon['src']}"
        purposes.add(icon["purpose"])
        if icon["type"] == "image/png":
            width, height = png_size(path)
            assert f"{width}x{height}" == icon["sizes"], icon["src"]
    assert "any" in purposes
    assert "maskable" in purposes


def test_generated_icon_sizes():
    assert png_size(ICONS / "icon-192.png") == (192, 192)
    assert png_size(ICONS / "icon-512.png") == (512, 512)
    assert png_size(ICONS / "icon-maskable-512.png") == (512, 512)
    assert png_size(ICONS / "apple-touch-icon.png") == (180, 180)
    assert ico_sizes(ICONS / "favicon.ico") == {16, 32, 48}
    assert (ICONS / "favicon.svg").read_text().lstrip().startswith("<svg")


def test_auth_pages_link_the_manifest_and_icons(client):
    for path in ("/login", "/setup"):
        html = client.get(path).text
        assert 'rel="manifest" href="/manifest.webmanifest"' in html, path
        assert 'rel="icon"' in html
        assert 'rel="apple-touch-icon"' in html
        assert 'name="theme-color" content="#050d1a"' in html
        assert '<script src="/static/js/pwa.js" defer>' in html


def test_service_worker_served_with_root_scope(client):
    response = client.get("/sw.js")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/javascript")
    assert response.headers["service-worker-allowed"] == "/"
    body = response.text
    assert "/static/" in body
    assert "caches.match(OFFLINE)" in body
    assert "addEventListener(\"fetch\"" in body


def test_service_worker_does_not_cache_pages_or_api():
    body = (ROOT / "static" / "sw.js").read_text()
    assert 'request.mode === "navigate"' in body
    assert "fetch(request).catch" in body
    assert "API" in body or "network only" in body
    # No whole-page or API cache: the offline notice is the only HTML entry.
    assert "offline.html" in body
    assert "/api" not in body.split("PRECACHE")[1].split("]")[0]


def test_csp_allows_own_worker_and_blocks_third_party_scripts(client):
    csp = client.get("/login").headers["content-security-policy"]
    directives = dict(pair.strip().split(" ", 1) for pair in csp.split(";") if pair.strip())
    assert directives["default-src"] == "'self'"
    assert "worker-src 'self'" in csp
    assert "manifest-src 'self'" in csp
    script_src = directives["script-src"]
    assert "'self'" in script_src
    assert "http" not in script_src
    assert "*" not in script_src.split()
    assert "object-src 'none'" in csp


def test_service_worker_fetches_static_from_network_first(client):
    r = client.get("/sw.js")
    assert r.headers.get("cache-control") == "no-cache"
    body = r.text
    static_branch = body.split('url.pathname.startsWith("/static/")')[1]
    # fetch() comes before the cache lookup, so a hub update reaches the browser.
    assert static_branch.index("fetch(request)") < static_branch.index("caches.match(request)")
