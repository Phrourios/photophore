#!/usr/bin/env python3
"""Rebuild the console screenshots from the demo network.

  python3 scripts/build_screenshots.py [--chromium /usr/bin/chromium]

It starts scripts/demo.py on a loopback port, opens each page and writes WebP
files to docs/brand/screenshots/ (README and docs) and to
web/assets/screenshots/ (website). It needs Playwright and ImageMagick on the
machine that builds the art. The hub itself needs neither.
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
OUT = (ROOT / "docs" / "brand" / "screenshots", ROOT / "web" / "assets" / "screenshots")
PORT = 8431
DESKTOP, PHONE = (1440, 900), (390, 844)
SHOTS = (  # file, page or link text on /findings, viewport
    ("overview", "/dashboard", DESKTOP),
    ("findings", "/findings", DESKTOP),
    ("finding", "find:vllm", DESKTOP),
    ("ai-activity", "/activity", DESKTOP),
    ("case", "/cases/2", DESKTOP),
    ("alerts", "/alerts", DESKTOP),
    ("live", "/live", DESKTOP),
    ("fleet", "/fleet", DESKTOP),
    ("overview-phone", "/dashboard", PHONE),
    ("finding-phone", "find:vllm", PHONE),
)


def main() -> int:
    from playwright.sync_api import sync_playwright

    from scripts.demo import PASSWORD, USER
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--python", default=sys.executable, help="a Python that has the hub's dependencies")
    ap.add_argument("--chromium", help="use this browser and not Playwright's own")
    args = ap.parse_args()
    base = f"http://127.0.0.1:{PORT}"
    for folder in OUT:
        folder.mkdir(parents=True, exist_ok=True)
    demo = subprocess.Popen([args.python, str(ROOT / "scripts" / "demo.py"), "--port", str(PORT)])
    try:
        with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
            browser = p.chromium.launch(executable_path=args.chromium)
            for name, page_ref, (width, height) in SHOTS:
                context = browser.new_context(viewport={"width": width, "height": height},
                                              device_scale_factor=2, reduced_motion="reduce")
                page = context.new_page()
                for _ in range(60):
                    try:
                        page.goto(f"{base}/login")
                        break
                    except Exception:
                        time.sleep(1)
                page.fill("[name=username]", USER)
                page.fill("[name=password]", PASSWORD)
                page.click("button[type=submit]")
                if page_ref.startswith("find:"):
                    page.goto(f"{base}/findings?q={page_ref[5:]}")
                    page.click(".finding-title")
                else:
                    page.goto(base + page_ref)
                page.wait_for_timeout(600)
                png = Path(tmp) / f"{name}.png"
                page.screenshot(path=str(png))
                context.close()
                target = OUT[0] / f"{name}.webp"
                subprocess.run(["magick", str(png), "-strip", "-quality", "86", str(target)], check=True)
                shutil.copy(target, OUT[1] / target.name)
                print(f"{name}: {target.stat().st_size // 1024} KB")
            browser.close()
    finally:
        demo.terminate()
        demo.wait(20)
    return 0


if __name__ == "__main__":
    sys.exit(main())
