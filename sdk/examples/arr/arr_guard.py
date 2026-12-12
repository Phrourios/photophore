#!/usr/bin/env python3
"""Example Photophore plugin: flag Sonarr and Radarr UIs that need no sign-in.

Standard library only. For each configured app the plugin makes one GET to `/`
with no credentials and no headers. It never reads or sends an API key.

- The page is the app dashboard (a stable title marker) -> ext.finding.
- The app redirects to /login, or answers 401/403 -> ext.clear.

Config is a JSON file:

    {
      "hub": "http://127.0.0.1:8421",
      "sensor": "arr-guard",
      "key_file": "/etc/photophore/arr-guard.key",
      "apps": {"sonarr": "http://192.168.1.20:8989",
               "radarr": "http://192.168.1.20:7878"}
    }

Run it with `python3 arr_guard.py config.json`, usually from cron or a timer.
"""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

CODE = "ui-no-auth"
APP_TITLES = {"sonarr": "Sonarr", "radarr": "Radarr"}
FIXES = {
    "sonarr": "Turn on authentication in Sonarr under Settings, General, then keep the port on localhost.",
    "radarr": "Turn on authentication in Radarr under Settings, General, then keep the port on localhost.",
}
DEFAULT_FIX = "Turn on sign-in for this app, then keep the port on localhost."


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surface the 3xx as an HTTPError instead of following it


def fetch_root(url: str, timeout: float = 10.0):
    """GET `url/` and return (status, headers, body). Follows no redirect."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url.rstrip("/") + "/", method="GET")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(200_000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(200_000)


def _title(body: bytes) -> str:
    text = body.decode("utf-8", "replace")
    start = text.lower().find("<title>")
    if start == -1:
        return ""
    end = text.lower().find("</title>", start)
    return text[start + 7:end if end != -1 else len(text)]


def check(app: str, url: str, timeout: float = 10.0):
    """Return ("finding"|"clear", target) or None when the answer is unclear."""
    target = url.rstrip("/")
    status, headers, body = fetch_root(target, timeout=timeout)
    location = headers.get("Location", "") or headers.get("location", "")
    if status in (301, 302, 303, 307, 308) and "/login" in location:
        return "clear", target
    if status in (401, 403):
        return "clear", target
    name = APP_TITLES.get(app, app)
    if status == 200 and name.lower() in _title(body).lower():
        return "finding", target
    return None


def run(config: dict, client=None, sender=None) -> list[tuple]:
    """Check every app and queue events. Returns [(action, app, target)]."""
    if client is None:
        from photophore_sdk import Client

        client = Client(config["hub"], config["sensor"], config["key_file"])
    outcomes = []
    for app, url in config.get("apps", {}).items():
        result = check(app, url, timeout=config.get("timeout", 10.0))
        if result is None:
            continue
        action, target = result
        if action == "finding":
            client.finding(target, CODE, f"{APP_TITLES.get(app, app)} UI has no sign-in",
                           FIXES.get(app, DEFAULT_FIX), "medium")
        else:
            client.clear(target, CODE)
        outcomes.append((action, app, target))
    client.send(sender)
    return outcomes


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: arr_guard.py CONFIG.json", file=sys.stderr)
        return 2
    config = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    for action, app, target in run(config):
        print(f"{action}: {app} {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
