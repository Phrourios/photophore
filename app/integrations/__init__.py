"""Integrations: other tools that plug into the Photophore hub.

An integration runs inside the hub process, on demand or from
scripts/run_integrations.py. It reads its tool's data from local files or a
local command, never over the network unless it goes through app/egress.py.
It writes only through app/platform_store.py, under a keyless sensor row named
integ-<name>, so nothing can pose as an integration through the ingest app.

Each module exposes:
    NAME, TITLE, DESCRIPTION
    SETTINGS: {key: (default, help)}   stored in settings as integ.<NAME>.<key>
    status(conn, cfg) -> dict          cheap, for the page
    sync(conn, cfg) -> dict            does the work, returns a summary
"""
import os
import traceback

from .. import db as dbmod
from .. import platform_store as store
from . import exploitgraph, git_server, repograph, strix

REGISTRY = {m.NAME: m for m in (repograph, exploitgraph, strix, git_server)}


def env_key(name: str, key: str) -> str:
    return f"PHOTOPHORE_{name.upper()}_{key.upper()}"


def settings_for(conn, name: str) -> dict:
    """Web settings from the database, host settings from the environment."""
    mod = REGISTRY[name]
    out = {}
    for key, (default, _help) in mod.SETTINGS.items():
        value = dbmod.setting(conn, f"integ.{name}.{key}", None)
        out[key] = value if value is not None else default
    for key, (default, _help) in getattr(mod, "HOST_SETTINGS", {}).items():
        out[key] = os.path.expanduser(os.environ.get(env_key(name, key), default))
    return out


def valid_url(value: str) -> bool:
    return value == "" or (value.startswith(("http://", "https://")) and len(value) <= 300
                           and not any(c in value for c in "\"'<> \n\r\t"))


def save_settings(conn, name: str, values: dict) -> None:
    """Only web settings can be saved. URLs must be http or https."""
    mod = REGISTRY[name]
    for key in mod.SETTINGS:
        if key in values:
            value = str(values[key]).strip()[:500]
            if key.endswith("_url") and not valid_url(value):
                raise ValueError(f"{key} must be an http or https URL")
            dbmod.set_setting(conn, f"integ.{name}.{key}", value)


def run(conn, name: str) -> dict:
    """Sync one integration and record the run. Never raises."""
    mod = REGISTRY[name]
    started = store.now_iso()
    try:
        summary = mod.sync(conn, settings_for(conn, name))
        status = summary.pop("_status", "ok")
    except Exception as exc:  # an integration must not take the hub down
        summary = {"error": f"{type(exc).__name__}: {exc}"[:500],
                   "where": traceback.format_exc(limit=2).splitlines()[-1][:300]}
        status = "error"
    store.record_integration_run(conn, name, started, status, summary)
    if status == "error":
        store.record_integration_events(conn, name, [
            ("integ.sync", "low", name, f"{mod.TITLE} sync failed", {"error": summary.get("error", "")})])
    # Turn new vuln.match and asset events into findings now. Without this
    # they waited for the next sensor batch or page view (soak day 1).
    try:
        from .. import findings as findings_mod
        findings_mod.derive(conn)
    except Exception as exc:  # derivation must not fail the sync record
        summary["derive_error"] = f"{type(exc).__name__}: {exc}"[:300]
    return {"status": status, **summary}


def run_all(conn) -> dict:
    return {name: run(conn, name) for name in REGISTRY}
