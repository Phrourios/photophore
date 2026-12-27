"""Manifest-shaped descriptions for the first-party integrations.

The built-in modules keep their existing attributes and do not import this
file. This adapter lets the Integrations page and the SDK validator describe
both built-ins with the same fields an external connector uses.
"""
from __future__ import annotations

from ..version import RELEASE

# Events each first-party integration can write through platform_store.
EVENTS = {
    "repograph": ("asset.down", "asset.unlisted", "vuln.match"),
    "exploitgraph": ("vuln.match", "vuln.clear", "integ.sync"),
    "strix": ("vuln.validated", "integ.sync"),
    "git": ("git.workflow", "git.repo", "git.commit", "git.bot", "integ.sync"),
}


def _settings_schema(module) -> dict:
    properties = {}
    for name, (_default, help_text) in getattr(module, "SETTINGS", {}).items():
        properties[name] = {"type": "string", "description": help_text}
    for name, (_default, help_text) in getattr(module, "HOST_SETTINGS", {}).items():
        properties[name] = {"type": "string", "description": help_text}
    return {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }


def describe(name: str) -> dict:
    """Return a manifest-shaped dict for one registered integration."""
    # Imported here so this module can be imported by the router without a
    # cycle through app.integrations.__init__.
    from . import REGISTRY

    module = REGISTRY[name]
    return {
        "manifest_version": 1,
        "id": name,
        "name": module.TITLE,
        "version": RELEASE,
        "api": "integration.v1",
        "execution": "in-process",
        "sensor_kind": "integration",
        "events": list(EVENTS.get(name, ())),
        "requires_hub": f">={RELEASE}",
        "description": module.DESCRIPTION,
        # Each integration module states its own terms (PhrourRepograph is proprietary).
        "license": module.LICENSE,
        "settings_schema": _settings_schema(module),
        "first_party": True,
    }
