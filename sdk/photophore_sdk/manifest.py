"""Load, validate and verify a Photophore connector manifest.

A manifest is data. It does not execute code. The validator uses a small
JSON Schema subset and never fetches a remote document. The hub does not
install third-party code; the manifest lets a user and the conformance kit
check what a connector declares before it runs.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import contract

MANIFEST_VERSION = contract.MANIFEST_VERSION
REQUIRED_FIELDS = (
    "manifest_version",
    "id",
    "name",
    "version",
    "api",
    "execution",
    "sensor_kind",
    "events",
    "requires_hub",
)
OPTIONAL_FIELDS = (
    "description",
    "license",
    "homepage",
    "entry",
    "settings_schema",
    "permissions",
    "files",
    "first_party",
    "deprecated",
)
ALLOWED_FIELDS = set(REQUIRED_FIELDS + OPTIONAL_FIELDS)
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SCHEMA_TYPES = {"object", "array", "string", "number", "integer", "boolean"}
SCHEMA_KEYS = {
    "type", "required", "properties", "pattern", "enum", "maxLength",
    "minimum", "maximum", "additionalProperties", "description", "default", "items",
}
PERMISSION_KEYS = {"methods", "network", "reads", "writes"}


class ManifestError(ValueError):
    """A manifest could not be loaded. The message names the file."""

    def __init__(self, path, reason: str):
        self.path = str(path)
        self.reason = reason
        super().__init__(f"{self.path}: {reason}")


def load(path) -> dict:
    """Read a JSON manifest. Raise ManifestError when the file or JSON is bad."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(source, f"cannot read file: {exc.strerror or exc}") from exc
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(source, f"invalid JSON at line {exc.lineno}, column {exc.colno}") from exc
    if not isinstance(value, dict):
        raise ManifestError(source, "the manifest must be a JSON object")
    return value


def _is_string(value, limit: int = 500) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit


def _check_schema(schema, where: str, errors: list[str]) -> None:
    if not isinstance(schema, dict):
        errors.append(f"{where} must be an object")
        return
    unknown = set(schema) - SCHEMA_KEYS
    for key in sorted(unknown):
        errors.append(f"{where}: unsupported schema key {key!r}")
    kind = schema.get("type")
    if kind is not None and kind not in SCHEMA_TYPES:
        errors.append(f"{where}.type must be one of {', '.join(sorted(SCHEMA_TYPES))}")
    required = schema.get("required")
    if required is not None:
        if not isinstance(required, list) or not all(isinstance(x, str) for x in required):
            errors.append(f"{where}.required must be a list of strings")
    properties = schema.get("properties")
    if properties is not None:
        if not isinstance(properties, dict):
            errors.append(f"{where}.properties must be an object")
        else:
            for name, child in properties.items():
                if not isinstance(name, str) or not name:
                    errors.append(f"{where}.properties has an empty key")
                else:
                    _check_schema(child, f"{where}.properties.{name}", errors)
    pattern = schema.get("pattern")
    if pattern is not None:
        if not isinstance(pattern, str):
            errors.append(f"{where}.pattern must be a string")
        else:
            try:
                re.compile(pattern)
            except re.error as exc:
                errors.append(f"{where}.pattern is invalid: {exc}")
    enum = schema.get("enum")
    if enum is not None and (not isinstance(enum, list) or not enum):
        errors.append(f"{where}.enum must be a non-empty list")
    for key in ("maxLength", "minimum", "maximum"):
        if key in schema and (not isinstance(schema[key], int) or isinstance(schema[key], bool)):
            errors.append(f"{where}.{key} must be an integer")
    additional = schema.get("additionalProperties")
    if additional is not None and not isinstance(additional, bool):
        _check_schema(additional, f"{where}.additionalProperties", errors)
    items = schema.get("items")
    if items is not None:
        _check_schema(items, f"{where}.items", errors)


def validate(value) -> list[str]:
    """Return a list of problems. An empty list means the manifest is valid."""
    if not isinstance(value, dict):
        return ["the manifest must be a JSON object"]
    errors: list[str] = []
    for key in sorted(set(value) - ALLOWED_FIELDS):
        if not key.startswith("x-"):
            errors.append(f"unknown field: {key}")
    for key in REQUIRED_FIELDS:
        if key not in value:
            errors.append(f"missing required field: {key}")

    if "manifest_version" in value and value["manifest_version"] != MANIFEST_VERSION:
        errors.append(f"manifest_version must be {MANIFEST_VERSION}")
    if "id" in value and (not isinstance(value["id"], str) or not ID_RE.fullmatch(value["id"])):
        errors.append("id must be 3 to 32 characters of a-z, 0-9 and -, starting with a letter or digit")
    if "name" in value and not _is_string(value["name"], 80):
        errors.append("name must be text of 1 to 80 characters")
    if "version" in value and contract.parse_version(value["version"]) is None:
        errors.append("version must be a semantic version such as 0.2.0")
    if "requires_hub" in value and not contract.valid_range(value["requires_hub"]):
        errors.append("requires_hub must be a range such as >=0.1.0 <0.4.0")

    execution = value.get("execution")
    if execution not in ("out-of-process", "in-process"):
        if "execution" in value:
            errors.append("execution must be out-of-process or in-process")
        execution = None

    expected_api = {
        "out-of-process": contract.OUT_OF_PROCESS_API,
        "in-process": contract.IN_PROCESS_API,
    }.get(execution)
    if expected_api and value.get("api") != expected_api:
        errors.append(f"api must be {expected_api} for {execution}")
    expected_kind = {"out-of-process": "ext", "in-process": "integration"}.get(execution)
    if expected_kind and value.get("sensor_kind") != expected_kind:
        errors.append(f"sensor_kind must be {expected_kind} for {execution}")

    events = value.get("events")
    allowed_events = {
        "out-of-process": set(contract.EXT_EVENTS),
        "in-process": set(contract.INTEGRATION_EVENTS),
    }.get(execution)
    if "events" in value:
        if not isinstance(events, list) or not events:
            errors.append("events must be a non-empty list")
        else:
            seen = set()
            for event in events:
                if not isinstance(event, str) or not event:
                    errors.append("every event must be a non-empty string")
                elif event in seen:
                    errors.append(f"duplicate event: {event}")
                elif allowed_events is not None and event not in allowed_events:
                    errors.append(f"event {event} is not allowed for {execution}")
                seen.add(event)

    entry = value.get("entry")
    if execution == "out-of-process" and "entry" not in value:
        errors.append("entry is required for an out-of-process connector")
    if entry is not None:
        if not isinstance(entry, list) or not entry:
            errors.append("entry must be a non-empty list of arguments")
        else:
            for arg in entry:
                if not isinstance(arg, str) or not arg or len(arg) > 500:
                    errors.append("entry arguments must be text of 1 to 500 characters")

    schema = value.get("settings_schema")
    if schema is not None:
        _check_schema(schema, "settings_schema", errors)

    permissions = value.get("permissions")
    if permissions is not None:
        if not isinstance(permissions, dict):
            errors.append("permissions must be an object")
        else:
            for key, items in permissions.items():
                if key not in PERMISSION_KEYS:
                    errors.append(f"permissions: unsupported key {key!r}")
                elif not isinstance(items, list) or not all(isinstance(x, str) for x in items):
                    errors.append(f"permissions.{key} must be a list of strings")

    files = value.get("files")
    if files is not None:
        if not isinstance(files, list):
            errors.append("files must be a list")
        else:
            for index, item in enumerate(files):
                _check_file(item, index, errors)

    for key, limit in (("description", 1000), ("license", 80), ("homepage", 300)):
        if key in value and not _is_string(value[key], limit):
            errors.append(f"{key} must be text of 1 to {limit} characters")

    if "first_party" in value and not isinstance(value["first_party"], bool):
        errors.append("first_party must be true or false")

    deprecated = value.get("deprecated")
    if deprecated is not None:
        if not isinstance(deprecated, dict):
            errors.append("deprecated must be null or an object")
        else:
            for key in ("since", "remove_after", "replacement"):
                if key not in deprecated or not _is_string(deprecated[key], 100):
                    errors.append(f"deprecated.{key} must be text of 1 to 100 characters")

    return errors


def _check_file(item, index: int, errors: list[str]) -> None:
    where = f"files[{index}]"
    if not isinstance(item, dict):
        errors.append(f"{where} must be an object")
        return
    if set(item) != {"path", "sha256", "size"}:
        errors.append(f"{where} must contain exactly path, sha256 and size")
        return
    path = item.get("path")
    if not isinstance(path, str) or not path:
        errors.append(f"{where}.path must be a relative path")
    elif path.startswith(("/", "\\")) or "\\" in path or any(part in ("", ".", "..") for part in path.split("/")):
        errors.append(f"{where}.path must be a relative path without . or ..")
    digest = item.get("sha256")
    if not isinstance(digest, str) or not HASH_RE.fullmatch(digest):
        errors.append(f"{where}.sha256 must be 64 lowercase hex characters")
    size = item.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        errors.append(f"{where}.size must be a non-negative integer")


def verify_files(root, value: dict) -> list[str]:
    """Check every declared file against its hash. Return problems, if any."""
    base = Path(root).resolve()
    errors: list[str] = []
    for index, item in enumerate(value.get("files") or []):
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        relative = item["path"]
        candidate = (base / relative).resolve()
        if not candidate.is_relative_to(base):
            errors.append(f"{relative}: path escapes the connector directory")
            continue
        if not candidate.is_file():
            errors.append(f"{relative}: file does not exist")
            continue
        if isinstance(item.get("size"), int) and candidate.stat().st_size != item["size"]:
            errors.append(f"{relative}: size does not match the manifest")
            continue
        digest = _sha256(candidate)
        if digest != item.get("sha256"):
            errors.append(f"{relative}: sha256 does not match the manifest")
    return errors


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check(path) -> tuple[dict, list[str]]:
    """Load a manifest and run structural and file checks.

    Returns (manifest, problems). Raises ManifestError only when the file
    cannot be read or parsed.
    """
    value = load(path)
    errors = validate(value)
    if not errors:
        errors.extend(verify_files(Path(path).resolve().parent, value))
    return value, errors
