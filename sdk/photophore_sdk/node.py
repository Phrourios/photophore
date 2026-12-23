"""Fleet node: join a Photophore hub with a one-time token, then send heartbeats.

    PHOTOPHORE_JOIN_TOKEN=ppj_... python3 -m photophore_sdk node join \
        --hub https://hub.lan:8421 --name dev-alice --ca-file ca.crt.pem
    python3 -m photophore_sdk node heartbeat
    python3 -m photophore_sdk node push --kind declared-inventory --name dev-alice declared.json
    python3 -m photophore_sdk node push --kind reach --drop-paths reach.json

The join writes two files in the config folder (default
~/.config/photophore-node/): node.json (hub URL, node name, role, CA file)
and node.key (mode 0600). The node stays pending until an admin approves it
on the hub's Fleet page; until then the hub refuses its batches with 403.

A heartbeat reports the host name, the platform and the versions of the
Phrourios tools found on PATH. It never reports file contents or paths.

A push (fleet step 2) sends one derived document from PhrourRepograph: the
declared inventory (`phrour-repograph declared --out`) or a reach document
(`phrour-repograph reach --out`). Source code never leaves the machine.
--drop-paths replaces every value under a "path" or "file" key with a short
SHA-256 tag before the push, for teams whose file layout is itself private.
Standard library only.
"""
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

from . import tlsclient
from . import signing
from .client import Client, _http_send

DEFAULT_DIR = Path.home() / ".config" / "photophore-node"
# Tools a node reports when they are installed. Each runs `<tool> --version`
# with no shell and a short timeout.
TOOLS = ("phrour-repograph", "exploit-graph")


class NodeError(Exception):
    """The join failed, or the node has no usable config."""


def _post_json(url: str, payload: dict, context=None, timeout: float = 20.0):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read() or b"{}")
        except ValueError:
            detail = {}
        return exc.code, detail


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)
    os.replace(tmp, path)


def join(hub_url: str, token: str, name: str, ca_file=None, config_dir=None,
         hostname: str | None = None, allow_plaintext: bool = False, poster=None) -> dict:
    """Trade a join token for a node key and write the node config."""
    hub_url = hub_url.rstrip("/")
    tlsclient.check_hub_url(hub_url, allow_plaintext)
    config_dir = Path(config_dir) if config_dir else DEFAULT_DIR
    if (config_dir / "node.json").exists():
        raise NodeError(f"{config_dir / 'node.json'} exists; this machine already joined a hub")
    payload = {"token": token, "name": name, "hostname": hostname or socket.gethostname()}
    if poster is None:
        context = tlsclient.context_for(hub_url, ca_file)

        def poster(url, data):
            return _post_json(url, data, context=context)
    try:
        status, result = poster(f"{hub_url}/ingest/v1/join", payload)
    except (OSError, urllib.error.URLError) as exc:
        raise NodeError(f"could not reach the hub: {exc}") from exc
    if status == 409:
        raise NodeError(f"the hub refused the name: {result.get('error', 'name taken')}")
    if status != 201 or not result.get("key"):
        raise NodeError(f"the hub refused the join (HTTP {status}); check the token, its expiry "
                        "and that this machine's address is in the token's sources")
    _write_private(config_dir / "node.key", result["key"] + "\n")
    config = {"hub": hub_url, "sensor": result["sensor"], "role": result.get("role", ""),
              "team": result.get("team", ""), "ca_file": str(Path(ca_file).resolve()) if ca_file else "",
              "allow_plaintext": bool(allow_plaintext),
              "heartbeat_s": result.get("heartbeat_s", 300)}
    _write_private(config_dir / "node.json", json.dumps(config, indent=2, sort_keys=True) + "\n")
    return {"sensor": result["sensor"], "status": result.get("status", "pending"),
            "role": config["role"], "config": str(config_dir / "node.json")}


def load(config_dir=None) -> tuple[dict, Path]:
    config_dir = Path(config_dir) if config_dir else DEFAULT_DIR
    path = config_dir / "node.json"
    if not path.is_file():
        raise NodeError(f"no node config at {path}; run `node join` first")
    return json.loads(path.read_text()), config_dir


def tool_versions(tools=TOOLS, runner=None) -> dict:
    out = {}
    for tool in tools:
        exe = shutil.which(tool)
        if not exe:
            continue
        try:
            if runner is None:
                proc = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
                text = (proc.stdout or proc.stderr).strip()
            else:
                text = runner(exe)
        except (OSError, subprocess.SubprocessError):
            continue
        out[tool] = text.split()[-1][:64] if text else "unknown"
    return out


def heartbeat(config_dir=None, versions: dict | None = None, sender=None) -> dict:
    """Queue one node.heartbeat and push the outbox."""
    from . import __version__

    config, config_dir = load(config_dir)
    client = Client(config["hub"], config["sensor"], config_dir / "node.key",
                    ca_file=config.get("ca_file") or None,
                    allow_plaintext=bool(config.get("allow_plaintext", False)))
    data = {
        "hostname": socket.gethostname(),
        "platform": f"{platform.system()} {platform.machine()}",
        "sdk": __version__,
        "versions": tool_versions() if versions is None else versions,
    }
    client.node_heartbeat(data)
    return client.send(sender=sender)


ARTIFACT_KINDS = ("declared-inventory", "reach", "host-list")
PATH_KEYS = ("path", "file")
MAX_ARTIFACT_BYTES = 8 * 1024 * 1024  # the hub's cap


def drop_paths(value):
    """A copy with every str under a "path" or "file" key replaced by h:<16 hex>.

    The same path always gives the same tag, so the hub can still tell two
    declarations apart and count them, without the file layout.
    """
    if isinstance(value, dict):
        return {k: ("h:" + hashlib.sha256(v.encode()).hexdigest()[:16]
                    if k in PATH_KEYS and isinstance(v, str) and v else drop_paths(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [drop_paths(v) for v in value]
    return value


def artifact_body(kind: str, name: str | None, doc: dict, hide_paths: bool = False) -> tuple[bytes, str]:
    """(signed body, artifact name) for one push. Raises NodeError on bad input."""
    if kind not in ARTIFACT_KINDS:
        raise NodeError(f"kind must be one of {', '.join(ARTIFACT_KINDS)}")
    if not isinstance(doc, dict):
        raise NodeError("the artifact file must hold a JSON object")
    if kind == "reach":
        repo = doc.get("repo")
        if name and name != repo:
            raise NodeError("a reach artifact is named after its repo; leave --name out")
        name = repo
    if not isinstance(name, str) or not name:
        raise NodeError(f"a {kind} needs --name (for example the node name)")
    if hide_paths:
        doc = drop_paths(doc)
    content = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    if len(content.encode()) > MAX_ARTIFACT_BYTES:
        raise NodeError(f"artifact over {MAX_ARTIFACT_BYTES} bytes")
    envelope = {"v": 1, "kind": kind, "name": name, "content": content,
                "sha256": hashlib.sha256(content.encode()).hexdigest()}
    return json.dumps(envelope).encode(), name


def push(path, kind: str, name: str | None = None, hide_paths: bool = False,
         config_dir=None, sender=None) -> dict:
    """Sign and send one artifact file to POST /ingest/v1/artifact.

    Returns the hub's answer plus "status". 201 means stored, 200 means the
    hub already held the same content; anything else means not stored.
    """
    config, config_dir = load(config_dir)
    tlsclient.check_hub_url(config["hub"], bool(config.get("allow_plaintext", False)))
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError as exc:
        raise NodeError(f"{path} is not JSON: {exc}") from exc
    body, name = artifact_body(kind, name, doc, hide_paths)
    key = (config_dir / "node.key").read_text(encoding="utf-8").strip()
    headers = signing.signed_headers(config["sensor"], key, body)
    url = config["hub"].rstrip("/") + "/ingest/v1/artifact"
    if sender is None:
        context = tlsclient.context_for(config["hub"], config.get("ca_file") or None)

        def sender(url, body, headers):
            try:
                return _http_send(url, body, headers, context=context, timeout=60.0)
            except urllib.error.HTTPError as exc:
                try:
                    return exc.code, json.loads(exc.read() or b"{}")
                except ValueError:
                    return exc.code, {}
    try:
        status, result = sender(url, body, headers)
    except (OSError, urllib.error.URLError) as exc:
        return {"status": None, "error": str(exc), "kind": kind, "name": name}
    return {**(result if isinstance(result, dict) else {}), "status": status, "kind": kind, "name": name}

