"""CLI: queue one event, push the outbox, or verify a connector manifest.

    python3 -m photophore_sdk send --hub URL --sensor NAME --key-file PATH \
        finding --target T --code C --title X --fix Y
    python3 -m photophore_sdk verify connector.json --json
    PHOTOPHORE_JOIN_TOKEN=ppj_... python3 -m photophore_sdk node join --hub URL --name NAME
    python3 -m photophore_sdk node heartbeat
    python3 -m photophore_sdk node push --kind reach [--drop-paths] FILE
"""
import argparse
import json
import os
import sys

from . import __version__
from . import manifest as manifest_mod
from .client import Client
from .node import ARTIFACT_KINDS


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="photophore_sdk")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    send = sub.add_parser("send", help="queue one event and push the outbox")
    send.add_argument("--hub", required=True,
                      help="hub base URL, for example https://hub.lan:8421 or http://127.0.0.1:8421")
    send.add_argument("--sensor", required=True, help="registered external sensor name")
    send.add_argument("--key-file", required=True, help="file that holds the sensor key")
    send.add_argument("--outbox", default=None, help="outbox file (default next to the key file)")
    send.add_argument("--ca-file", default=None, help="the hub's CA certificate for https")
    send.add_argument("--allow-plaintext", action="store_true",
                      help="accept http to a LAN hub (cleartext; not recommended)")

    kinds = send.add_subparsers(dest="kind", required=True)

    finding = kinds.add_parser("finding", help="report a finding (ext.finding)")
    finding.add_argument("--target", required=True)
    finding.add_argument("--code", required=True)
    finding.add_argument("--title", required=True)
    finding.add_argument("--fix", required=True)
    finding.add_argument("--severity", default="medium", choices=("info", "low", "medium", "high"))

    clear = kinds.add_parser("clear", help="resolve a finding (ext.clear)")
    clear.add_argument("--target", required=True)
    clear.add_argument("--code", required=True)

    kinds.add_parser("health", help="send a heartbeat (sensor.health)")

    verify = sub.add_parser("verify", help="validate a connector manifest and its file hashes")
    verify.add_argument("path", help="path to connector.json")
    verify.add_argument("--json", action="store_true", help="print a machine-readable result")

    node = sub.add_parser("node", help="join a hub as a fleet node, send a heartbeat, or push an artifact")
    node_sub = node.add_subparsers(dest="node_cmd", required=True)
    nj = node_sub.add_parser("join", help="trade a one-time join token for a node key")
    nj.add_argument("--hub", required=True, help="ingest URL, for example https://hub.lan:8421")
    nj.add_argument("--name", required=True, help="node name: 3 to 32 of a-z, 0-9 and -")
    nj.add_argument("--token-file", default=None,
                    help="file with the join token (default: PHOTOPHORE_JOIN_TOKEN)")
    nj.add_argument("--ca-file", default=None, help="the hub's CA certificate for https")
    nj.add_argument("--config-dir", default=None, help="default ~/.config/photophore-node")
    nj.add_argument("--allow-plaintext", action="store_true",
                    help="accept http to a LAN hub (cleartext; not recommended)")
    nh = node_sub.add_parser("heartbeat", help="send one node.heartbeat")
    nh.add_argument("--config-dir", default=None)
    np_ = node_sub.add_parser("push", help="send a declared inventory, a reach document or a host list")
    np_.add_argument("file", help="JSON from `phrour-repograph declared --out` or `reach --out`")
    np_.add_argument("--kind", required=True, choices=ARTIFACT_KINDS)
    np_.add_argument("--name", default=None,
                     help="artifact name (declared inventory only; a reach document uses its repo)")
    np_.add_argument("--drop-paths", action="store_true",
                     help="replace file paths with short SHA-256 tags before the push")
    np_.add_argument("--config-dir", default=None)
    return p


def _node(args) -> int:
    from . import node as node_mod

    try:
        if args.node_cmd == "join":
            if args.token_file:
                token = open(args.token_file, encoding="utf-8").read().strip()
            else:
                token = os.environ.get("PHOTOPHORE_JOIN_TOKEN", "").strip()
            if not token:
                print("no join token: set PHOTOPHORE_JOIN_TOKEN or pass --token-file", file=sys.stderr)
                return 2
            result = node_mod.join(args.hub, token, args.name, ca_file=args.ca_file,
                                   config_dir=args.config_dir, allow_plaintext=args.allow_plaintext)
        elif args.node_cmd == "push":
            result = node_mod.push(args.file, args.kind, name=args.name, hide_paths=args.drop_paths,
                                   config_dir=args.config_dir)
        else:
            result = node_mod.heartbeat(config_dir=args.config_dir)
    except (node_mod.NodeError, ValueError, OSError) as exc:
        print(f"node: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    if args.node_cmd == "push":
        return 0 if result.get("status") in (200, 201) else 1
    if args.node_cmd == "heartbeat":
        return 0 if result.get("pending", 0) == 0 and "error" not in result and "status" not in result else 1
    return 0


def _verify(path: str, as_json: bool) -> int:
    try:
        value, errors = manifest_mod.check(path)
    except manifest_mod.ManifestError as exc:
        if as_json:
            print(json.dumps({"ok": False, "manifest": None, "errors": [str(exc)]}, sort_keys=True))
        else:
            print(str(exc), file=sys.stderr)
        return 2
    result = {"ok": not errors, "manifest": value.get("id") if value else None, "errors": errors}
    if as_json:
        print(json.dumps(result, sort_keys=True))
    elif errors:
        print(f"manifest {path} is not valid:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
    else:
        print(f"manifest {path} is valid")
    return 0 if not errors else 1


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify":
        return _verify(args.path, args.json)
    if args.command == "node":
        return _node(args)

    try:
        client = Client(args.hub, args.sensor, args.key_file, outbox_file=args.outbox,
                        ca_file=args.ca_file, allow_plaintext=args.allow_plaintext)
    except ValueError as exc:
        print(f"send: {exc}", file=sys.stderr)
        return 2

    if args.kind == "finding":
        client.finding(args.target, args.code, args.title, args.fix, args.severity)
    elif args.kind == "clear":
        client.clear(args.target, args.code)
    else:
        client.health()

    result = client.send()
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("pending", 0) == 0 and "error" not in result else 1


if __name__ == "__main__":
    sys.exit(main())
