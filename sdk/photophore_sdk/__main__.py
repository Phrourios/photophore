"""CLI: queue one event, push the outbox, or verify a connector manifest.

    python3 -m photophore_sdk send --hub URL --sensor NAME --key-file PATH \
        finding --target T --code C --title X --fix Y
    python3 -m photophore_sdk verify connector.json --json
"""
import argparse
import json
import sys

from . import __version__
from . import manifest as manifest_mod
from .client import Client


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="photophore_sdk")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    send = sub.add_parser("send", help="queue one event and push the outbox")
    send.add_argument("--hub", required=True, help="hub base URL, for example http://127.0.0.1:8421")
    send.add_argument("--sensor", required=True, help="registered external sensor name")
    send.add_argument("--key-file", required=True, help="file that holds the sensor key")
    send.add_argument("--outbox", default=None, help="outbox file (default next to the key file)")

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
    return p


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

    client = Client(args.hub, args.sensor, args.key_file, outbox_file=args.outbox)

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
