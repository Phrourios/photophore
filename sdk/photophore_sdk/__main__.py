"""CLI: queue one event and send the outbox.

    python3 -m photophore_sdk send --hub URL --sensor NAME --key-file PATH \
        finding --target T --code C --title X --fix Y
"""
import argparse
import json
import sys

from .client import Client


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="photophore_sdk")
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
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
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
