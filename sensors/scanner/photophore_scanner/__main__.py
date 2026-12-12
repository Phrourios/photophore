"""photophore-scanner CLI.

  python3 -m photophore_scanner --config scanner.toml run
  python3 -m photophore_scanner --config scanner.toml push
  python3 -m photophore_scanner --config scanner.toml scope-check 192.168.1.5
"""
import argparse
import json
import sys

from . import config as configmod
from .run import push, run
from .state import State


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-scanner")
    ap.add_argument("--config", default="/etc/photophore-scanner/scanner.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="scan, diff, and push events to the hub")
    sub.add_parser("push", help="push the outbox only")
    sc = sub.add_parser("scope-check", help="say whether an address is in scope")
    sc.add_argument("address")
    args = ap.parse_args(argv)

    cfg = configmod.load(args.config)
    if args.cmd == "scope-check":
        ok = cfg.scope.allows(args.address)
        print("in scope" if ok else "OUT OF SCOPE")
        return 0 if ok else 1
    if args.cmd == "push":
        state = State(cfg.state_dir)
        print(json.dumps({"pushed": push(cfg, state), "outbox": state.outbox_size()}))
        return 0
    print(json.dumps(run(cfg)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
