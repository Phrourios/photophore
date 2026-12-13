"""photophore-scanner CLI.

  python3 -m photophore_scanner --config scanner.toml run
  python3 -m photophore_scanner --config scanner.toml push
  python3 -m photophore_scanner --config scanner.toml scope-check 192.168.1.5
  python3 -m photophore_scanner verify-checks
"""
import argparse
import json
import sys

from . import config as configmod
from .run import push, run
from .state import State


def run_verify_checks(checks_dir: str, fixtures_dir: str) -> int:
    from .fixtures import verify

    results = verify(checks_dir, fixtures_dir)
    for r in results:
        line = (f"{r['check']} positive={r['positive']} negative={r['negative']} "
                f"coverage={r['coverage']}")
        if r["errors"]:
            line += " errors: " + "; ".join(r["errors"])
        print(line)
    return 0 if results and all(r["ok"] for r in results) else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-scanner")
    ap.add_argument("--config", default="/etc/photophore-scanner/scanner.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="scan, diff, and push events to the hub")
    sub.add_parser("push", help="push the outbox only")
    sc = sub.add_parser("scope-check", help="say whether an address is in scope")
    sc.add_argument("address")
    vc = sub.add_parser("verify-checks", help="run every check against its offline fixture")
    vc.add_argument("--checks-dir", default="sensors/scanner/checks")
    vc.add_argument("--fixtures-dir", default="sensors/scanner/fixtures")
    args = ap.parse_args(argv)

    if args.cmd == "verify-checks":
        return run_verify_checks(args.checks_dir, args.fixtures_dir)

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
