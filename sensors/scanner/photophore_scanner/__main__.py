"""photophore-scanner CLI.

  python3 -m photophore_scanner --config scanner.toml run
  python3 -m photophore_scanner --config scanner.toml push
  python3 -m photophore_scanner --config scanner.toml scope-check 192.168.1.5
  python3 -m photophore_scanner --config scanner.toml verify-checks
  python3 -m photophore_scanner --config scanner.toml mcp-approve [--target IP:PORT] [--by NAME]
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
    ma = sub.add_parser("mcp-approve", help="pin the MCP tool set read in the last snapshot")
    ma.add_argument("--target", default="", help="one IP:PORT; default is every MCP server")
    ma.add_argument("--by", default="operator", help="who approves this tool set")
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
    if args.cmd == "mcp-approve":
        return mcp_approve(cfg, args.target, args.by)
    print(json.dumps(run(cfg)))
    return 0


def mcp_approve(cfg, target: str, approved_by: str) -> int:
    if target and not (target.count(":") == 1 and target.rsplit(":", 1)[1].isdigit()):
        print(f"--target must be IP:PORT, got {target!r}")
        return 2
    state = State(cfg.state_dir)
    snap = state.last_snapshot()
    if snap is None:
        print("no snapshot yet: run a scan first")
        return 2
    ai = snap.get("ai", {})
    if target:
        if target not in ai:
            print(f"target {target} is not in the last snapshot")
            return 2
        if not ai[target].get("mcp_tools"):
            print(f"target {target} has no MCP tools in the last snapshot")
            return 2
        selected = {target: ai[target]}
    else:
        selected = {k: s for k, s in ai.items() if s.get("mcp_tools")}
    if not selected:
        print("no MCP servers in the last snapshot")
        return 1
    for key, svc in sorted(selected.items()):
        state.mcp_approve(key, {"tools": svc["mcp_tools"],
                                "fields": svc.get("mcp_tool_fields", {})}, approved_by)
        print(f"approved {key}: {len(svc['mcp_tools'])} tool(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
