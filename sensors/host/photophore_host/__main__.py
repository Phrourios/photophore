"""photophore-host-sensor: check what this box exposes to the network.

  python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml run
  python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml loop
"""
import argparse
import sys
import time

from . import config as configmod
from . import writer as writermod
from .collect import run
from .outbox import Outbox, push


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-host-sensor")
    ap.add_argument("--config", default="/etc/photophore-host-sensor/host.toml")
    ap.add_argument("command", nargs="?", default="run", choices=("run", "loop", "push"))
    args = ap.parse_args(argv)
    cfg = configmod.load(args.config)
    outbox = Outbox(cfg.state_dir, max_rows=cfg.max_outbox)
    if args.command == "push":
        print(f"photophore-host-sensor: pushed {push(cfg, outbox)}")
        return 0
    if args.command == "run":
        result = run(cfg, outbox)
        print(f"photophore-host-sensor: {result['events']} events, {result['pushed']} pushed, "
              f"{result['outbox']} waiting")
        return 0
    # Only the loop sees who writes: one pass ends before anything is written.
    writer = writermod.start(cfg) if cfg.agent_watch else None
    while True:
        try:
            result = run(cfg, outbox, writer=writer)
            print(f"photophore-host-sensor: {result['events']} events, {result['pushed']} pushed, "
                  f"{result['outbox']} waiting", flush=True)
        except Exception as exc:  # keep the loop alive; the next run may work
            print(f"photophore-host-sensor: run failed ({exc}); retrying in {cfg.interval_s}s",
                  file=sys.stderr, flush=True)
        time.sleep(cfg.interval_s)


if __name__ == "__main__":
    sys.exit(main())
