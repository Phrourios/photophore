"""photophore-unifi: read-only UniFi telemetry for the Photophore hub.

  python3 -m photophore_unifi --config /etc/photophore-unifi/unifi.toml run
  python3 -m photophore_unifi --config /etc/photophore-unifi/unifi.toml loop
  python3 -m photophore_unifi --config /etc/photophore-unifi/unifi.toml push

One pass reads sites, devices and clients from the local Network API, turns
change-driven inventory into events, optionally folds local exports for
health, flows and threats, queues everything in the outbox and pushes signed
batches to the hub. It never writes to the console and never prints a key.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from . import config as configmod
from . import parse, state
from .client import APIError, NetworkAPI
from .outbox import Outbox, push


def _export(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise APIError(f"export {Path(path).name} could not be read ({exc})") from None


def _flow_rows(payload) -> list:
    if isinstance(payload, dict):
        rows = payload.get("data", [])
        return rows if isinstance(rows, list) else []
    return payload if isinstance(payload, list) else []


def collect(cfg, outbox: Outbox, api=None) -> dict:
    """One pass: collect, enqueue, save state. Returns counts by kind."""
    api = api or NetworkAPI(cfg)
    site_id = api.site_id()
    devices = api.devices(site_id)
    clients = api.clients(site_id)
    previous = state.load(cfg.state_dir / "unifi-state.json")

    events, device_state = parse.device_events(
        cfg.sensor_name, devices, previous.get("devices", {}))
    client_ev, client_state = parse.client_events(
        cfg.sensor_name, clients, previous.get("clients", {}))
    events.extend(client_ev)
    if cfg.health_file:
        events.extend(parse.health_events(cfg.sensor_name, _export(cfg.health_file)))
    if cfg.flows_file:
        events.extend(parse.flow_events(cfg.sensor_name, _flow_rows(_export(cfg.flows_file)),
                                        cfg.top_n))
    if cfg.threats_file:
        events.extend(parse.threat_events(cfg.sensor_name, _export(cfg.threats_file)))
    forward_state = previous.get("port_forwards", {})
    if cfg.port_forwards_file:
        forward_ev, forward_state = parse.portforward_events(
            cfg.sensor_name, _export(cfg.port_forwards_file), forward_state, time.time())
        events.extend(forward_ev)
    events.append(parse.build(cfg.sensor_name, "sensor.health", cfg.sensor_name,
                              "sensor health", {
                                  "devices": len(devices), "clients": len(clients),
                                  "sdk": "photophore-unifi",
                              }))

    for event in events:
        outbox.enqueue(event)
    state.save(cfg.state_dir / "unifi-state.json",
               {"devices": device_state, "clients": client_state, "port_forwards": forward_state})
    counts: dict[str, int] = {}
    for event in events:
        counts[event["kind"]] = counts.get(event["kind"], 0) + 1
    return {"events": len(events), "kinds": counts, "site": site_id,
            "devices": len(devices), "clients": len(clients)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-unifi")
    ap.add_argument("--config", default="/etc/photophore-unifi/unifi.toml")
    ap.add_argument("command", nargs="?", default="run", choices=("run", "loop", "push"))
    args = ap.parse_args(argv)
    cfg = configmod.load(args.config)
    outbox = Outbox(cfg.state_dir, max_rows=cfg.max_outbox)
    if args.command == "push":
        print(f"photophore-unifi: pushed {push(cfg, outbox)}")
        return 0
    if args.command == "run":
        result = collect(cfg, outbox)
        pushed = push(cfg, outbox)
        print(f"photophore-unifi: {result['events']} events {result['kinds']}, "
              f"{pushed} pushed, {outbox.size()} waiting")
        return 0
    while True:
        try:
            result = collect(cfg, outbox)
            pushed = push(cfg, outbox)
            print(f"photophore-unifi: {result['events']} events {result['kinds']}, "
                  f"{pushed} pushed, {outbox.size()} waiting", flush=True)
        except APIError as exc:
            print(f"photophore-unifi: pass failed ({exc}); retrying in {cfg.interval_s}s",
                  file=sys.stderr, flush=True)
        except Exception as exc:  # keep the loop alive; the next pass may work
            print(f"photophore-unifi: pass failed ({type(exc).__name__}); "
                  f"retrying in {cfg.interval_s}s", file=sys.stderr, flush=True)
        time.sleep(cfg.interval_s)


if __name__ == "__main__":
    sys.exit(main())
