"""photophore-wazuh: Wazuh alerts to Photophore ext findings.

  python3 -m photophore_wazuh --config /etc/photophore-wazuh/wazuh.toml alert [FILE]
  python3 -m photophore_wazuh --config ... push
  python3 -m photophore_wazuh --config ... heartbeat
  python3 -m photophore_wazuh --config ... clear --agent NAME --rule ID

`alert` reads the alert JSON from FILE when given, otherwise stdin. Wazuh's
Integrator writes one alert file per match and passes its path as argv[1]
(see README). The command never raises on bad input: it logs one short line
to stderr and returns a documented exit code.

Every command holds one state lock for its whole transaction, including the
hub push, so the SDK outbox has a single writer.

Exit codes: 0 handled, 1 hub push failed, 2 bad input or config, 3 state
file could not be read or written.
"""
import argparse
import os
import sys
import time
from pathlib import Path

try:
    from photophore_sdk import Client
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import Client

from . import config as configmod
from . import parse, state

DEFAULT_CONFIG = "/etc/photophore-wazuh/wazuh.toml"
EXIT_OK = 0
EXIT_PUSH = 1
EXIT_INPUT = 2
EXIT_STATE = 3


def _error(message: str) -> None:
    print(f"photophore-wazuh: {message}", file=sys.stderr)


def _client(cfg) -> Client:
    return Client(cfg.hub_url, cfg.sensor_name, cfg.key_file, outbox_file=cfg.outbox_file,
                  ca_file=cfg.hub_ca_file, allow_plaintext=cfg.allow_plaintext)


def _push(client: Client, sender=None) -> int:
    """Send the outbox. Caller holds the state lock. Never raises."""
    if os.path.islink(client.outbox_file):
        _error("push failed (outbox is a symlink)")
        return EXIT_STATE
    try:
        result = client.send(sender)
        # The SDK rewrites the outbox through a fresh temp file, which loses
        # our mode, so put 0600 back after every send.
        state.secure(client.outbox_file)
    except state.StateError as exc:
        _error(f"push failed ({exc})")
        return EXIT_STATE
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        _error(f"push failed ({type(exc).__name__})")
        return EXIT_PUSH
    if not isinstance(result, dict):
        _error("push failed (bad hub answer)")
        return EXIT_PUSH
    if result.get("error") or result.get("status"):
        _error(f"hub push failed; {result.get('pending', 0)} events wait in the outbox")
        return EXIT_PUSH
    if result.get("rejected"):
        _error(f"hub rejected {result['rejected']} events")
        return EXIT_PUSH
    return EXIT_OK


def _last_sent(entry):
    try:
        return float(entry.get("last_sent"))
    except (TypeError, ValueError):
        return None


def _expire(cfg, data: dict, client: Client, now: float, keep: str = "") -> int:
    """Clear open rows past the TTL. Caller holds the lock. Returns a count."""
    if not cfg.clear_after_h:
        return 0
    rows = data.setdefault("open", {})
    cleared = 0
    for key, old in parse.expired(data, now, cfg.clear_after_h * 3600, keep=keep):
        target, code = old.get("target"), old.get("code")
        if isinstance(target, str) and isinstance(code, str) and target and code:
            client.clear(target, code)
        rows.pop(key, None)
        cleared += 1
    return cleared


def handle_alert(cfg, raw: bytes, now=None, sender=None) -> int:
    """One alert: filter, dedupe, queue, push. Never raises on alert content."""
    now = time.time() if now is None else float(now)
    try:
        alert = parse.load_alert(raw)
    except parse.AlertError as exc:
        _error(f"bad alert ({exc}); dropped")
        return EXIT_INPUT

    mapped, _reason = parse.map_alert(cfg, alert)
    if mapped is None:
        return EXIT_OK

    try:
        client = _client(cfg)
        with state.lock(cfg.state_dir):
            data = state.load(cfg.state_file)
            rows = data.setdefault("open", {})
            entry = rows.get(mapped["key"]) if isinstance(rows.get(mapped["key"]), dict) else None
            last = _last_sent(entry) if entry else None
            if entry is None or last is None or now - last >= cfg.refresh_s:
                client.finding(mapped["target"], mapped["code"], mapped["title"],
                               mapped["fix"], mapped["severity"])
                first = entry.get("first_seen") if entry else now
                if not isinstance(first, (int, float)) or isinstance(first, bool):
                    first = now
                rows[mapped["key"]] = parse.entry_for(mapped, now, first)
            _expire(cfg, data, client, now, keep=mapped["key"])
            state.save(cfg.state_file, data)
            state.secure(client.outbox_file)
            state.trim_outbox(client.outbox_file, cfg.max_outbox)
            code = _push(client, sender)
    except (state.StateError, OSError) as exc:
        _error(f"state error ({exc}); alert not sent")
        return EXIT_STATE
    return code


def heartbeat(cfg, sender=None, now=None) -> int:
    now = time.time() if now is None else float(now)
    try:
        client = _client(cfg)
        with state.lock(cfg.state_dir):
            data = state.load(cfg.state_file)
            if _expire(cfg, data, client, now):
                state.save(cfg.state_file, data)
            client.health()
            state.secure(client.outbox_file)
            state.trim_outbox(client.outbox_file, cfg.max_outbox)
            code = _push(client, sender)
    except (state.StateError, OSError) as exc:
        _error(f"state error ({exc}); heartbeat not sent")
        return EXIT_STATE
    return code


def push(cfg, sender=None) -> int:
    try:
        client = _client(cfg)
        with state.lock(cfg.state_dir):
            code = _push(client, sender)
            state.trim_outbox(client.outbox_file, cfg.max_outbox)
    except (state.StateError, OSError) as exc:
        _error(f"state error ({exc}); nothing pushed")
        return EXIT_STATE
    return code


def clear(cfg, agent: str, rule: str, sender=None) -> int:
    """Resolve one agent and rule now. Sends a clear even without state."""
    agent = parse.clean(agent)
    rule_id = parse.rule_text((rule or "").strip())
    if not agent or not rule_id:
        _error("clear needs --agent and --rule")
        return EXIT_INPUT
    try:
        client = _client(cfg)
        with state.lock(cfg.state_dir):
            data = state.load(cfg.state_file)
            rows = data.setdefault("open", {})
            matches = [key for key, entry in rows.items()
                       if isinstance(entry, dict) and entry.get("rule") == rule_id
                       and agent in _strings(entry)]
            sent = 0
            for key in matches:
                entry = rows.pop(key)
                target, code = entry.get("target"), entry.get("code")
                if isinstance(target, str) and isinstance(code, str) and target and code:
                    client.clear(target, code)
                    sent += 1
            fallback = not matches
            if fallback:
                client.clear(agent, f"wazuh-{rule_id}")
                sent = 1
            state.save(cfg.state_file, data)
            state.secure(client.outbox_file)
            state.trim_outbox(client.outbox_file, cfg.max_outbox)
            code = _push(client, sender)
    except (state.StateError, OSError) as exc:
        _error(f"state error ({exc}); clear not sent")
        return EXIT_STATE
    if code == EXIT_OK:
        if fallback:
            print("photophore-wazuh: no open state entry, sent the clear anyway")
        elif sent:
            print(f"photophore-wazuh: cleared {sent} open finding(s)")
        else:
            print("photophore-wazuh: no usable state row, nothing cleared")
    return code


def _strings(entry: dict) -> set:
    """Only string identity fields; a corrupt row cannot make this unhashable."""
    return {value for value in (entry.get("agent"), entry.get("agent_name"),
                                entry.get("target")) if isinstance(value, str)}


def _read_stdin(stream) -> bytes:
    if stream is None:
        stream = sys.stdin.buffer
    data = stream.read(parse.MAX_ALERT_BYTES + 1)
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return data


def _load_config(path) -> tuple:
    try:
        return configmod.load(path), ""
    except (OSError, ValueError) as exc:
        return None, str(exc)


def main(argv=None, stdin=None, sender=None, now=None) -> int:
    os.umask(0o077)  # every file this process creates is owner-only
    parser = argparse.ArgumentParser(prog="photophore-wazuh")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("command", nargs="?", default="alert",
                        choices=("alert", "push", "heartbeat", "clear"))
    parser.add_argument("file", nargs="?")
    parser.add_argument("--agent", default="")
    parser.add_argument("--rule", default="")
    args = parser.parse_args(argv)

    if args.command != "clear" and (args.agent or args.rule):
        _error("--agent and --rule belong to the clear command")
        return EXIT_INPUT

    cfg, problem = _load_config(args.config)
    if cfg is None:
        _error(f"config error ({problem})")
        return EXIT_INPUT

    if args.command == "push":
        return push(cfg, sender)
    if args.command == "heartbeat":
        return heartbeat(cfg, sender, now=now)
    if args.command == "clear":
        return clear(cfg, args.agent, args.rule, sender)

    if args.file:
        try:
            raw = parse.read_alert_file(args.file)
        except parse.AlertError as exc:
            _error(f"bad alert ({exc}); dropped")
            return EXIT_INPUT
    else:
        raw = _read_stdin(stdin)
    return handle_alert(cfg, raw, now=now, sender=sender)


if __name__ == "__main__":
    sys.exit(main())
