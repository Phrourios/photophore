"""photophore-prometheus: Prometheus target health for the Photophore hub.

  python3 -m photophore_prometheus --config /etc/photophore-prometheus/prometheus.toml run
  python3 -m photophore_prometheus --config /etc/photophore-prometheus/prometheus.toml loop
  python3 -m photophore_prometheus --config /etc/photophore-prometheus/prometheus.toml push

One pass reads the active scrape targets, turns a target that stays down for
`min_failures` polls into one `ext.finding`, clears it when the target comes
back, and reports Prometheus itself when the API is unreachable. Optional
fixed PromQL checks add one finding per result identity. Everything goes to
the SDK outbox and out in signed batches. The bridge opens no listening port.
"""
import argparse
import collections
import json
import os
import stat
import sys
import time
from pathlib import Path

from . import config as configmod
from . import state
from .client import PrometheusClient, PrometheusError, check_identity, source_target

try:
    from photophore_sdk import Client as HubClient
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import Client as HubClient

TARGET_CODE = "prom-target-down"
SOURCE_CODE = "prometheus-unreachable"
TARGET_FIX = ("Check the exporter at this instance and the scrape configuration "
              "for this job. The target did not answer a scrape.")
SOURCE_FIX = ("Check that Prometheus is running, that the bridge can reach its "
              "HTTP API, and that the bearer token file, when set, is current.")


def run_pass(cfg, hub, prom=None, now: float | None = None, log=print) -> dict:
    """One poll: read targets and checks, queue events, save state."""
    prom = prom or PrometheusClient(cfg)
    source = source_target(cfg.base_url)
    now = time.time() if now is None else float(now)
    st = state.normalise(state.load(cfg.state_dir / state.STATE_NAME))
    findings = clears = 0
    errors: list[str] = []

    try:
        targets = prom.targets()
    except PrometheusError as exc:
        if not st["source_down"]:
            hub.finding(source, SOURCE_CODE,
                        f"Prometheus at {source} is unreachable",
                        SOURCE_FIX, severity="high")
            st["source_down"] = True
            findings += 1
        hub.health()
        state.save(cfg.state_dir / state.STATE_NAME, st)
        return {"targets": 0, "checks": 0, "findings": findings, "clears": 0,
                "errors": [], "source_down": True, "baseline": st["baseline"],
                "source": str(exc), "stale_removed": 0,
                "truncated_targets": False}

    if st["source_down"]:
        hub.clear(source, SOURCE_CODE)
        st["source_down"] = False
        clears += 1
    targets_truncated = bool(getattr(prom, "truncated_targets", False))
    if targets_truncated:
        log("photophore-prometheus: target list capped; later targets are not "
            "watched and stale clearing is deferred")

    seen = {row["key"]: row for row in targets}
    baseline = not st["baseline"]
    if baseline:
        for key, row in seen.items():
            st["targets"][key] = {"failures": 0, "alerting": False,
                                  "last_seen": now, "health": row["health"]}
        st["baseline"] = True
    else:
        for key in sorted(seen):
            row = st["targets"].get(key) or {"failures": 0, "alerting": False,
                                             "last_seen": now, "health": "unknown"}
            health = seen[key]["health"]
            row["last_seen"] = now
            if health == "down":
                row["failures"] = min(int(row.get("failures", 0)) + 1, 1_000_000)
                if row["failures"] >= cfg.min_failures and not row["alerting"]:
                    hub.finding(key, TARGET_CODE,
                                f"Scrape target {key} is down", TARGET_FIX,
                                severity="high")
                    row["alerting"] = True
                    findings += 1
            elif health == "up":
                row["failures"] = 0
                if row["alerting"]:
                    hub.clear(key, TARGET_CODE)
                    row["alerting"] = False
                    clears += 1
            # unknown is neither up nor down: counters and open findings stay.
            row["health"] = health
            st["targets"][key] = row

    stale_removed = 0
    if not targets_truncated:
        for key in sorted(st["targets"]):
            if key in seen:
                continue
            row = st["targets"][key]
            if now - float(row.get("last_seen", now)) < cfg.stale_after_s:
                continue
            if row.get("alerting"):
                hub.clear(key, TARGET_CODE)
                clears += 1
            del st["targets"][key]
            stale_removed += 1

    configured = {check.name for check in cfg.checks}
    for old in sorted(set(st["checks"]) - configured):
        for identity in st["checks"].pop(old):
            hub.clear(source, f"prom-check-{old}-{identity}")
            clears += 1

    for check in cfg.checks:
        try:
            metrics, check_truncated = prom.query(check.query)
        except PrometheusError as exc:
            errors.append(f"check {check.name}: {exc}")
            continue
        current = sorted({check_identity(metric) for metric in metrics})
        previous = set(st["checks"].get(check.name, []))
        for identity in current:
            if identity not in previous:
                hub.finding(source, f"prom-check-{check.name}-{identity}",
                            check.title, check.fix, severity=check.severity)
                findings += 1
        if check_truncated:
            current_state = sorted(previous | set(current))
            if len(current) > len(previous):
                log(f"photophore-prometheus: check {check.name} returned more than "
                    f"{len(current)} results; clears are skipped this pass")
        else:
            current_state = current
            for identity in sorted(previous - set(current)):
                hub.clear(source, f"prom-check-{check.name}-{identity}")
                clears += 1
        st["checks"][check.name] = current_state

    hub.health()
    state.save(cfg.state_dir / state.STATE_NAME, st)
    return {"targets": len(seen), "checks": len(cfg.checks), "findings": findings,
            "clears": clears, "errors": errors, "source_down": False,
            "baseline": baseline, "source": "", "stale_removed": stale_removed,
            "truncated_targets": targets_truncated}


def trim_outbox(path: Path, max_events: int) -> int:
    """Drop events above the cap, keeping clears as long as the cap allows.

    A dropped clear would leave a resolved finding open, so clears win over
    findings of the same age. Returns how many events went.
    """
    clears: collections.deque[tuple[int, str]] = collections.deque(maxlen=max_events)
    others: collections.deque[tuple[int, str]] = collections.deque(maxlen=max_events)
    total = 0
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, encoding="utf-8") as handle:
            for line in handle:
                text = line.rstrip("\n")
                if not text.strip():
                    continue
                index = total
                total += 1
                try:
                    serious = json.loads(text).get("kind") == "ext.clear"
                except (ValueError, AttributeError):
                    serious = False
                if serious:
                    clears.append((index, text))
                else:
                    others.append((index, text))
    except (OSError, UnicodeDecodeError):
        return 0
    if total <= max_events:
        return 0
    room = max_events - len(clears)
    kept = list(clears)
    if room > 0:
        kept.extend(list(others)[-room:])
    kept.sort()
    state.atomic_write(path, "\n".join(line for _, line in kept) + "\n")
    return total - len(kept)


def ensure_state_dir(path: Path) -> None:
    """Create the state directory owner-only, and remove group and world bits."""
    if path.is_symlink():
        raise ValueError(f"state_dir {path} is a symlink")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError(f"state_dir {path} is a symlink")
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        path.chmod(0o700)


def main(argv=None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="photophore-prometheus")
    parser.add_argument("--config", default="/etc/photophore-prometheus/prometheus.toml")
    parser.add_argument("command", nargs="?", default="run",
                        choices=("run", "loop", "push"))
    args = parser.parse_args(argv)
    try:
        cfg = configmod.load(args.config)
        ensure_state_dir(cfg.state_dir)
        hub = HubClient(cfg.hub_url, cfg.sensor_name, cfg.key_file,
                        outbox_file=cfg.state_dir / state.OUTBOX_NAME,
                        ca_file=cfg.hub_ca_file, allow_plaintext=cfg.allow_plaintext)
        if args.command == "push":
            result = hub.send()
            dropped = trim_outbox(hub.outbox_file, cfg.max_outbox)
            print(f"photophore-prometheus: pushed {result['sent']}, "
                  f"{result['pending']} waiting, {dropped} dropped")
            return 0
        if args.command == "run":
            result = run_pass(cfg, hub)
            for error in result["errors"]:
                print(f"photophore-prometheus: {error}", file=sys.stderr)
            if result["source"]:
                print(f"photophore-prometheus: {result['source']}", file=sys.stderr)
            sent = hub.send()
            dropped = trim_outbox(hub.outbox_file, cfg.max_outbox)
            print(f"photophore-prometheus: {result['targets']} targets, "
                  f"{result['checks']} checks, {result['findings']} findings, "
                  f"{result['clears']} clears, {sent['sent']} pushed, "
                  f"{sent['pending']} waiting, {dropped} dropped")
            return 1 if result["findings"] or result["errors"] else 0
    except (OSError, ValueError) as exc:
        print(f"photophore-prometheus: {exc}", file=sys.stderr)
        return 1

    while True:
        try:
            result = run_pass(cfg, hub)
            sent = hub.send()
            trim_outbox(hub.outbox_file, cfg.max_outbox)
            print(f"photophore-prometheus: {result['targets']} targets, "
                  f"{result['findings']} findings, {result['clears']} clears, "
                  f"{sent['sent']} pushed, {sent['pending']} waiting", flush=True)
        except Exception as exc:  # noqa: BLE001 - the loop must survive a pass
            print(f"photophore-prometheus: pass failed ({type(exc).__name__}: {exc}); "
                  f"retrying in {cfg.interval_s}s", file=sys.stderr, flush=True)
        time.sleep(cfg.interval_s)


if __name__ == "__main__":
    sys.exit(main())
