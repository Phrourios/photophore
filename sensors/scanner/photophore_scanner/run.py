"""One scanner run: discover, detect services, check AI services, diff, push."""
import json
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

from . import nmapscan, signing
from .checks import Checker, load_checks
from .probe import Prober
from .state import State, changes, snapshot

PUSH_BATCH = 200
MAX_BODY = 900_000  # under the ingest app's 1 MiB cap


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(sensor: str, kind: str, severity: str, target: str, summary: str, data: dict) -> dict:
    return {
        "v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()), "ts": now_iso(),
        "kind": kind, "severity": severity, "target": target[:256], "summary": summary[:512], "data": data,
    }


def scan(cfg, run_nmap=nmapscan.run, prober=None, log=print) -> tuple[list[dict], dict]:
    """Run the scan and return (events, snapshot). Does not push."""
    started = now_iso()
    events: list[dict] = []
    ev = lambda *a: events.append(make_event(cfg.sensor_name, *a))  # noqa: E731

    ports = sorted(set(nmapscan.top_tcp_ports(cfg.nmap_services, cfg.top_ports)) | set(cfg.extra_ports))
    log(f"discovery: {len(ports)} ports over {', '.join(cfg.scope.nmap_targets())}")
    hosts = nmapscan.parse(run_nmap(nmapscan.discovery_cmd(cfg, ports)))
    hosts = {ip: h for ip, h in hosts.items() if cfg.scope.allows(ip)}  # defence in depth
    disc_end = now_iso()
    ev("scan.run", "info", ",".join(cfg.scope.nmap_targets()), f"discovery: {len(hosts)} hosts up",
       {"target": ",".join(cfg.scope.nmap_targets()), "ports": f"top-{cfg.top_ports}+{len(cfg.extra_ports)} extra",
        "check": "discovery", "started_at": started, "ended_at": disc_end, "result_count": len(hosts),
        "excluded": cfg.scope.nmap_excludes()})

    svc_start, n_services, n_skipped = now_iso(), 0, 0
    for ip, host in sorted(hosts.items()):
        probe_ports = [p for p in host.ports if cfg.scope.may_probe(ip, p)]
        n_skipped += len(host.ports) - len(probe_ports)
        if not probe_ports:
            continue
        detail = nmapscan.parse(run_nmap(nmapscan.services_cmd(cfg, ip, probe_ports))).get(ip)
        if detail:
            for p in probe_ports:
                if p in detail.ports:
                    host.ports[p] = detail.ports[p]
                    n_services += 1
    ev("scan.run", "info", f"{len(hosts)} hosts", f"service detection: {n_services} services",
       {"target": f"{len(hosts)} hosts", "ports": "open ports", "check": "service-detection",
        "started_at": svc_start, "ended_at": now_iso(), "result_count": n_services, "no_probe_skipped": n_skipped})

    ai_start = now_iso()
    prober = prober or Prober(cfg.scope, cfg.http_timeout)
    checker = Checker(prober, load_checks(cfg.checks_dir))
    ai = {}
    for ip, host in sorted(hosts.items()):
        for port in sorted(host.ports):
            p = host.ports[port]
            if not cfg.scope.may_probe(ip, port):
                continue
            if "http" not in p.service and port not in cfg.extra_ports and p.tunnel != "ssl":
                continue
            found = checker.inspect(ip, port, p.tunnel)
            if found:
                ai[found.key()] = found
    ev("scan.run", "info", f"{len(hosts)} hosts", f"AI service checks: {len(ai)} services",
       {"target": f"{len(hosts)} hosts", "ports": "http-like and AI ports", "check": "ai-services",
        "started_at": ai_start, "ended_at": now_iso(), "result_count": len(ai), "http_requests": prober.requests})

    snap = snapshot(hosts, ai)
    snap["_meta"] = {"started_at": started, "ended_at": now_iso()}
    return events, snap


def run(cfg, run_nmap=nmapscan.run, prober=None, sender=None, log=print) -> dict:
    t0 = time.monotonic()
    state = State(cfg.state_dir)
    events, snap = scan(cfg, run_nmap, prober, log)
    meta = snap.pop("_meta")
    prev = state.last_snapshot()
    for kind, severity, target, summary, data in changes(prev, snap):
        events.append(make_event(cfg.sensor_name, kind, severity, target, summary, data))
    state.save_snapshot(meta["started_at"], meta["ended_at"], snap)
    events.append(make_event(cfg.sensor_name, "sensor.health", "info", cfg.sensor_name,
                             f"run done: {len(snap['hosts'])} hosts, {len(snap['ai'])} AI services",
                             {"seconds": round(time.monotonic() - t0, 1), "baseline": prev is None,
                              "events": len(events)}))
    state.enqueue(events)
    pushed = push(cfg, state, sender, log)
    return {"events": len(events), "pushed": pushed, "outbox": state.outbox_size(),
            "hosts": len(snap["hosts"]), "ai": len(snap["ai"])}


def _http_send(url: str, body: bytes, headers: dict, timeout: float = 20.0):
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={**headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}


def push(cfg, state: State, sender=None, log=print) -> int:
    """Send the outbox in signed batches. Stops at the first failure; the
    rest stays for the next run."""
    sender = sender or _http_send
    url = f"{cfg.hub_url}/ingest/v1/events"
    sent = 0
    while True:
        batch = state.pending(PUSH_BATCH)
        if not batch:
            return sent
        body = json.dumps({"events": [e for _, e in batch]}).encode()
        while len(body) > MAX_BODY and len(batch) > 1:
            batch = batch[: len(batch) // 2]
            body = json.dumps({"events": [e for _, e in batch]}).encode()
        try:
            status, result = sender(url, body, signing.signed_headers(cfg.sensor_name, cfg.key, body))
        except (OSError, urllib.error.URLError) as exc:
            log(f"push: hub unreachable ({exc}); {state.outbox_size()} events wait in the outbox")
            return sent
        if status != 200:
            log(f"push: hub answered {status}; {state.outbox_size()} events wait in the outbox")
            return sent
        for r in result.get("rejected", []):
            log(f"push: hub rejected event {r.get('event_id')}: {r.get('reason')}")
        state.drop([i for i, _ in batch])
        sent += result.get("accepted", 0) + result.get("duplicates", 0)
