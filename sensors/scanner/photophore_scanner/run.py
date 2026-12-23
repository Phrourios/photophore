"""One scanner run: discover, detect services, check AI services, diff, push."""
import json
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

from . import native, nmapscan, signing, tlsclient
from .checks import Checker, load_checks
from .probe import Prober
from .state import State, carry_forward, changes, snapshot, tool_diff
from .webchecks import WebChecker, load_web_checks

STATE_BATCH = 400  # services per event, well under the hub's 64 KB event limit
PUSH_BATCH = 200
MAX_BODY = 900_000  # under the ingest app's 1 MiB cap


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(sensor: str, kind: str, severity: str, target: str, summary: str, data: dict) -> dict:
    return {
        "v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()), "ts": now_iso(),
        "kind": kind, "severity": severity, "target": target[:256], "summary": summary[:512], "data": data,
    }


def scan(cfg, run_nmap=None, prober=None, log=print, discover=None) -> tuple[list[dict], dict]:
    """Run the scan and return (events, snapshot). Does not push.

    The engine is nmap unless `scan.native = true` (and no nmap runner is
    injected). Native mode uses a TCP connect scan and read-only probes.
    """
    started = now_iso()
    events: list[dict] = []
    ev = lambda *a: events.append(make_event(cfg.sensor_name, *a))  # noqa: E731

    native_mode = bool(getattr(cfg, "native", False)) and run_nmap is None
    if native_mode:
        ports = native.target_ports(cfg)
    else:
        ports = sorted(set(nmapscan.top_tcp_ports(cfg.nmap_services, cfg.top_ports)) | set(cfg.extra_ports))
    log(f"discovery: {len(ports)} ports over {', '.join(cfg.scope.nmap_targets())} "
        f"({'native' if native_mode else 'nmap'})")
    native_details: dict = {}
    if native_mode:
        discover = discover or native.discover
        prober = prober or Prober(cfg.scope, cfg.http_timeout)
        hosts, native_details = discover(cfg, ports, log=log, prober=prober)
        port_label = f"{len(ports)} common+extra"
    else:
        runner = run_nmap or nmapscan.run
        hosts = nmapscan.parse(runner(nmapscan.discovery_cmd(cfg, ports)))
        port_label = f"top-{cfg.top_ports}+{len(cfg.extra_ports)} extra"
    hosts = {ip: h for ip, h in hosts.items() if cfg.scope.allows(ip)}  # defence in depth
    engine = "native" if native_mode else "nmap"
    disc_end = now_iso()
    ev("scan.run", "info", ",".join(cfg.scope.nmap_targets()), f"discovery: {len(hosts)} hosts up",
       {"target": ",".join(cfg.scope.nmap_targets()), "ports": port_label,
        "check": "discovery", "started_at": started, "ended_at": disc_end, "result_count": len(hosts),
        "checked_ports": nmapscan.port_ranges(ports), "excluded": cfg.scope.nmap_excludes(), "engine": engine})

    svc_start, n_services, n_skipped = now_iso(), 0, 0
    if native_mode:
        n_services = sum(len(h.ports) for h in hosts.values())
        ev("scan.run", "info", f"{len(hosts)} hosts", f"native fingerprint: {n_services} services",
           {"target": f"{len(hosts)} hosts", "ports": "native connect and probes", "check": "service-detection",
            "started_at": svc_start, "ended_at": now_iso(), "result_count": n_services, "engine": engine})
    else:
        for ip, host in sorted(hosts.items()):
            probe_ports = [p for p in host.ports if cfg.scope.may_probe(ip, p)]
            n_skipped += len(host.ports) - len(probe_ports)
            if not probe_ports:
                continue
            detail = nmapscan.parse(runner(nmapscan.services_cmd(cfg, ip, probe_ports))).get(ip)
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
    web_findings = 0
    web_services = 0
    web_start = now_iso()
    web_keep = {}
    if getattr(cfg, "web_checks", True):
        web_checker = WebChecker(
            prober, load_web_checks(cfg.checks_dir), scope=cfg.scope,
            opt_out=getattr(cfg, "web_opt_out", []),
            rate_per_host=getattr(cfg, "web_rate_per_host", 4),
            max_requests_per_host=getattr(cfg, "web_max_requests_per_host", 60),
            throttle=getattr(prober, "_opener", None) is None,
        )
        for ip, host in sorted(hosts.items()):
            for port in sorted(host.ports):
                p = host.ports[port]
                if not cfg.scope.may_probe(ip, port):
                    continue
                if not ("http" in p.service or port in cfg.extra_ports or p.tunnel == "ssl"):
                    continue
                tls = None
                if native_details:
                    tls = native_details.get(ip, {}).get("ports", {}).get(str(port), {}).get("tls")
                found_web = web_checker.inspect(ip, port, p.tunnel, tls=tls)
                if not found_web:
                    continue
                web_services += 1
                if found_web.complete:
                    web_keep[f"{ip}:{port}"] = sorted({f.code for f in found_web.findings} | found_web.not_checked)
                if found_web.product:
                    p.product = found_web.product[:120]
                    p.version = found_web.version[:120]
                for wf in found_web.findings:
                    web_findings += 1
                    ev("web.exposure", wf.severity, f"{ip}:{port}", wf.summary,
                       {"code": wf.code, "path": wf.path, "url_path": wf.path,
                        "evidence": wf.evidence, "severity": wf.severity, "fix": wf.fix})
    ev("scan.run", "info", f"{len(hosts)} hosts", f"AI service checks: {len(ai)} services",
       {"target": f"{len(hosts)} hosts", "ports": "http-like and AI ports", "check": "ai-services",
        "started_at": ai_start, "ended_at": now_iso(), "result_count": len(ai), "http_requests": prober.requests,
        "web_findings": web_findings, "web_services": web_services, "engine": engine})

    # The state of each service that got every web check. The hub closes its other
    # open web findings on that service. A service with an unanswered request is
    # left out, so a timeout never looks like a fix.
    checked = sorted(web_keep)
    for start in range(0, len(checked), STATE_BATCH):
        part = {t: web_keep[t] for t in checked[start:start + STATE_BATCH]}
        ev("scan.run", "info", f"{len(part)} services", f"web exposure checks: {len(part)} services checked in full",
           {"target": f"{len(part)} services", "ports": "http-like and AI ports", "check": "web-exposure",
            "started_at": web_start, "ended_at": now_iso(), "result_count": len(part), "web_state": part,
            "engine": engine})

    snap = snapshot(hosts, ai)
    if native_details:
        snap["native"] = native_details
    # What this run can prove. A host or service that is not in here was not
    # checked in full, and nothing about it may be reported as gone.
    snap["checked"] = {
        "ports": ports, "ai": checker.complete,
        "hosts": sorted(ip for ip, h in hosts.items() if h.complete),
        # The native engine connects, so it skips no_probe ports. nmap sees them.
        "skipped": {ip: skipped for ip in hosts if native_mode and (
            skipped := [p for p in ports if not cfg.scope.may_probe(ip, p)])}}
    snap["_meta"] = {"started_at": started, "ended_at": now_iso(), "engine": engine, "ai_start": ai_start}
    return events, snap


def _pin_diff(pin: dict, service: dict) -> tuple[list, list, dict]:
    """(added, removed, changed) between an approved pin and the tools now."""
    body = pin.get("tools") or {}
    old = body.get("tools") if isinstance(body, dict) and "tools" in body else body
    old_fields = body.get("fields") if isinstance(body, dict) else {}
    return tool_diff(old or {}, service.get("mcp_tools") or {}, old_fields or {},
                     service.get("mcp_tool_fields") or {})


def ai_state_events(cfg, state: State, snap: dict, meta: dict) -> list[dict]:
    """The state of each service that answered every AI check, as scan.run events.

    `ai_state` maps a service to the codes that stay open: found again, or not
    decidable on this run. `mcp_pin_ok` lists the servers whose tools equal the
    approved pin. The hub closes findings from these; a service that is missing
    here keeps its findings."""
    checked = snap["checked"]["ai"]
    pins = state.mcp_pins()
    out = []
    keys = sorted(checked)
    for start in range(0, len(keys), STATE_BATCH):
        part = {k: checked[k] for k in keys[start:start + STATE_BATCH]}
        pin_ok = [k for k in part if k in pins and (snap["ai"].get(k) or {}).get("mcp_tools")
                  and not any(_pin_diff(pins[k], snap["ai"][k]))]
        out.append(make_event(
            cfg.sensor_name, "scan.run", "info", f"{len(part)} services",
            f"AI service state: {len(part)} services checked in full",
            {"target": f"{len(part)} services", "ports": "http-like and AI ports", "check": "ai-state",
             "started_at": meta["ai_start"], "ended_at": now_iso(), "result_count": len(part),
             "ai_state": part, "mcp_pin_ok": pin_ok, "engine": meta["engine"]}))
    return out


def pin_changes(state: State, ai: dict) -> list[tuple]:
    """One scan.diff tuple per MCP server whose tools differ from its pin.

    The event repeats on every run until the operator re-approves the new
    set. It never compares against the previous snapshot: a pin is the only
    baseline for this check.
    """
    out: list[tuple] = []
    pins = state.mcp_pins()
    for key, s in sorted(ai.items()):
        tools = s.get("mcp_tools") or {}
        pin = pins.get(key)
        if pin is None or not tools:
            continue
        added, removed, changed = _pin_diff(pin, s)
        if not (added or removed or changed):
            continue
        lines = list(added) + [f"{n}: {', '.join(f)}" for n, f in changed.items()]
        out.append(("scan.diff", "high", key,
                    f"{s['service']} MCP tools differ from the approved pin",
                    {"change": "mcp-rugpull", "service": s["service"], "tools": len(tools),
                     "raw_tools": "\n".join(lines)[:4096],
                     "raw_removed": "\n".join(removed)[:4096],
                     "changed_fields": changed, "approved_by": pin["approved_by"],
                     "approved_at": pin["approved_at"]}))
    return out


def run(cfg, run_nmap=None, prober=None, sender=None, log=print, discover=None) -> dict:
    t0 = time.monotonic()
    state = State(cfg.state_dir)
    events, snap = scan(cfg, run_nmap, prober, log, discover)
    meta = snap.pop("_meta")
    prev = state.last_snapshot()
    for kind, severity, target, summary, data in changes(prev, snap):
        events.append(make_event(cfg.sensor_name, kind, severity, target, summary, data))
    for kind, severity, target, summary, data in pin_changes(state, snap["ai"]):
        events.append(make_event(cfg.sensor_name, kind, severity, target, summary, data))
    # Last, so that the hub links a finding to the change event when there is one.
    events += ai_state_events(cfg, state, snap, meta)
    ai_found = len(snap["ai"])
    carry_forward(prev, snap)
    snap.pop("checked")
    state.save_snapshot(meta["started_at"], meta["ended_at"], snap)
    events.append(make_event(cfg.sensor_name, "sensor.health", "info", cfg.sensor_name,
                             f"run done: {len(snap['hosts'])} hosts, {ai_found} AI services",
                             {"seconds": round(time.monotonic() - t0, 1), "baseline": prev is None,
                              "events": len(events), "engine": meta.get("engine", "nmap")}))
    state.enqueue(events)
    pushed = push(cfg, state, sender, log)
    return {"events": len(events), "pushed": pushed, "outbox": state.outbox_size(),
            "hosts": len(snap["hosts"]), "ai": ai_found, "engine": meta.get("engine", "nmap")}


def _http_send(url: str, body: bytes, headers: dict, timeout: float = 20.0,
               context=None):
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={**headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}


def push(cfg, state: State, sender=None, log=print) -> int:
    """Send the outbox in signed batches. Stops at the first failure; the
    rest stays for the next run."""
    if sender is None:
        context = tlsclient.context_for(cfg.hub_url, getattr(cfg, "hub_ca_file", None))

        def sender(url, body, headers):
            return _http_send(url, body, headers, context=context)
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
