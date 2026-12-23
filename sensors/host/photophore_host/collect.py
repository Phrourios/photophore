"""Build the host.inventory and host.exposure events from local state."""
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import agentcfg, docker, net, procs, ufw


MAX_EXPOSURE_TARGETS = 200


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(sensor: str, kind: str, severity: str, target: str, summary: str, data: dict) -> dict:
    return {
        "v": 1,
        "sensor_id": sensor,
        "event_id": str(uuid.uuid4()),
        "ts": now_iso(),
        "kind": kind,
        "severity": severity,
        "target": target[:256],
        "summary": summary[:512],
        "data": data,
    }


def _raw_lines(lines: list[str], limit: int = 4096) -> str:
    clean = [line.replace("\x00", "").replace("\r", " ").replace("\n", " ") for line in lines]
    return "\n".join(clean)[:limit]


def _listen_map(listeners, ai_pids: set[int]) -> dict[int, list[int]]:
    mapping: dict[int, list[int]] = {}
    for item in listeners:
        if item.pid is not None and item.pid in ai_pids:
            mapping.setdefault(item.pid, []).append(item.port)
    return mapping


def collect(cfg, proc_root: Path | None = None, euid: int | None = None,
            docker_list: list[dict] | None = None, ufw_runner=None) -> list[dict]:
    """One read-only pass. Return events, inventory first, then findings."""
    proc_root = Path(proc_root) if proc_root is not None else Path(cfg.proc_root)
    listeners = net.listeners(proc_root)
    ai_procs = procs.processes(proc_root)
    ai_pids = {p.pid for p in ai_procs}
    listen_by_pid = _listen_map(listeners, ai_pids)
    ai_ports = set(cfg.ai_ports)

    # ---- Docker
    docker_checked = False
    docker_error = ""
    ports: list[dict] = []
    if not cfg.docker:
        docker_error = "disabled"
    elif docker_list is not None:
        ports = docker.published(docker_list)
        docker_checked = True
    elif docker.socket_usable(Path(cfg.docker_socket)):
        try:
            ports = docker.published(docker.containers(Path(cfg.docker_socket), cfg.timeout_s))
            docker_checked = True
        except (OSError, ValueError) as exc:
            docker_error = str(exc)[:120]
    else:
        docker_error = "socket not readable"

    # ---- UFW
    if cfg.ufw:
        ufw_result = ufw.status(ai_ports, runner=ufw_runner, euid=euid, timeout=cfg.timeout_s + 5)
    else:
        ufw_result = {"state": "disabled", "reason": "disabled", "allows": [], "ai_allows": []}

    # ---- secret variable names, never values
    names = [name[:64] for name in procs.harvest_secret_names(proc_root)[:100]]

    # ---- agent instruction and configuration files: hash only
    agent_files: dict = {}
    agent_error = ""
    agent_findings: list[dict] = []
    agent_delta = {"added": 0, "changed": 0, "removed": 0}
    agent_rebaselined = 0
    if cfg.agent_watch:
        agent_files, agent_error, agent_issues = agentcfg.scan(cfg)
        for issue in agent_issues:
            if issue["kind"] == "size":
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "medium", issue["path"],
                    f"Agent skill file is too large to hash: {issue['path']}",
                    {"code": "agent-file-too-large", "path": issue["path"],
                     "size": issue["size"], "limit": issue["limit"],
                     "fix": "Move the file out of the skill directory or reduce it below "
                            "the limit, then review the skill."},
                ))
            elif issue["kind"] == "link":
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "low", issue["path"],
                    f"Agent file links to a private file of another owner: {issue['path']}",
                    {"code": "agent-link-not-followed", "path": issue["path"],
                     "fix": "Check where the link leads. The sensor does not read the file. "
                            "Replace the link with a file, or remove it."},
                ))
            elif issue["kind"] == "count":
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "medium", issue["path"],
                    f"Agent watch stopped at the file cap: {issue['path']}",
                    {"code": "agent-watch-capped", "path": issue["path"],
                     "limit": issue["limit"],
                     "fix": "Raise agent_watch_max or reduce the number of watched "
                            "skill files."},
                ))
        previous = agentcfg.load(Path(cfg.state_dir))
        if previous is not None:
            old_files, old_scope = previous
            delta = agentcfg.diff(old_files, agent_files)
            if old_scope != agentcfg.scope(cfg):
                # The sensor now watches other files than at the last run (an
                # upgrade or a new cap). Files it had not watched before are
                # the new baseline, not additions. Changes still report.
                agent_rebaselined = len(delta["added"])
                delta["added"] = []
            agent_delta = {key: len(value) for key, value in delta.items()}
            fix = ("Review the change. If you did not make it, restore the file "
                   "from a known copy and review the agent's last session.")
            for key in delta["added"]:
                record = agent_files[key]
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "medium", key,
                    f"Agent instruction or config file added: {key}",
                    {"code": f"agent-config-changed-{record['sha256'][:12]}",
                     "path": key, "sha256": record["sha256"],
                     "size": record["size"], "fix": fix},
                ))
            for key in delta["changed"]:
                record = agent_files[key]
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "medium", key,
                    f"Agent instruction or config file changed: {key}",
                    {"code": f"agent-config-changed-{record['sha256'][:12]}",
                     "path": key, "sha256": record["sha256"],
                     "previous_sha256": old_files[key].get("sha256", ""),
                     "size": record["size"], "fix": fix},
                ))
            for key in delta["removed"]:
                old = old_files[key].get("sha256", "")
                agent_findings.append(make_event(
                    cfg.sensor_name, "host.exposure", "medium", key,
                    f"Agent instruction or config file removed: {key}",
                    {"code": f"agent-config-removed-{old[:12]}", "path": key,
                     "previous_sha256": old,
                     "fix": "Restore the file unless the removal was planned, then "
                            "review the agent's last session."},
                ))
        try:
            agentcfg.save(Path(cfg.state_dir), agent_files, agentcfg.scope(cfg))
        except OSError as exc:
            agent_error = str(exc)[:120]

    # ---- which targets each state check found. A check that could not run is
    # left out, so the hub never reads "not checked" as "fixed".
    exposures: dict[str, list[str]] = {}
    if listeners:
        exposures["wildcard-bind"] = []
    if docker_checked:
        exposures["docker-wildcard-publish"] = []
    if ufw_result["state"] in ("active", "inactive"):
        exposures["ufw-ai-allow"] = []
    if cfg.agent_watch and not agent_error:
        exposures["agent-watch-capped"] = []
        if not any(issue["kind"] == "count" for issue in agent_issues):  # the walk saw every file
            exposures.update({"agent-file-too-large": [], "agent-link-not-followed": []})

    # ---- inventory
    raw_listeners = _raw_lines([
        f"{lis.protocol} {lis.address}:{lis.port} pid={lis.pid if lis.pid is not None else '-'} {lis.process}"
        for lis in listeners
    ])
    raw_processes = _raw_lines([
        f"{p.pid} uid={p.uid} {p.pattern} listen={','.join(str(x) for x in listen_by_pid.get(p.pid, [])) or '-'} "
        f"{' '.join(procs.redact_argv(p.argv))[:240]}"
        for p in ai_procs
    ])
    inventory = make_event(
        cfg.sensor_name, "host.inventory", "info", cfg.sensor_name,
        f"host inventory: {len(listeners)} listeners, {len(ai_procs)} AI processes",
        {
            "listeners": len(listeners),
            "ai_processes": len(ai_procs),
            "listening_ports": sorted({lis.port for lis in listeners})[:200],
            "secret_env_names": names,
            "docker_checked": docker_checked,
            "docker_error": docker_error,
            "docker_published": len(ports),
            "ufw": ufw_result["state"],
            "raw_listeners": raw_listeners,
            "raw_processes": raw_processes,
            "agent_watch": cfg.agent_watch,
            "agent_files": len(agent_files),
            "agent_watch_error": agent_error,
            "agent_changes": agent_delta,
            "agent_rebaselined": agent_rebaselined,
            "exposures": exposures,
        },
    )
    events = [inventory] + agent_findings

    # ---- exposure: an AI listener on every interface. Other wildcard
    # listeners (ssh, rpc, ephemeral ports) stay in the inventory: flagging
    # them is the noise that makes people stop reading findings.
    for item in listeners:
        if not item.wildcard():
            continue
        owned_by_ai = item.pid is not None and item.pid in ai_pids
        if not (item.port in ai_ports or owned_by_ai):
            continue
        name = item.process or "unknown process"
        events.append(make_event(
            cfg.sensor_name, "host.exposure", "high",
            f"{item.address}:{item.port}",
            f"{item.protocol} port {item.port} listens on every interface ({name})",
            {
                "code": "wildcard-bind",
                "protocol": item.protocol,
                "address": item.address,
                "port": item.port,
                "pid": item.pid or 0,
                "process": name[:80],
                "fix": "Bind the service to 127.0.0.1, or to the one LAN address it needs. "
                       "A wildcard bind answers every interface, including one you did not plan for.",
            },
        ))

    # ---- exposure: a container publishing an AI port on every interface
    for port in ports:
        if not port["wildcard"]:
            continue
        if not (port["public_port"] in ai_ports or port["private_port"] in ai_ports):
            continue
        events.append(make_event(
            cfg.sensor_name, "host.exposure", "high",
            f"{port['address'] or '0.0.0.0'}:{port['public_port']}",
            f"container {port['container']} publishes port {port['public_port']} on every interface",
            {
                "code": "docker-wildcard-publish",
                "container": port["container"],
                "image": port["image"],
                "address": port["address"],
                "public_port": port["public_port"],
                "private_port": port["private_port"],
                "protocol": port["protocol"],
                "fix": "Change the compose port mapping to 127.0.0.1:PORT:PORT, or drop the publish "
                       "and reach the service through the host network.",
            },
        ))

    # ---- exposure: UFW allows an AI port
    for rule in ufw_result.get("ai_allows", []):
        events.append(make_event(
            cfg.sensor_name, "host.exposure", "medium",
            f"ufw/{rule['ports']}",
            f"UFW allows {rule['ports']}/{rule['protocol']} from {rule['source']}",
            {
                "code": "ufw-ai-allow",
                "ports": rule["ports"],
                "protocol": rule["protocol"],
                "source": rule["source"],
                "fix": "Remove the rule with ufw delete allow, or restrict it to one trusted source "
                       "address. Keep the AI port on loopback when only local tools use it.",
            },
        ))
    for event in events:
        code = event["data"].get("code")
        if code in exposures:
            exposures[code].append(event["target"])
    # Too many to list in full: say nothing rather than resolve by omission.
    for code in [c for c, targets in exposures.items() if len(targets) > MAX_EXPOSURE_TARGETS]:
        del exposures[code]
    return events


def run(cfg, outbox, sender=None, log=print, **overrides) -> dict:
    """Collect, queue and push one inventory."""
    events = collect(cfg, **overrides)
    for event in events:
        outbox.enqueue(event)
    from .outbox import push
    pushed = push(cfg, outbox, sender=sender, log=log)
    return {"events": len(events), "pushed": pushed, "outbox": outbox.size()}
