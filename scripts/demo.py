#!/usr/bin/env python3
"""Open the console on a fictional network. Nothing is scanned.

  .venv/bin/python scripts/demo.py                 # http://127.0.0.1:8430
  .venv/bin/python scripts/demo.py --port 9000

The events are invented, but the hub code is real: each event passes the same
validation, storage and finding rules as an event from a sensor. The advisories
are real ones for vLLM 0.10.1 (OSV, read 2026-12-22). All data goes into a
temporary directory that is deleted when you stop the demo. Your own hub
database is not opened.

The README and website screenshots come from this demo.
"""
import argparse
import hashlib
import os
import random
import shutil
import signal
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

USER = "analyst"
PASSWORD = "photophore-demo"
DAYS = 21       # history to create
LEARN_DAYS = 14  # the rest is production

HOSTS = [  # address, ports, vendor, services text
    ("192.168.20.1", [22, 53, 443], "Ubiquiti Inc", "22\tssh\tOpenSSH\t9.2"),
    ("192.168.20.10", [22, 8006], "Intel Corporate", "8006\thttps\tProxmox VE\t9.1"),
    ("192.168.20.21", [22, 8000, 9100], "ASUSTek", "8000\thttp\tvLLM\t0.10.1"),
    ("192.168.20.22", [22, 8080], "ASUSTek", "8080\thttp\tllama-swap\t"),
    ("192.168.20.23", [22, 8188], "Micro-Star", "8188\thttp\tComfyUI\t"),
    ("192.168.20.30", [22, 80, 3000], "Intel Corporate", "3000\thttp\tOpen WebUI\t"),
    ("192.168.20.31", [22, 8811], "Intel Corporate", "8811\thttp\tMCP server\t"),
    ("192.168.20.40", [22, 445, 2049], "Synology", "445\tmicrosoft-ds\tSamba\t4.21"),
    ("192.168.20.51", [22], "Apple", "22\tssh\tOpenSSH\t10.0"),
    ("192.168.20.52", [22], "Framework", "22\tssh\tOpenSSH\t10.0"),
    ("192.168.20.90", [11434], "Raspberry Pi", "11434\thttp\tOllama\t"),
]

ADVISORIES = [  # id, CVE, fixed, severity, summary
    ("GHSA-94f4-hr76-p5j6", "CVE-2026-48746", "0.22.0", "high", "vLLM: OpenAI auth bypass"),
    ("GHSA-4r2x-xpjr-7cvv", "CVE-2026-22778", "0.14.1", "high", "vLLM has RCE In Video Processing"),
    ("GHSA-6757-hggm-hp2w", "CVE-2026-115912", "0.32.0", "high",
     "vLLM: Public multimodal SHM handle forgery reaches worker-side pickle.loads()"),
    ("GHSA-8fr4-5q9j-m8gm", "CVE-2025-66448", "0.11.1", "high",
     "vLLM vulnerable to remote code execution via transformers_utils/get_config"),
    ("GHSA-wr9h-g72x-mwhm", "CVE-2025-59425", "0.11.0", "high", "vLLM is vulnerable to timing attack at bearer auth"),
    ("GHSA-3f6c-7fw2-ppm4", "CVE-2025-6242", "0.11.0", "high",
     "vLLM is vulnerable to Server-Side Request Forgery (SSRF) through MediaConnector class"),
    ("GHSA-69j4-grxj-j64p", "CVE-2025-62426", "0.11.1", "medium",
     "vLLM vulnerable to DoS via large Chat Completion or Tokenization requests"),
    ("GHSA-6fvq-23cw-5628", "CVE-2025-61620", "0.11.0", "medium",
     "vLLM: Resource-Exhaustion (DoS) through Malicious Jinja Template"),
]


def iso(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class Demo:
    """Feeds events in time order, with the hub's own clock set to each event."""

    def __init__(self, now: datetime):
        self.rng = random.Random(20)
        self.now = now
        self.clock = now - timedelta(days=DAYS)
        self.queue: list[tuple[datetime, str, dict]] = []

    def patch_clock(self) -> None:
        from app import audit, learning
        learning._CLOCK = lambda: self.clock.timestamp()
        self._stamped = [m for name, m in list(sys.modules.items())
                         if name.startswith("app.") and hasattr(m, "now_iso")]
        self._saved = [m.now_iso for m in self._stamped]
        for module in self._stamped:
            module.now_iso = lambda: iso(self.clock)
        assert audit in self._stamped

    def restore_clock(self) -> None:
        import time

        from app import learning
        for module, real in zip(self._stamped, self._saved):
            module.now_iso = real
        learning._CLOCK = time.time

    def at(self, days_ago: float, sensor: str, kind: str, severity: str, target: str,
           summary: str, /, **data) -> None:
        if kind.startswith("ai.") and kind != "ai.exposure":
            data["schema"] = f"photophore.{kind}/1"
        self.queue.append((self.now - timedelta(days=days_ago), sensor, {
            "v": 1, "kind": kind, "severity": severity, "target": target,
            "summary": summary, "data": data}))

    # ------------------------------------------------------------- the story
    def network(self) -> None:
        net = "192.168.20.0/24"
        for day in range(DAYS, 0, -1):
            for shift in (0.0, 0.5):
                ago = day - shift - 0.03
                started, ended = self.now - timedelta(days=ago, seconds=95), self.now - timedelta(days=ago)
                for check, ports, count in (("discovery", "ping sweep", len(HOSTS)),
                                            ("services", "top 1000 and AI ports", 24),
                                            ("ai-services", "AI ports", 6)):
                    self.at(ago, "scanner-1", "scan.run", "info", net, f"{check}: {count} results",
                            check=check, target=net, ports=ports, result_count=count, engine="nmap",
                            started_at=iso(started), ended_at=iso(ended))
                if day == DAYS or shift:
                    for address, ports, vendor, services in HOSTS:
                        mac = "02:00:00:" + ":".join(hashlib.sha256(address.encode()).hexdigest()[i:i + 2]
                                                     for i in (0, 2, 4))
                        self.at(ago, "scanner-1", "scan.host", "info", address,
                                f"host up with {len(ports)} open TCP ports", ports=ports, mac=mac,
                                vendor=vendor, ai_ports=[], raw_services="\n".join(
                                    [f"{p}\t\t\t" for p in ports if not services.startswith(f"{p}\t")]
                                    + [services]))
        first = DAYS - 0.05
        for target, service, auth in (
            ("192.168.20.21:8000", "vllm", "required"), ("192.168.20.30:3000", "open-webui", "required"),
            ("192.168.20.31:8811", "mcp-http", "required")):
            self.at(first, "scanner-1", "ai.exposure", "info", target,
                    f"{service} found, auth {auth}", service=service, auth=auth, model_count=3)
        self.at(first, "scanner-1", "ai.exposure", "high", "192.168.20.22:8080",
                "llama-swap serves 6 models without a login", service="llama-swap", finding="no-auth",
                auth="none", model_count=6)
        self.at(9.2, "scanner-1", "scan.diff", "info", "192.168.20.22:8080", "llama-swap now asks for a key",
                change="finding-resolved", finding="no-auth")
        self.at(9.2, "scanner-1", "ai.exposure", "info", "192.168.20.22:8080",
                "llama-swap found, auth required", service="llama-swap", auth="required", model_count=6)
        self.at(1.4, "scanner-1", "ai.exposure", "high", "192.168.20.23:8188",
                "comfyui answers without a login", service="comfyui", finding="no-auth", auth="none", model_count=0)
        self.at(3.1, "scanner-1", "scan.diff", "medium", "192.168.20.31:8811", "mcp-http MCP tool list changed",
                change="mcp-tools-changed", raw_tools="run_shell\nread_file: description",
                raw_removed="", changed_fields={"read_file": ["description"]}, tools=9)
        self.at(0.21, "scanner-1", "scan.diff", "medium", "192.168.20.22:8080",
                "llama-swap model digest changed", change="model-digest-changed", raw_models="qwen3-coder:30b")
        self.at(12.3, "scanner-1", "scan.diff", "low", "192.168.20.40:5000", "port 5000/tcp opened",
                change="port-open", service="http", raw_product="", raw_version="")
        self.at(6.3, "scanner-1", "scan.diff", "info", "192.168.20.40:5000", "port 5000/tcp closed",
                change="port-closed")
        self.at(2.6, "scanner-1", "web.exposure", "medium", "http://192.168.20.30/",
                "Directory listing is on at /exports/", code="directory-listing", path="/exports/")

    def hosts(self) -> None:
        listeners = {
            "gpu-node-1": ["tcp 0.0.0.0:22 pid=811 sshd", "tcp 192.168.20.21:8000 pid=2201 python"],
            "gpu-node-2": ["tcp 0.0.0.0:22 pid=790 sshd", "tcp 192.168.20.22:8080 pid=1913 llama-swap"]}
        for sensor, lines in listeners.items():
            for step in range(DAYS * 4):
                ago = DAYS - step / 4 - 0.02
                if ago < 0.02:
                    continue
                extra = ["tcp 0.0.0.0:8888 pid=40122 jupyter-lab"] if sensor == "gpu-node-1" and ago < 0.8 else []
                exposures = {"wildcard-bind": ["0.0.0.0:8888"] if extra else []}
                self.at(ago, sensor, "host.inventory", "info", sensor,
                        f"host inventory: {len(lines + extra)} listeners, 2 AI processes",
                        listeners=len(lines + extra), ai_processes=2, raw_listeners="\n".join(lines + extra),
                        raw_processes="", exposures=exposures, agent_watch=True, agent_files=42)
        self.at(0.79, "gpu-node-1", "host.exposure", "high", "0.0.0.0:8888",
                "tcp port 8888 listens on every interface (jupyter-lab)", code="wildcard-bind", protocol="tcp",
                address="0.0.0.0", port=8888, pid=40122, process="jupyter-lab",
                fix="Bind the service to 127.0.0.1, or to the one LAN address it needs.")
        for ago, path in ((17.5, "/srv/agents/triage/AGENTS.md"), (4.4, "/srv/agents/build/.mcp.json")):
            digest = hashlib.sha256(path.encode()).hexdigest()
            self.at(ago, "gpu-node-2", "host.exposure", "medium", path,
                    f"Agent instruction or config file changed: {path}",
                    code=f"agent-config-changed-{digest[:12]}", path=path, sha256=digest, size=3104,
                    fix="Review the change. If you did not make it, restore the file from a known copy.")

    def automations(self) -> None:
        """Four jobs on the shared model server: two of them need a model."""
        def sign(kind, name, route, file, line):
            return {"sign": kind, "name": name, "route": route, "file": file, "line": line}

        jobs = [
            {"name": "ticket-triage", "trigger": "timer", "schedule": "*-*-* 03:00:00", "owner": "sam",
             "program": "/home/sam/triage/run.sh", "ai_use": "agent", "routes": [], "open_permissions": True,
             "signs": [sign("agent", "Claude Code", "", "/home/sam/triage/run.sh", 14)], "built_with": ["CLAUDE.md"]},
            {"name": "sales-summary", "trigger": "cron", "schedule": "0 6 * * 1-5", "owner": "dana",
             "program": "/home/dana/summary/main.py", "ai_use": "calls", "routes": ["openai"],
             "signs": [sign("calls", "openai", "openai", "/home/dana/summary/llm.py", 3)], "built_with": [".cursor"]},
            {"name": "backup-report", "trigger": "timer", "schedule": "daily", "owner": "root",
             "program": "/opt/backup/report.py", "ai_use": "none", "signs": [], "built_with": ["AGENTS.md"]},
            {"name": "invoice-sync", "trigger": "always-on", "schedule": "", "owner": "dana",
             "program": "", "ai_use": "unknown", "signs": [], "built_with": [],
             "unread": [{"file": "/opt/invoice/sync", "why": "compiled program"}]}]
        ids = []
        for job in jobs:
            job = {"id": hashlib.sha256(job["name"].encode()).hexdigest()[:20], "enabled": True, "routes": [],
                   "open_permissions": False, "unread": [], "files_read": 0 if job["ai_use"] == "unknown" else 2,
                   "source": f"/etc/systemd/system/{job['name']}.timer", **job}
            ids.append(job["id"])
            target = f"{job['trigger']}/{job['name']}/{job['id'][:6]}"
            self.at(1.4, "gpu-node-2", "host.automation", "info", target, f"automation: {job['name']}", **job)
            if job["ai_use"] in ("agent", "calls"):
                high = job["open_permissions"]
                self.at(1.39, "gpu-node-2", "host.exposure", "high" if high else "medium", target,
                        f"Agent permission prompts are off: Scheduled job {job['name']} can start Claude Code" if high
                        else f"Scheduled job {job['name']} can call an AI model ({job['schedule']})",
                        code="ai-automation", fix="Find out who owns this job. Accept it with that answer, or turn "
                        "it off.", **{k: job[k] for k in ("trigger", "name", "schedule", "owner", "ai_use", "signs")})
        self.at(0.01, "gpu-node-2", "host.inventory", "info", "gpu-node-2", "host inventory: 2 listeners",
                automations={"ids": ids, "checked": ["systemd", "cron"], "capped": False, "not_checked": [
                    {"source": "containers", "why": "schedules and code inside containers are not read"}]})

    def decoy(self) -> None:
        for ago in (19.2, 15.8, 13.1, 11.4, 8.7, 8.6, 5.2, 2.2, 0.9):
            self.at(ago, "decoy-1", "pot.session", "low", "192.168.20.51",
                    "session closed: 3 requests, enumeration only", requests=3, prompts=0, pulls=0,
                    tool_calls=0, decoy_key_uses=0, ports=[11434], session=str(self.uid()), seconds=2,
                    routes={"/api/tags": 2, "/api/version": 1}, raw_user_agent="python-httpx/0.28")
        session = str(self.uid())
        for offset, summary, severity in (
            (0.031, "request to /api/tags", "low"), (0.030, "prompt to /api/chat", "medium"),
            (0.029, "decoy key 'backup-admin' was presented", "high"),
            (0.028, "MCP tool call attempted: run_shell", "high")):
            self.at(offset, "decoy-1", "pot.hit", severity, "192.168.20.52", summary, session=session,
                    raw_user_agent="python-requests/2.34", port=11434)

    def models(self) -> None:
        def who(comm, unit, key, pid):
            return {"kind": "process", "method": "socket_inode", "confidence": "strong", "candidate_count": 1,
                    "key": f"hmac-sha256:{hashlib.sha256(key.encode()).hexdigest()}",
                    "process": {"pid": pid, "started_at": iso(self.now - timedelta(days=2)), "uid": 1000,
                                "comm": comm, "exe": f"/usr/bin/{comm}", "argv": [comm, "serve"], "cwd": "/srv",
                                "parent_chain": [{"comm": "systemd"}], "cgroup": "/", "systemd_unit": unit,
                                "container": None},
                    "automation": {"class": "service"}, "claimed": {}, "candidates": [], "not_checked": []}
        service = {"id": "llama-swap", "kind": "llama-swap"}
        chat = who("open-webui", "open-webui.service", "webui", 1420)
        coder = who("opencode", "", "opencode", 51877)
        nightly = who("python3", "nightly-triage.service", "nightly", 88112)
        for index, (origin, model) in enumerate(((chat, "gemma-3-27b"), (coder, "qwen3-coder:30b"),
                                                 (nightly, "qwen3-coder:30b"))):
            self.at(20 - index, "ai-gpu-2", "ai.request", "info", "gpu-node-2:8080", "first request",
                    service=service, origin=origin, model={"requested": model})
            self.at(1.5 - index / 10, "ai-gpu-2", "ai.request", "info", "gpu-node-2:8080", "request",
                    service=service, origin=origin, model={"requested": model})
            for hour in range(1, 40):
                count = max(1, int(self.rng.gauss((46, 92, 21)[index], 14)))
                self.at(hour / 24 + 0.01, "ai-gpu-2", "ai.request.rollup", "info", "gpu-node-2:8080",
                        f"{count} requests", service=service, count=count,
                        dim={"origin_key": origin["key"], "model": model, "operation": "chat"},
                        first_seen=iso(self.now - timedelta(hours=hour + 1)),
                        last_seen=iso(self.now - timedelta(hours=hour)))
        for ago, new, old, origin, prior, active in (
            (3.3, "qwen3-coder:30b", "gemma-3-27b", coder, chat, 0),
            (2.3, "gemma-3-27b", "qwen3-coder:30b", chat, coder, 0),
            (0.32, "qwen3-coder:30b", "gemma-3-27b", nightly, chat, 2)):
            self.at(ago, "ai-gpu-2", "ai.model_event", "info", "gpu-node-2:8080",
                    f"{new}: load started", service=service, origin=origin, model={"id": new}, op="load_started",
                    trigger={"kind": "request"}, elapsed={"load_ms": 21400},
                    previous={"model": old, "active_requests": active, "origin": prior})

    def health(self) -> None:
        for sensor, data in (("ai-gpu-2", {"services": {"llama-swap": "ok"}, "gaps": {}}),
                             ("decoy-1", {"open_sessions": 0, "ports": [11434]})):
            for hour in range(0, 72, 6):
                self.at(hour / 24 + 0.004, sensor, "sensor.health", "info", sensor, "sensor up", **data)
        for hour in range(0, 48, 4):
            self.at(hour / 24 + 0.003, "code-node-1", "node.heartbeat", "info", "code-node-1", "node heartbeat",
                    hostname="build-01", platform="Linux x86_64", sdk="0.4.0",
                    versions={"repograph": "0.6.3", "exploitgraph": "0.3.0"})

    def advisories(self) -> None:
        for advisory, cve, fixed, severity, summary in ADVISORIES:
            self.at(5.6, "exploitgraph", "vuln.match", severity, "http://192.168.20.21:8000",
                    "ExploitGraph: vulnerable version reachable (on an open port)", raw_vuln_id=advisory,
                    aliases=[cve], raw_package="vllm", raw_version="0.10.1", fixed=fixed, raw_summary=summary,
                    classification="reachable")

    def hypervisor(self) -> None:
        for vmid, guest in ((201, "web-front"), (202, "build-01"), (207, "notebook-lab")):
            self.at(16.0, "proxmox-pve1", "hv.posture", "low", "pve1",
                    f"Guest {guest} is on management bridge vmbr0", code="guest-on-management-bridge",
                    node="pve1", bridge="vmbr0", nic="net0", vmid=vmid, guest=guest)
        self.at(16.0, "proxmox-pve1", "hv.posture", "medium", "pve1/root@pam!backup",
                "API token root@pam!backup has no expiry date", code="token-no-expiry", node="pve1")
        for day in range(DAYS - 1, -1, -1):
            self.at(day + 0.02, "proxmox-pve1", "hv.inventory", "info", "proxmox-pve1",
                    "1 node(s), 9 guest(s) read", guests=9, nics=9, nodes=["pve1"], kind="proxmox")

    def uid(self) -> uuid.UUID:
        return uuid.UUID(int=self.rng.getrandbits(128), version=4)

    # -------------------------------------------------------------- run it
    def build(self) -> str:
        from app import alerts, audit, auth, cases, db, findings, learning
        from app import platform_store as store

        db.init_schema()
        conn = db.get_conn()
        store.init(conn)
        self.patch_clock()
        auth.create_user(conn, USER, PASSWORD, is_admin=1)
        db.set_setting(conn, "first_run_done", "1")
        audit.record(conn, "system", "setup.done", "", None, "127.0.0.1")
        for name, kind, label, interval in (
            ("scanner-1", "scanner", "Network scanner", 43200), ("gpu-node-1", "host", "vLLM server", 21600),
            ("gpu-node-2", "host", "Shared model server", 21600), ("decoy-1", "honeypot", "Ollama decoy", 21600),
            ("ai-gpu-2", "ai-activity", "llama-swap activity", 21600)):
            store.register_sensor(conn, name, kind, label, ["192.168.20.0/24"], interval)
            audit.record(conn, USER, "sensor.created", name, {"kind": kind}, "127.0.0.1")
        store.register_sensor(conn, "code-node-1", store.NODE_SENSOR_KIND, "Code node", ["192.168.20.52/32"],
                              14400, kinds=(store.NODE_SENSOR_KIND,))
        node = store.active_sensor(conn, "code-node-1")
        conn.execute("INSERT INTO fleet_nodes (sensor_pk, role, team, hostname, status, joined_from, joined_at, "
                     "approved_at, approved_by) VALUES (?,?,?,?,?,?,?,?,?)",
                     (node["id"], "code", "platform", "build-01", "approved", "192.168.20.52",
                      iso(self.clock), iso(self.clock), USER))
        conn.commit()
        learning.state(conn)
        for part in (self.network, self.hosts, self.automations, self.decoy, self.models, self.health, self.advisories,
                     self.hypervisor):
            part()
        self.queue.sort(key=lambda item: item[0])
        production = self.now - timedelta(days=DAYS - LEARN_DAYS)
        sensors: dict = {}
        started = False
        for index, (when, name, event) in enumerate(self.queue):
            if when >= production and not started:
                self.clock = production + timedelta(minutes=1)
                findings.derive(conn)
                learning.start_production(conn, USER)
                started = True
            self.clock = when
            if name not in sensors:
                sensors[name] = store.active_sensor(conn, name) or store.integration_sensor(conn, name)
            sensor = sensors[name]
            event.update(sensor_id=sensor["name"], event_id=str(self.uid()), ts=iso(when))
            kinds = store.EVENT_KINDS + store.INTEGRATION_EVENT_KINDS
            result = store.ingest_batch(conn, sensor, [event], kinds=kinds)
            if result["rejected"]:
                raise ValueError(f"{name} {event['kind']}: {result['rejected'][0]['reason']}")
            conn.execute("UPDATE sensors SET last_seen=? WHERE id=?", (when.timestamp(), sensor["id"]))
            if event["severity"] != "info" or index % 40 == 0:
                findings.derive(conn)
        self.clock = self.now - timedelta(minutes=9)
        for name, summary in (
            ("repograph", {"events": 0, "undeclared_total": 2, "declared_not_seen_total": 0, "down": [],
                           "unlisted": [], "declared": {"bindings": 19},
                           "fleet": {"inventories": [{"name": "infra", "node": "code-node-1", "bindings": 0,
                                                      "repos": 6, "team": "platform"}]}}),
            ("exploitgraph", {"events": 8, "cleared": 0, "counts": {"reachable": 8, "installed": 14,
                                                                    "matched": 22}}),
            ("proxmox-pve1", {"events": 1, "guests": 9, "nics": 9, "nodes": 1, "posture": 4})):
            store.record_integration_run(conn, name, iso(self.clock), "ok", summary)
        findings.derive(conn)

        def finding(kind: str) -> int:
            row = conn.execute("SELECT id FROM findings WHERE kind=? AND state='open' ORDER BY "
                               "severity='high' DESC, id DESC", (kind,)).fetchone()
            return int(row["id"])

        self.clock = self.now - timedelta(days=2.9)
        tools = cases.create_case(conn, "New shell tool on the internal MCP server", USER)
        cases.add_item(conn, tools["id"], f"finding:{finding('scan.diff')}", USER)
        cases.add_note(conn, tools["id"], USER, "run_shell came in with the ops-tools 1.8 update. Owner asked to remove it.")
        cases.set_state(conn, tools["id"], "investigating", USER)
        self.clock = self.now - timedelta(minutes=34)
        case = cases.create_case(conn, "Decoy key used from 192.168.20.52", USER)
        cases.add_item(conn, case["id"], f"finding:{finding('pot.hit')}", USER)
        self.clock = self.now - timedelta(minutes=27)
        cases.add_item(conn, case["id"], f"finding:{finding('host.exposure')}", USER)
        cases.set_state(conn, case["id"], "investigating", USER)
        self.clock = self.now - timedelta(minutes=18)
        cases.add_note(conn, case["id"], USER, "The decoy key exists only in /srv/agents/build/.env.example on build-01. "
                       "Something on that machine read the file and tried the key.")
        conn.execute("UPDATE alerts SET state='read' WHERE julianday(ts) < julianday(?)",
                     (iso(self.now - timedelta(days=2)),))
        conn.commit()
        assert alerts.unread_count(conn) > 0
        self.restore_clock()
        return auth.create_session(conn, conn.execute(
            "SELECT id FROM users WHERE username=?", (USER,)).fetchone()["id"], "demo")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8430)
    args = ap.parse_args(argv)
    scratch = Path(tempfile.mkdtemp(prefix="photophore-demo-"))
    # A plain kill must delete the scratch directory too, not only Ctrl+C.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    # No setting, store or companion tool of this machine may reach the demo.
    for name in [n for n in os.environ if n.startswith("PHOTOPHORE_")] + ["CREDENTIALS_DIRECTORY"]:
        os.environ.pop(name, None)
    os.environ.update(PHOTOPHORE_DATA=str(scratch), PHOTOPHORE_KEK_FILE=str(scratch / "hub.kek"),
                      HOME=str(scratch), PATH="/usr/bin:/bin")
    try:
        import uvicorn

        from app.main import app
        print("Building the demo network...", flush=True)
        Demo(datetime.now(timezone.utc).replace(microsecond=0)).build()
        print(f"Photophore demo: http://127.0.0.1:{args.port}\n"
              f"Sign in as {USER} with the password {PASSWORD}\n"
              "The network is fictional. Press Ctrl+C to stop and delete it.", flush=True)
        uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning",
                    timeout_graceful_shutdown=1)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
