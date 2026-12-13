# Roadmap

Status: v0.1 in progress, 2026-12-12. Dates are targets for a small team,
not promises. The detailed phase plan and exit criteria are in
[BLUEPRINT.md](BLUEPRINT.md).

## Scope and sequence, 2026-12-12

An internal production-path review of this repository set the scope and the
near-term order below. The review is internal and its text is not published.
This section adds to the plan; it does not delete past dates.

**What Photophore is for.** AI exposure, deception and the privacy modules
stay the wedge. A small-site network security monitoring pack becomes the
second pillar: Suricata alerts, Zeek or flow metadata, DNS context, beacon
scoring and Sigma, all on open engines that run beside the hub.

**The target box.** One small box, under 2 GB resident with the packs on
where that is practical, and no mirror port required. Flow and DNS come
from the router, the DNS filter or the existing UniFi sensor; a tap is an
option, not a requirement.

**Not doing.** Full SOC parity, full PCAP forensics with PCAP pivot, Strelka
file analysis and multi-gigabit sensor grids. Those recreate the 24 GB floor
and stay with Security Onion or Malcolm. The full list stays under
[Not doing](#not-doing).

**Sequence.** Production foundations and the network evidence plane now
come before agent-swarm and broad correlation work:

1. Phase 0, production foundations. The gates and their status are in
   [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).
2. Phase 1, network evidence: the store, the Suricata pack, the no-tap
   path, beacon scoring, and the decoy plus scan plus flow correlation.
3. Phase 2, beta: Sigma compiler, rules UI, hunt, OIDC, signed releases.
4. Phase 3, agent layer and swarm signals, the work now written as v0.3 and
   v0.4 below.

The v0.1 exposure work runs in parallel. Findings, the decoy and the scanner
checks have shipped; the open v0.1 item is the soak, which is also a Phase 0
gate. The v0.3 and v0.4 dates are targets and move with Phase 1.

## v0.1: exposure truth

Target: 2027-01-05.

- Findings page: severity, evidence, plain fix, resolve, suppress.
- Scanner checks for Ollama, llama-swap, Open WebUI, LM Studio, ComfyUI,
  llama.cpp, vLLM and OpenAI-compatible servers.
- Host sensor: listening sockets, AI processes, secret variable names (never
  values), Docker publishes, UFW rules.
- Version to advisory matching through ExploitGraph with an offline OSV file.
- Decoy LLM API with canaries, decoy keys and MCP tool-call logging.
- A 15-minute quickstart for one box.

Exit criteria: install under 15 minutes; 6 of 6 seeded exposures found with
0 false criticals; idle RAM under 1 GB; every outbound call in the ledger; a
clean 7-day soak.

## v0.2: evidence plane

Target: 2027-03-31.

- Flow and DNS context, without a mirrored port: hourly rollups, not raw
  logs, with top-N per device and a 90-day budget under 400 MB.
- Parquet files per hour, queried with DuckDB beside SQLite.
- Sigma to SQL compiler, with a rule sync screen and a version per rule set.
- Optional Suricata pack for users who have a mirror port.
- Case workflow with evidence links.

Exit criteria: a 50-rule Sigma conformance suite passes; 30 days of events
fit in 32 GB; the false-positive rate is measured on a 7-day home capture;
upgrading from v0.1 keeps all data.

## v0.3: agent and model layer

Dated note 2026-12-12: this phase starts after Phase 1, the network evidence
plane, exits. The work below is unchanged and its target date is a target.

Target: 2027-06-30.

- osquery pack for host inventory.
- Process to network view: which process talks to which domain, first seen.
- Model inventory with template diff (poisoned GGUF templates are a real
  attack).
- MCP config inventory and schema diff, to catch a tool that changes after
  approval.
- Agent instruction and config hash watch on the host (done: one finding per
  content hash, contents never leave the host).
- MCP inventory and schema diff (done: read-only `initialize` and `tools/list`,
  a high finding when the endpoint answers without authentication, a medium
  drift event after the baseline).
- Agent egress detections: credential read then egress, rare child process,
  upload above baseline, first-seen process and domain pair. Each needs two
  signals to fire.

Exit criteria: three seeded scenarios caught end to end (exposed Ollama, MCP
rug pull, poisoned template), with CPU under 10 percent on a Pi 5.

## v0.4: swarm signals

Target: 2027-09-30. This phase depends on the flow and DNS rollups from v0.2.

- Correlate an agent config change with a new egress process and domain pair.
- Correlate an MCP tool change with the first call to the new tool, when the
  endpoint can report calls.
- Correlate a decoy tool call with a scanner finding on the same host.
- Add an approval step for a changed MCP tool list: re-baseline on purpose,
  not by suppressing one event.
- Measure tempo per identity from flow rollups; do not infer it from a single
  connection.

Exit criteria: three seeded swarm scenarios caught with at most one benign
alert each, and the detection logic explained in the evidence record.

## v1.0: appliance

Target: 2027-12-31.

- One signed static binary for x86-64 and ARM64.
- Signed A/B updates with rollback (RAUC).
- Optional Suricata pack.
- Local triage with an evaluation set and a stated injection residual.
- External security review and a 90-day beta in 20 homes.

## Not doing

Stated here so the answer stays consistent:

- No Elasticsearch, OpenSearch, Kafka, Redis or Salt.
- No cloud console, no telemetry, no hosted service.
- No Fleet server and no always-on Velociraptor; osquery, on demand.
- No packet engine of our own; Suricata is the optional pack.
- No LLM Guard (archived in May 2025).
- No claim of full packet forensics. That is Security Onion's job, and it
  does it well.
- No full SOC parity: no PCAP pivot, no Strelka file analysis, no
  multi-gigabit sensor grid, no compliance reporting console (2026-12-12).
- No packet store of our own. The optional pack runs Suricata as a separate
  process or container and sends signed metadata.
- No claim of readiness before the Phase 0 gates in
  [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) pass.

## Why these choices

See [WHY.md](WHY.md) for the plain comparison with Security Onion, and
[BLUEPRINT.md](BLUEPRINT.md) for the component map and the tests behind each
number.
