# Roadmap

Status: v0.1 in progress, 2026-12-12. Dates are targets for a small team,
not promises. The detailed phase plan and exit criteria are in
[BLUEPRINT.md](BLUEPRINT.md).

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

## Why these choices

See [WHY.md](WHY.md) for the plain comparison with Security Onion, and
[BLUEPRINT.md](BLUEPRINT.md) for the component map and the tests behind each
number.
