# Blueprint

Status: proposed, 2026-12-12. This note turns the platform design (`PLATFORM.md`) and the December 2026 research into a build plan. It answers one question: how does Photophore become the best of Security Onion for a home, without its 24 GB floor?

## The decision

Keep the hub-and-signed-sensor design. Add a Parquet and DuckDB evidence plane beside SQLite when evidence arrives, not before. Scope the product to the layer no competitor owns: the exposure of local AI. Watch AI services, MCP servers, agent egress and model files, with DNS and flow context. Packet inspection is an optional Suricata pack for users with a mirror port, never the default.

Refuse Elasticsearch, OpenSearch, Kafka, Redis, Salt, a Fleet server and a cloud console. Each one sets a floor above most homes, or breaks the privacy claim.

Target: install under 15 minutes, idle RAM under 1 GB, peak under 2 GB, no mirrored port, no off-box data. These are targets, not measurements. The first measurement is a 24-hour soak on a Pi 5 or an N100.

## Why this is the gap

- Security Onion 3.5 needs 4 cores, 24 GB RAM and 200 GB disk, on x86-64 only. Its AI features are Pro only. The 2.4 series reached end of life on 2026-10-01.
- Every open network sensor needs a mirrored port, which a stock ISP router does not give.
- The light tools watch one layer: DNS blockers watch DNS, canaries watch deception, CrowdSec watches logs.
- Paid tiers keep data or management in a vendor cloud.
- Local AI is nearly untouched. 175,108 Ollama endpoints were seen exposed in 293 days (Censys, January 2026). 12,520 MCP services were internet-reachable, 687 with system control (Censys, April 2026). `mcp-remote` CVE-2025-6514 scores 9.6.

## Component map

| Layer | Decision | Component | Footprint |
|---|---|---|---|
| Control plane | Build | FastAPI hub, SQLite, loopback UI, HMAC ingest, ledgers, cases | target under 200 MB |
| Query plane | Build, later | SQLite hot ring, Parquet per hour, DuckDB views, FTS5 | no daemon |
| Detection | Build, v0.2 | Sigma to SQL compiler (forked from the LLNL DuckDB backend), Suricata rule loader | unmeasured |
| Exposure sensor | Build, v0.1 | HTTP probe on AI ports, process and env snapshot, `docker inspect`, UFW check, version to CVE | under 50 MB, estimate |
| Network context | Integrate, v0.2 | goflow2 or softflowd flows; DNS from the hub or router | under 100 MB, estimate |
| Deception | Build, v0.1 | Decoy LLM endpoint, tool-call logging, decoy keys | under 50 MB |
| Host visibility | Integrate, optional v0.3 | osquery, one to three packs, signed channel | 50 to 100 MB |
| Packet inspection | Integrate, optional | Suricata 8 with a trimmed ET Open set | 0.6 to 1.0 core at 100 Mbps, estimate |
| Model checks | Integrate, v0.3 | ModelAudit, Fickling, Pillar template scanner, YARA-X | on demand |
| Triage | Build, optional | 3B to 8B model, JSON schema, advisory only | needs a LAN box |
| Packaging | Build, v1.0 | static binary, RAUC A/B slots, cosign | 30 to 60 MB, estimate |

Intel stays offline-first: abuse.ch ThreatFox (free key), Spamhaus DROP, AlienVault OTX, CrowdSec CTI only if its terms allow use without contributing data. Cache to Parquet. Every fetch goes through the egress ledger.

## Phases

| Phase | Target | Scope | Exit criteria |
|---|---|---|---|
| v0.1 | 2027-01-05 | One Findings page (severity, evidence, fix, suppress); AI exposure checks; process, Docker and UFW checks; version to CVE; decoy tool-call logging; curated home defaults | Install under 15 minutes; 6 of 6 seeded exposures found with 0 false criticals; idle RAM under 1 GB; no outbound call without a ledger entry; 7-day soak clean |
| v0.2 | 2027-03-31 | Sigma to SQL, rule sync status, Suricata pack, Parquet and DuckDB retention for 30 days, case workflow | 50-rule Sigma conformance suite; 30 days on 32 GB; false-positive rate measured on a 7-day capture; upgrade keeps data |
| v0.3 | 2027-06-30 | osquery pack, process-to-network view, model inventory and template diff, MCP inventory and schema diff, DNS and flow first-seen scoring | 3 seeded scenarios caught end to end: exposed Ollama, MCP rug pull, poisoned GGUF template; CPU under 10 percent with all non-packet packs |
| v1.0 | 2027-12-31 | single static binary x86-64 and ARM64, signed A/B image, optional Suricata pack, local triage, signed releases | reproducible signed builds; upgrade and rollback test; injection residual under 10 percent on the chosen model; external review; 90-day beta in 20 homes |

The everyday-user view lands after v0.3. It is one plain sentence per device, one action, no query log: a view over the same data, not a second engine.

## What v0.1 adds to today's code

Today: hub with events, sensors, scan ledger and admin pages; scanner with AI fingerprints and diffs; decoy honeypot with canaries and decoy keys; Repograph and ExploitGraph integrations; signed ingest with per-sensor keys and event-kind limits.

v0.1 work:
1. Findings model: one row per condition, with severity, evidence links, a plain fix and a suppress action. Scan diffs, AI checks and vulnerability matches all become findings.
2. Scanner checks: process and environment snapshot for AI processes, `docker inspect` for published ports, UFW status. Each maps to a finding with a fix.
3. Version to CVE: send observed versions to ExploitGraph with an OSV snapshot, map matches to findings with the reachable flag.
4. Decoy tool-call logging: record MCP-style `tools/call` and model pull attempts as `pot.hit` with the tool name.
5. Curated defaults: one config that finds the common home exposures in 15 minutes.
6. Install doc and a 10-minute quickstart; packaging for Docker Compose; CI green.

## v0.1 status on 2026-12-12

- Findings are live: one tracked list with severity, evidence, fix, resolve and suppress. The ingest app folds events into findings as they arrive.
- The host sensor runs on a real AI box. It found llama-swap on `:::9090` and no longer flags SSH or rpc binds.
- The version to advisory path works end to end: an OSV snapshot plus ExploitGraph gave 13 reachable matches against the decoy's advertised Ollama version. The hub labels advisories on its own decoy as information, not vulnerabilities.
- The decoy answers MCP JSON-RPC, logs tool calls, and runs behind enforced egress rules (internet blocked, hub allowed).
- Installer and loopback smoke test exist: `scripts/install.sh` and `scripts/smoke.py`. The smoke test finds six of six seeded services and checks the page.
- Alerts are live: a local inbox for new medium and high findings, an optional operator webhook sent through the egress ledger, a two-minute appliance timer, and retry for failed copies. Rules versioning stops the fold after a derivation change until an admin rebuilds.

Still open for v0.1: UFW and Docker checks have unit tests but no live host with either; the 7-day soak is not run. Hub idle memory is measured at 41 MB in a 512 MB LXC, and the full-stack Pi number is still open.

## Privacy invariants

Keep every invariant in `DESIGN.md`. The one bend is deception data: an attacker's prompt can hold someone else's personal data. Rules: encrypted at rest, local by default, 30-day retention, no automatic upload, export is a per-item action with a warning. The decoy stores only the fields needed to classify an attempt and never follows a URL from a capture.

## Open questions

- Home LAN pivot severity: no public incident shows an attacker pivoting from an exposed home AI service into a LAN. The ranking rests on exposure counts. A 10-home beta with seeded scenarios closes this.
- Detection yield of DNS, flow and process signals at home is inferred, not measured.
- Sigma to DuckDB parity is unproven; test before v0.2 commits to it.
- No ET Open feed for Suricata 8.x was visible on the index on 2026-12-12; verify before the packet pack.
- Footprint numbers are estimates. Measure on a Pi 5.
- CrowdSec CTI contribution terms need a read before enabling.
