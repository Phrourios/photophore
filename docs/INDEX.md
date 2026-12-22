# Documentation index

Every guide in this repository. Start with QUICKSTART for a working box, then
read DEPLOYMENT-MODELS and HARDWARE for the path and the sizing, and DESIGN
and PLATFORM before you change code.

## Core guides

| Doc | What it covers |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | One box in 15 minutes: hub, ingest app and host sensor, then the scanner. |
| [GALLERY.md](GALLERY.md) | Every console page on a fictional network, and the command that opens it on your machine. |
| [VISION.md](VISION.md) | Product direction, tiers, product question and the will-not-become list (2026-12-15). |
| [DEPLOYMENT-MODELS.md](DEPLOYMENT-MODELS.md) | One device or hub on the LAN, separation of duties, tiers and who it is for. |
| [HARDWARE.md](HARDWARE.md) | Measured anchors, the sizing ladder and retention defaults. |
| [DEPLOY.md](DEPLOY.md) | Install, run as a service, tailnet access and first run. |
| [DESIGN.md](DESIGN.md) | Privacy modules, data model and privacy invariants. |
| [PLATFORM.md](PLATFORM.md) | Hub and sensor platform: decisions, threat model, rules. |
| [FLEET.md](FLEET.md) | The hub and its nodes: join tokens, code nodes, the Fleet page. |
| [WHY.md](WHY.md) | Comparison with Security Onion, and when to choose it instead. |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Proxmox, Docker, Debian and Pi install paths, with the beta gate. |
| [LIVE.md](LIVE.md) | Live feed, outbox transport and the sensor pulse strip. |
| [CASES.md](CASES.md) | Cases, entity ids, state machine and timeline exports. |
| [ALERTS.md](ALERTS.md) | Alert channel file, the 11 channel types and security rules. |
| [CHECKS-WEB.md](CHECKS-WEB.md) | Read-only web exposure checks, proofs and severities. |
| [RELEASE.md](RELEASE.md) | The checklist for cutting a public release. |
| [PWA.md](PWA.md) | Install the hub as an app: manifest, icons and the service worker. |
| [STORAGE.md](STORAGE.md) | What is stored, what is thrown away, and the 4 GB budget. |
| [SDK.md](SDK.md) | External integrations: the event contract and the Python client. |
| [SARIF.md](SARIF.md) | Export findings as SARIF 2.1.0 for other scanning tools. |
| [MCP.md](MCP.md) | Read-only MCP server: run it, client config, tools and profiles. |
| [ROADMAP.md](ROADMAP.md) | Phases, targets and what the project will not build. |
| [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) | Phase 0 gates and their status, with the evidence for each. |
| [AGENT-SWARM.md](AGENT-SWARM.md) | What agent swarms change, what Photophore sees, and what it does not. |
| [BLUEPRINT.md](BLUEPRINT.md) | Build plan, component map and exit criteria per phase. |
| [ONION.md](ONION.md) | Optional Tor onion service, an operator decision. |
| [FEED-SAFETY.md](FEED-SAFETY.md) | What the opt-in vulnerability feed fetches, checks and rolls back. |
| [design/ai-integrity.md](design/ai-integrity.md) | Phase 1 and Phase 2 design: event kinds, model metadata, ML-BOM, approval. |
| [design/local-ai-activity.md](design/local-ai-activity.md) | Local model API call, load and swap origin design: event kinds, confidence, scale and privacy. |
| [design/endpoint-ai-activity.md](design/endpoint-ai-activity.md) | Endpoint and browser AI usage add-on design and compliance constraints. |
| [design/addon-catalog.md](design/addon-catalog.md) | Add-on catalog, manifest trust and distribution. |
| [design/vuln-feeds.md](design/vuln-feeds.md) | Vulnerability feed sources, schedule, cache and safety. |

## Reference

| Doc | What it covers |
|---|---|
| [brand/BRAND.md](brand/BRAND.md) | Vector assets, palette and usage rules. |
| [integrations/index.md](integrations/index.md) | Independent tools, the pair matrix and the trio flow. |
| [integrations/repograph.md](integrations/repograph.md) | File bridge contract with PhrourRepograph. |
| [integrations/exploitgraph.md](integrations/exploitgraph.md) | File and subprocess contract with ExploitGraph. |
| [integrations/strix.md](integrations/strix.md) | Optional local Strix run import, target export and observer access. |
| [README-SITE.md](README-SITE.md) | How to build and check the docs site. |

## Sensors

| Doc | What it covers |
|---|---|
| [sensors/scanner.md](sensors/scanner.md) | Scoped nmap discovery, AI service checks and signed events. |
| [sensors/host.md](sensors/host.md) | Local sockets, AI processes, Docker publishes and UFW rules. |
| [sensors/ai-activity.md](sensors/ai-activity.md) | Who called a local model, and what the load displaced. |
| [sensors/honeypot.md](sensors/honeypot.md) | Decoy LLM APIs, canaries and decoy keys. |
| [sensors/prometheus.md](sensors/prometheus.md) | Prometheus target health and fixed checks as signed events. |
| [sensors/wazuh.md](sensors/wazuh.md) | Wazuh alerts as findings, with dedupe and explicit clear. |
| [TELEMETRY.md](TELEMETRY.md) | UniFi, OPNsense and DNS rollups: schema, privacy and limits. |

## Repository root

| Doc | What it covers |
|---|---|
| [README.md](https://github.com/Phrourios/photophore/blob/master/README.md) | Project overview, privacy invariants and status. |
| [CONTRIBUTING.md](https://github.com/Phrourios/photophore/blob/master/CONTRIBUTING.md) | Setup, code rules, writing rules and pull requests. |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability and what happens next. |
| [SUPPORT.md](https://github.com/Phrourios/photophore/blob/master/SUPPORT.md) | Where to ask for help and what to include. |
| [CHANGELOG.md](https://github.com/Phrourios/photophore/blob/master/CHANGELOG.md) | Notable changes per release. |
| [GLOSSARY.md](https://github.com/Phrourios/photophore/blob/master/GLOSSARY.md) | Terms used in the docs. |
