# Photophore as the local hub for everything cyber: competitors, standards and roadmap

Date: 2026-12-15. Status: research note for review. Branch: `research/competitors-20261215`.
Worktree: `/home/tcrypt/Work/phrourios/security/Photophore-wt/research`.

Labels: **FACT** is checked in the repository, a primary source, or a named file, and the citation is given. **ESTIMATE** is a sized guess or an inference from facts. **OPINION** is a recommendation. Page text was read as data only. All web sources were read on 2026-12-15 unless another date is given.

This note answers one question: how does Photophore become the local hub for everything cyber? It compares Photophore with the closest free and commercial tools, lists the standards the hub must speak, maps every Phrourios project and MalCap to the stack, designs the passive attack-surface assists and external-tool result flow with a safety model, and puts the work into the Live-map phases.

Operator decision (2026-12-15 07:53): the stack is three packages, Photophore, ExploitGraph and PhrourRepograph. Strix is not part of that stack. Strix is one optional Photophore feature, for local operations only. Photophore is never a pentest platform. It gives scope, target lists, attack-surface inventory, safe passive or read-only checks, context, ranking, cases and alerts. Active exploitation belongs to an external tool that the operator runs.

Short answer: Photophore is already the only free, self-hosted, air-gap-friendly hub with signed one-way sensors, an egress ledger, an AI-exposure scanner, decoy LLM endpoints and file contracts to a code graph and an advisory matcher. To become the local hub for everything cyber, it needs four things in this order: evidence exports in the official formats, scope and target-list assists plus read-only result imports for external tools, integration seams for the other Phrourios projects and MalCap, and a multi-channel alert contract. The research base shows that the safe differentiator is not an autonomous exploit bot. It is a deterministic, local, evidence-first hub with a person in the loop.

## 1. Capability matrix

Photophore baseline from the repository: one FastAPI hub on loopback, SQLite, HMAC-signed one-way sensors, scanner with AI service fingerprints, read-only MCP check, decoy LLM API with canaries and decoy keys, drift, privacy modules, egress ledger, tamper-evident audit log, SARIF 2.1.0 export, read-only stdio MCP server, ExploitGraph and PhrourRepograph file contracts, fleet join and node artifacts. Missing today from the hub itself: cases, live SSE, packet capture, signature engine, endpoint agent, target-list assists and read-only external result import, multi-channel alerts (only a local inbox and one optional HTTPS webhook), OCSF and STIX export (Checked: repo `README.md`, `docs/PLATFORM.md`, `docs/ROADMAP.md`, `docs/SARIF.md`, `docs/MCP.md`, `app/alerts.py`; sources P1 to P5 below).

Source keys for section 1:

- S1: Security Onion docs, `https://docs.securityonion.net/en/3/main/license/`, 2026-12-15.
- S2: Security Onion docs, `https://docs.securityonion.net/en/3/main/notifications/`, 2026-12-15.
- S3: Wazuh `README.md` (GitHub, 2026-12-15) plus Wazuh docs `https://documentation.wazuh.com/current/user-manual/manager/alert-management.html`, 2026-12-15.
- S4: Wazuh docs external API page, indexed title and snippet "allowed values are slack, pagerduty, virustotal, shuffle, maltiverse" and `custom-*`, 2026-12-15. Full page body did not render, so this row is partly checked.
- S5: Malcolm `README.md` (GitHub, 2026-12-15).
- S6: Stamus Networks SELKS archive page, `https://www.stamus-networks.com/selks-archive`, and a secondary Geeks Club page that says enhancement stopped 2025-01-01, both read in search results on 2026-12-15. Licence is confirmed by the vendor page; the legacy status is secondary.
- S7: CrowdSec `LICENSE` (MIT, GitHub raw, 2026-12-15) and CrowdSec notification plugin docs `https://docs.crowdsec.net/docs/local_api/notification_plugins/intro`, plus Telegram and Discord plugin pages from search results, 2026-12-15.
- S8: Firewalla help pages on MSP integrations and MSP notifications, `help.firewalla.com`, 2026-12-15.
- S9: Ubiquiti help pages on UniFi CyberSecure and CyberSecure Enhanced by Proofpoint and Cloudflare, `help.ui.com`, 2026-12-15.
- S10: Greenbone `openvas-scanner` README (GitHub, 2026-12-15) and Greenbone license information page from search result, 2026-12-15.
- S11: ProjectDiscovery `nuclei` README (GitHub, 2026-12-15).
- S12: OWASP ZAP `README.md` (GitHub, 2026-12-15).
- S13: Netdata `README.md` (GitHub, 2026-12-15).
- S14: Elastic docs on Kibana connectors `https://www.elastic.co/docs/reference/kibana/connectors-kibana` and Elastic license management page, 2026-12-15.
- S15: LimaCharlie documentation README (GitHub, 2026-12-15) and pricing page `https://limacharlie.io/pricing`, 2026-12-15.
- S16: Huntress support pages for Email Integration and Webhooks, Huntress platform integrations page, 2026-12-15.
- S17: NVIDIA garak `README.md` (GitHub, 2026-12-15).
- S18: promptfoo `README.md` (GitHub, 2026-12-15) and red-team guide `https://www.promptfoo.dev/docs/red-team/`, 2026-12-15.
- S19: Microsoft PyRIT `README.md` (GitHub, 2026-12-15).
- S20: Snyk Agent Scan `README.md` and `LICENSE` (Apache-2.0, formerly Invariant MCP-Scan), 2026-12-15.
- P1: repo `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/README.md`.
- P2: repo `docs/ROADMAP.md`, `docs/WHY.md`.
- P3: repo `docs/PLATFORM.md`.
- P4: repo `app/` read at this branch: `alerts.py`, `findings.py`, `sarif.py`, `platform_store.py`, `integrations/*`, `mcp.py`; `sensors/scanner/checks/ai.toml`; `sdk/README.md`.
- P5: repo `research/2026-12-12-market-scan.md`, `research/2026-12-12-product-ecosystem-plan.md`, `research/2026-12-14-fleet-architecture.md`.
- D1: `/home/tcrypt/Work/deep-research/KEY-FACTS.md`.
- D2: `/home/tcrypt/Work/deep-research/decisions.md`.
- D3: `/home/tcrypt/Work/deep-research/general/2026-12-02-agentic-pentest-platforms/2026-12-02-agentic-pentest-platforms.md` and its `README.md`.
- D4: `/home/tcrypt/Work/deep-research/general/2026-12-14-ai-cyber-claims/findings.md` and `review.md`.
- D5: `/home/tcrypt/Work/deep-research/phrourios/graph-stack/README.md` (DR-023).
- D6: `/home/tcrypt/Work/deep-research/malcap/README.md` and `/home/tcrypt/Work/deep-research/malcap/2026-12-08-licence-and-open-core/report.md`.
- D7: `/home/tcrypt/Work/deep-research/general/2026-12-01-tech-blueprint/review.md`.

### 1.1 Network, host and exposure tools

| Competitor | What it does that Photophore lacks | What Photophore does that it lacks | Licence | Official standards and formats |
|---|---|---|---|---|
| Security Onion | PCAP, Suricata and Zeek, Sigma rules and correlation, cases, Hunt, PCAP pivot, CyberChef, ATT&CK views, Elastic fleet; Notifications engine has in-app bell, SMTP, Slack, Matrix Hookshot and generic webhook (Checked: S1, S2; P2). | 41 MB idle hub in a 1-core 512 MB LXC, no mirror port, AI service fingerprints, MCP tool list hashing, decoy LLM API with canaries and decoy keys, privacy modules, signed one-way sensors, egress ledger, no telemetry, Apache-2.0 (Checked: P1, P2, P4). | Elastic License 2.0 for Security Onion software, including Pro; third-party components under their own licenses (Checked: S1). | Sigma, Suricata, Zeek, YARA, Elastic/ECS likely; OCSF use not checked (Checked only for Sigma/Suricata from S2 and P2; ECS/OCSF: not checked). |
| Wazuh | Agent fleet, file integrity monitoring, vulnerability detection against CVE feeds, configuration assessment, active response, regulatory reports, Sigma evaluation in Wazuh 5, WCS normalization, MITRE ATT&CK mapping, Slack, PagerDuty and custom external integrations (Checked: S3, S4; D1). | AI service fingerprints, MCP endpoint and tool-list drift, decoy LLM API, decoy keys, local model digest watch, no Elastic/Indexer stack, 41 MB hub, signed one-way sensor contract (Checked: P1, P4; D1). | Core GPLv2; engine under AGPLv3 or later; shared libraries GPLv2 or AGPLv3 (Checked: S3; D1). | Wazuh Common Schema (WCS), Sigma, MITRE ATT&CK, PCI DSS, HIPAA, NIST 800-53 (Checked: S3). |
| Malcolm | Full packet capture, Zeek logs, Suricata alerts, Arkime sessions, OpenSearch Dashboards, ICS protocol visibility, container cluster (Checked: S5). | AI exposure and drift, decoy LLM and MCP tool-call logging, small single-box hub, signed sensor events, SARIF, local model relevance (Checked: P1, P4). | Apache-2.0; copyright Battelle Energy Alliance (Checked: S5). | Zeek logs, Suricata alerts, PCAP, Arkime; OCSF, Sigma, STIX not checked (Checked only for Zeek/Suricata/PCAP from S5). |
| SELKS | Suricata IDS/IPS/NSM, rule manager, basic threat hunting, Debian live image or Docker compose (Checked: S6; D1). | AI service checks, MCP drift, decoy API, privacy modules, small footprint, Apache-2.0 (Checked: P1, P4). | GPL-3.0-or-later (Checked: S6 vendor page). Secondary source says active enhancement stopped 2025-01-01; not checked at Stamus primary. | Suricata, Zeek, Elasticsearch, Logstash and Kibana stack per vendor description; OCSF and Sigma not checked (Checked: S6). |
| CrowdSec | Behavioural scenarios for logs, community blocklists, remediation bouncers, Console, wide notification plugin set including Slack, email, HTTP plugin for Telegram and Discord (Checked: S7). | AI/MCP exposure, decoy endpoints, host and model inventory, signed one-way sensor events, code and advisory joins (Checked: P1, P4). | MIT for the CrowdSec repository (Checked: S7). Other components and Console terms not checked. | CrowdSec parsers and scenarios, YAML notification plugins; OCSF, Sigma, STIX not checked (Checked: S7). |
| Firewalla | Inline firewall box, network flows, device and alarm timeline, MSP portal, Active Protect, IFTTT/Slack/webhook/API integrations, SMS and phone alerts through IFTTT (Checked: S8). | Local-only hub with no vendor cloud, AI and MCP checks, decoy, signed events, SARIF, open Apache-2.0 code (Checked: P1, P4). | Proprietary appliance and software (Checked: S8 pages are vendor help; no open-source licence found for the box software; not checked whether any component is open source). | Firewalla alarm webhook JSON schema; MISP, STIX, OCSF, Sigma not checked (Checked: S8 custom webhook schema). |
| Ubiquiti CyberSecure | Gateway IDS/IPS with Proofpoint and Microsoft MAPP signatures, Cloudflare content filtering, SSL inspection, honeypot, VLAN isolation, traffic and system logs, cloud-managed subscription per site (Checked: S9). | AI/MCP discovery, local model and agent awareness, signed sensor events, file and code joins, Apache-2.0, no subscription (Checked: P1, P4). | Proprietary subscription service; "premium security service" (Checked: S9). | No external export standard found; OCSF, STIX, Sigma not checked (Checked: S9 feature pages). |
| Greenbone/OpenVAS | Large network vulnerability test feed, authenticated and unauthenticated scanning, CVEs and NVTs, enterprise appliances and reports (Checked: S10; D1). | AI and MCP service checks, decoy, drift history, signed sensor contract, 41 MB hub (Checked: P1, P4; D1). | OpenVAS scanner GPLv2-only for C code, Rust part GPLv2-or-later with OpenSSL exception; Greenbone Community Feed data objects AGPLv3 per Greenbone license page in search result (Checked: S10). | CVE, CPE and CVSS in scan output; SCAP/CSAF not checked (Checked: D1 and S10; SCAP/CSAF: not checked). |
| ProjectDiscovery nuclei and cloud | Template library of CVE and misconfiguration checks, many protocols, fuzzing, DAST, cloud dashboard, Slack, Teams, email, webhook, Jira integrations on the cloud side (Checked: S11; cloud integrations from search result snippet, partly checked). | Network inventory and drift, AI endpoint auth state, decoy API, signed events, no cloud dependency, local evidence ledger (Checked: P1, P4). | Nuclei CLI MIT (Checked: S11). Nuclei templates have their own licence; cloud is proprietary. | SARIF export, JSONL, JSON, Markdown, CSV, PDF; CVSS and CVE in templates; OCSF and STIX not checked (Checked: S11 flags `-sarif-export`, `-jsonl-export`, `-md`; S11). |
| OWASP ZAP | Web application scanning, passive and active rules, add-ons, authentication and session handling, API scanning, automation framework (Checked: S12; features from vendor README and known project structure; exact add-on list not checked). | Network exposure, AI and MCP layer, decoy, signed events, drift, evidence ledger (Checked: P1, P4). | Apache-2.0 (Checked: S12). | SARIF and JSON report formats; OpenAPI and HAR inputs; WSTG alignment in docs not checked (Checked: S12 for licence; SARIF/JSON not re-read in this pass, marked not checked). |
| Netdata (adjacent, not a security competitor) | Per-second metrics, anomaly detection, logs, flows, 1,100+ alerts, 30+ notification integrations including Discord, Telegram, Slack, Teams, PagerDuty, email (Checked: S13). | Security exposure checks, decoy, MCP tool drift, signed sensor evidence, SARIF (Checked: P1, P4). | Agent GPLv3+; Netdata UI closed-source but free to use; Netdata Cloud closed-source (Checked: S13). | OpenMetrics, OpenTelemetry, Prometheus; OCSF, Sigma, STIX not checked (Checked: S13). |

### 1.2 EDR, MDR and SIEM side

| Competitor | What it does that Photophore lacks | What Photophore does that it lacks | Licence | Official standards and formats |
|---|---|---|---|---|
| Elastic Security | SIEM, EDR, cases, prebuilt rules, huge connector set including Email, Slack, PagerDuty, Opsgenie, Teams, Jira, ServiceNow, webhooks and endpoint actions (Checked: S14). | 41 MB single-process hub, no JVM/Elasticsearch cluster, AI exposure and MCP drift, decoy, signed sensors, local-only model plan (Checked: P1, P4; D1). | Elastic License 2.0, AGPLv3 and SSPL options for the stack; some connectors are paid features (Checked: S14 license page and connector note). Exact per-component split not re-checked. | ECS, Elastic detection rules, OCSF support not checked; Sigma import not checked (Checked: S14 connectors and ECS from D1; OCSF/Sigma: not checked). |
| LimaCharlie | Cloud SecOps workspace with EDR sensors on Windows, Linux, macOS, Chrome and containers, D&R rules, adapters, extensions, API-first design, BYOK AI agents, free two-endpoint tier, paid from $3.00/endpoint (Checked: S15). | Free local hub with no cloud account, network and AI exposure checks, decoy, Apache-2.0 core, 41 MB footprint (Checked: P1, P4; D1). | Proprietary SaaS, free community tier; SDKs have their own licences (Checked: S15). | Outputs to Slack, S3, Kafka and others per search snippets; exact output list not checked; OCSF and Sigma support not checked (Checked: S15 docs README; outputs: partly checked). |
| Huntress | Managed EDR and 24/7 SOC, managed Defender AV, ITDR, SIEM, SAT; email integration, webhooks to Slack, PSA and SIEM, API and MCP server; 50-agent minimum on standard EDR plan (Checked: S16; D1 for 50-agent minimum). No public per-endpoint price; third-party figures are not vendor-published (Checked: D1; S16 does not publish a price on the read pages). | Free local-only hub, AI exposure and MCP checks, decoy, local model and evidence joins, no seat minimum (Checked: P1, P4). | Proprietary commercial service (Checked: S16 and D1 pricing/terms notes). | Email and webhook JSON; OpenAPI; SIEM, OCSF, Sigma, STIX support not checked (Checked: S16 webhook/email pages only). |

### 1.3 Local AI security and MCP tools

| Competitor | What it does that Photophore lacks | What Photophore does that it lacks | Licence | Official standards and formats |
|---|---|---|---|---|
| NVIDIA garak | 190+ probes for jailbreaks, prompt injection, leakage, toxicity, agent breakers and multimodal; detectors, buffs, harnesses, evaluators; runs local models and many APIs; probe tags for OWASP LLM Top 10, AVID, CWE and EU AI Act; JSONL reports (Checked: S17). | Continuous network inventory, decoy traffic, signed events, drift between scans, no need to name a target endpoint (Checked: P1, P4). | Apache-2.0 (Checked: S17). | OWASP LLM Top 10, AVID, CWE, EU AI Act tags; JSONL; SARIF not checked (Checked: S17). |
| promptfoo | Large red-team plugin library, config-as-code, CI/CD and code scanning, local evals, model comparisons, cloud offering; project now part of OpenAI while remaining MIT (Checked: S18). | Network exposure, MCP tool list inventory and drift with approval, decoy, signed sensor evidence, no cloud vendor ownership dependency (Checked: P1, P4). | MIT (Checked: S18). | OWASP LLM Top 10, NIST AI RMF, EU AI Act named in docs; MITRE ATLAS mapping not checked (Checked: S18). |
| Microsoft PyRIT | Automated scans, adaptive multi-turn attacks, human-led testing, CLI scanner, GUI, Python framework, many providers including Ollama, HTTP and browser targets (Checked: S19). | Network and host inventory, decoy, continuous drift, evidence chain, signed events; no Python framework required for basic checks (Checked: P1, P4). | MIT (Checked: S19; D1 lists MIT). | Standards mapping not checked; JSON/log outputs exist per docs but not read in this pass (Not checked). |
| Invariant MCP-Scan, now Snyk Agent Scan | Discovers agents, MCP servers and skills, scans for prompt injection, tool poisoning, toxic flows, untrusted content, destructive capability and skill payloads; background MDM mode and Snyk Evo reporting; sends component information to the Snyk analysis API; token required (Checked: S20). | Local-only read-only MCP check with tool hashing, no component upload, network exposure and drift across the site, decoy MCP tool-call log, signed events, Apache-2.0 Photophore hub (Checked: P1, P4). | Apache-2.0 for the CLI (Checked: S20 LICENSE); the analysis service is Snyk proprietary and requires a token (Checked: S20 README). | Snyk analysis API; JSON and CI exit codes; OCSF, SARIF and STIX not checked (Checked: S20; output schema: not checked). |
| Tencent AI-Infra-Guard (added because the 2026-12-12 market scan names it the closest free rival) | AI infrastructure fingerprinting, MCP scan, skill and agent scan, jailbreak evaluation, YAML plugin rules, Black Hat EU 2025 Arsenal listing (Checked: P5 market scan). Its own README says it lacks an authentication mechanism (Checked: P5 cites the README; not re-fetched in this pass). | Continuous operations, signed sensors, drift history, decoy, ledger, privacy modules (Checked: P1, P4; P5). | Apache-2.0 (Checked: P5 market scan). | Plugin rule format; OCSF, SARIF, STIX not checked (Checked: P5; standards: not checked). |

### 1.4 Alert channel comparison

Another agent builds multi-channel delivery. This table compares only what competitors publish. Photophore today records a local alert row and can POST one optional HTTPS webhook through `app/egress.py` (Checked: P4 `app/alerts.py`).

| Product | Native channels checked | Generic webhook | Discord or Telegram native | Evidence |
|---|---|---|---|---|
| Photophore today | local inbox | one HTTPS webhook via egress ledger | no | P4 `app/alerts.py` |
| Security Onion Pro | in-app bell, SMTP, Slack, Matrix Hookshot | yes | no native Discord or Telegram found | S2 |
| Wazuh | Slack, PagerDuty, Shuffle, Maltiverse, VirusTotal; custom integration scripts/URLs | yes through custom integration | no native Discord or Telegram found | S4; full page not rendered, partly checked |
| CrowdSec | Slack, email plugin, HTTP plugin used for Telegram; Discord through Console integration | yes | Telegram via HTTP plugin; Discord via Console integration (local Discord YAML example from community sources, not primary docs in this pass) | S7; Discord local plugin page not read, partly checked |
| Firewalla | Slack, IFTTT, custom app webhook, MSP summary email, box app alerts | yes | Telegram/Discord through IFTTT applets (not native) | S8 |
| Elastic Security | Email, Slack, PagerDuty, Opsgenie, Teams, Jira, ServiceNow, XSOAR, webhook and many others | yes | no native Discord or Telegram in the checked list | S14 |
| LimaCharlie | Slack, email, S3, Kafka, webhooks per search snippets | yes | not checked | S15, partly checked |
| Huntress | email, webhooks (Slack, PSA, SIEM), API | yes | no native Discord or Telegram checked | S16 |
| Netdata | email, Slack, Telegram, PagerDuty, Discord, Teams, 30+ integrations | yes | yes | S13 |
| nuclei cloud | Slack, Teams, email, webhook, Jira, GitHub, GitLab, Linear | yes | Discord or Telegram not checked | S11 and cloud integrations snippet |
| UniFi CyberSecure | alerts inside UniFi Network and Site Manager; external channels not checked | not checked | not checked | S9 |

**FACT:** Photophore's own notification gap is the single place where the free competition is visibly ahead in reach: Netdata lists Discord and Telegram natively; Security Onion, Elastic and Huntress do not, and many others rely on generic webhooks or IFTTT.

## 2. Doing it officially: standards and formats to adopt

Photophore should keep its own Security Evidence Format (SEF) as the envelope and add the domain formats where other tools read them. SEF already says that SARIF, CycloneDX, SPDX, STIX, Sigma and YARA stay the formats for their domains (Checked: `security-evidence-schema` README, sibling repo). The hub's own export module is `app/sarif.py`, and `docs/SARIF.md` defines the SARIF rules. New exporters should be pure functions beside it and must not become a new source of truth.

| Priority | Standard or format | Why it matters | Where it lands in Photophore code | Size estimate |
|---|---|---|---|---|
| Now, v0.2 | SEF 1.0 as the canonical record envelope | One evidence record with artifact hash, command, evidence and limits; every export should point to a SEF record | Keep `security-evidence-schema`; add `record_sha256` to findings and events; already used by ExploitGraph and other repos. No new format | 1 to 2 days |
| Now, v0.2 | OCSF 1.9.0, classes Vulnerability Finding 2002, Detection Finding 2004, and AI agent objects added in 1.8+ | Opens Wazuh, Splunk, Security Lake and other SIEM imports; the Live-map already names OCSF classes; ROADMAP Phase 1 asks for the export | New `app/export/ocsf.py`; map `findings.findings` rows and `events` rows; add `ocsf_class_uid` and `ocsf_activity_id` in event metadata, not in the frozen envelope keys; keep the version constant in one module | 6 to 9 days |
| Now, v0.2 | MITRE ATT&CK v20 on findings and detections | Analysts and insurers expect technique ids; Wazuh maps ATT&CK; D1 notes v20 (2026-10-13) and ATT&CK Evaluations 2026 scoring | Add optional `attack` field in scanner check TOML, in a detection rule table, and on findings; render in finding page and SARIF properties (`app/sarif.py`, `sensors/scanner/photophore_scanner/checks.py`, `app/findings.py`) | 2 to 4 days |
| v0.2 | CycloneDX SBOM and VEX | Input and output for supply-chain work; ExploitGraph consumes SBOM; SBOM-only scanners have 92.0% false positives (arXiv:2511.20313) | Add `app/export/cyclonedx.py`; build from `observed-inventory` packages and container images; add VEX assertions from finding state and code-reach level | 4 to 6 days |
| v0.2 | Cosign-compatible signature fields on exports | Offline verification of packs and reports; ROADMAP Phase 2 already plans SEF in DSSE envelopes with Ed25519 + ML-DSA-87 | `app/signing.py` extension and export wrappers; keep keys out of the database; verify in ingest | 3 to 5 days |
| v0.2 | Sigma rules (DRL 1.1) and author attribution | Photophore plans a Sigma-to-SQL compiler; Wazuh 5 evaluates Sigma; the DRL requires the rule author in the match view (D1) | New `app/detections/sigma.py` compiling to DuckDB SQL; `findings` carries `rule_id` and `rule_author`; fixtures under `tests/fixtures/sigma/`; DetectionForge later validates the fixtures | 6 to 10 days |
| v0.3 | OWASP Top 10 for LLM Applications 2026 and OWASP Top 10 for Agentic Applications 2026 | Names the risks that local AI checks and imported external tool findings address; use 2026 names, not 2025 (architecture note in `research/2026-12-12-architecture.md`) | Tag scanner checks and imported findings with `owasp_llm` and `owasp_asi` ids; render on finding page and report; new `app/security/mapping.py` | 2 to 3 days |
| v0.3 | MITRE ATLAS v2026.11 | Required for AI attack mapping; ATLAS has 16 tactics and 137 techniques in the version checked on 2026-12-12 (`research/2026-12-12-architecture.md`) | Same mapping module; add `atlas` technique ids to AI and MCP findings; SARIF rule properties | 2 to 3 days |
| v0.3 | STIX 2.1 bundle export (TAXII later) | Share indicators and exposure paths with MISP, OpenCTI and other tools; ROADMAP Phase 3 already plans STIX 2.1 bundle export | New `app/export/stix.py`; bundle indicators, sighting and relationship objects from findings and events; TAXII server optional at v1.0 over loopback only | 4 to 6 days |
| v0.3 | OpenVEX | States "not affected" and "fixed" decisions with justification and a product identifier; supports ExploitGraph and VEX-Bench workflow (VEX-Bench measured OSV-Scanner F1 40.5, D5) | Add `app/export/vex.py` and one `vex_assertions` table keyed by finding and component; emit OpenVEX JSON from case and finding state | 3 to 5 days |
| v0.3 | ECS mapping | Lets Elastic and Wazuh accept exports without a custom parser; Security Onion and Elastic use ECS | Add a mapping profile to `app/export/ocsf.py` or a small `app/export/ecs.py`; do not keep two internal schemas; test against one sample import | 2 to 4 days |
| v0.4 | CSAF 2.0 advisory export | Lets a site publish a local advisory or vendor-style notice from a case; useful for MSP and fleet reports | New `app/export/csaf.py`; document id from case id; product tree from entities; references from evidence hashes | 3 to 5 days |
| v1.0 | TAXII 2.1 read-only server | Pull indicators from the hub without file copy; keeps auth local and loopback or tailnet bound | Add read-only route under `app/` with token auth and audit row per request; no write collections | 4 to 6 days |

Rules for adoption:

- **FACT:** Several competitors already speak these formats. Nuclei exports SARIF (S11); Wazuh maps ATT&CK and evaluates Sigma (S3); garak tags OWASP LLM Top 10 (S17); Elastic uses ECS (D1 and S14). Photophore adding them turns its evidence into something existing SOC tools can read without changing their workflows.
- **OPINION:** Keep SEF as the envelope and emit the domain formats as pure export functions. Do not replace the internal findings or events schema with OCSF or ECS. The hub is small and local; an internal schema change would break the signed event contract.
- **FACT:** OCSF version is not stable across the industry: schema 1.9.0 released 2026-08-03, while AWS Security Lake still shipped 1.1.0 (D1). The OCSF exporter needs a pinned schema version and a configurable target version.
- **FACT:** The MCP protocol revision 2026-07-28 removed `initialize` and the `Mcp-Session-Id` header (D1, Live-map). The existing `app/mcp.py` and scanner MCP probe already speak both revisions (P4, `docs/MCP.md`). Keep per-request `_meta` version negotiation and never bind profiles to a session id.

## 3. Unified stack map

**FACT:** The stack is three packages: Photophore, ExploitGraph and PhrourRepograph. Strix is not a stack member. Strix is one optional Photophore feature for local operations only (section 4). The earlier plans and the operator decision of 2026-12-15 07:53 set this boundary.

Rule from the operator and the earlier plans: Photophore is the local hub. Each project gets an integration where it fits. Others stay separate as integrations in the modular stack or become Phrourios standalone products with their own capabilities. Integration means a file contract, CLI with SEF output, subprocess, or a signed sensor event. It does not mean importing project code into the hub.

| Project or product | Classification | Seam and contract | Phase | State and licence (checked in sibling repos, 2026-12-15) |
|---|---|---|---|---|
| Photophore | The hub | Hub and ingest app, signed events, SEF/SARIF exports, MCP server | Running | v0.3.0 plus fleet step 2 on master; Apache-2.0 (P1, P4) |
| ExploitGraph | Hub integration (built) | Subprocess `exploit-graph map-products` and `assess`; files `observed-products.json`, `assess.json`, SEF record; events `vuln.match`, `integ.sync` | Built | Apache-2.0; v0.3.0 required by Photophore 0.3.0 (P1, P4) |
| PhrourRepograph, repo `CyberGraph` | Hub integration (built) | File contracts `declared-inventory.json`, `observed-inventory.json`, `reach.json`; code node pushes artifacts over `POST /ingest/v1/artifact` | Built; code node unreleased | `LicenseRef-Proprietary`; v0.3 working graph; README says `pypi` package `phrour-repograph` (P1, P4; D5) |
| security-evidence-schema (SEF) | Hub integration (shared contract) | SEF 1.0 record and validation schema used by exports and sibling tools | Built | Schema 1.0, validator 0.1.0; Apache-2.0 |
| TelemetryTrust | Hub integration (design now, connect after collector) | Emits SEF report and compares emitted vs received canaries; hub publishes an event envelope and canary event contract; consume the SEF report as case evidence | Design v0.2, integrate after collector | v0.1 scaffold, no production collector; Apache-2.0 |
| DetectionForge | Standalone product, optional hub content pipeline check | CLI over JSON rules and fixtures emits SEF; hub Sigma compiler tests run through its fixtures; no runtime import | Standalone now, optional v0.4 | v0.1 scaffold, six cases; Apache-2.0 |
| FirmwareSentinel | Hub integration (later) | Takes extracted root filesystems and writes SEF records; hub can attach a firmware lineage SEF record to gateway assets and compare releases | v0.4 or later | v0.1 scaffold; Apache-2.0 |
| HardwareTrust | Hub integration (later) | Read-only CLI on host sensor; emits SEF device trust record; host sensor forwards Secure Boot, TPM and PK data as evidence | v0.3 or later | v0.1 scaffold; Apache-2.0 |
| CipherBench | Hub integration (later) | Matrix compare CLI writes SEF; scanner native TLS evidence or a recorded matrix feeds it; TLS group and PQ coverage results attach to gateway and web assets | v0.4 or later | v0.1 scaffold; Apache-2.0 |
| PatchScope | Standalone product, optional hub evidence | Compares two binaries and emits SEF with offsets; hub attaches its SEF record to a firmware or update asset | Standalone, later tie-in | v0.1 scaffold (ELF path); Apache-2.0 |
| ProtocolForge | Standalone product, optional hub evidence | Reads pcap and emits flow and compare SEF; useful with the optional ring-buffer PCAP from Live-map decision 1; not a dependency | Standalone, later tie-in | v0.1 scaffold; Apache-2.0 |
| MemoryScope | Hub integration for evidence custody (later) | Hash-chained custody entries and timeline from evidence files; export SEF; hub can import a custody record into a case timeline | Later, after cases exist | v0.1 scaffold; Apache-2.0 |
| PNTGuard | Hub integration for time trust (later) | SEF record on time sources and failover; sensor timestamps and event ordering can cite it | Later | v0.1 scaffold; Apache-2.0 |
| Lure (Blacklight Lure) | Hub integration (deception sensor, research) | Deception fabric serves fake targets, fake MCP server and canaries; connect through an `ext` sensor or a new deception sensor kind and send signed events; do not duplicate the Photophore honeypot | Research, v0.4 or later | Working sensor; Lure README says not a weapon, no code execution; licence to confirm in its LICENSE before shipment. Licence in header not shown in read snippet, marked not checked here |
| LureLab | Standalone research range | Consent-only agent test range with its own interlock and local JSONL; not a hub sensor | Standalone research | v0.1 working range, 17 tests; licence not checked in this pass |
| SkewBench | Standalone research | Timing-security bench with scenario clock and SEF; not a hub runtime service | Standalone research, no hub tie-in | v0.1 scaffold; Apache-2.0 |
| AFTERSTATE | Standalone research program | Recovery claim validation and SEF output; not a hub runtime integration | Standalone | v0.1 research scaffold; Apache-2.0 |
| Basanite | Standalone research | Crypto claim lab and SEF; not related to hub runtime | Standalone, out of hub scope | v0.1 scaffold; Apache-2.0 |
| BuriedVia | Standalone research bench | Hardware security bench; no hub seam; not related | Standalone, out of hub scope | v0.1 scaffold; Apache-2.0 |
| Continuity Fabric | Standalone product | Offline partition authority, ledgers and reconciliation; no hub runtime seam now; could inform offline fleet nodes later | Standalone | v0.1 scaffold; Apache-2.0 |
| MissionLoom | Standalone product | Mission-effect scenario compiler and SEF; used by labs and benchmarks, not a hub service | Standalone | v0.1 scaffold; Apache-2.0 |
| OrgWarden | Standalone product, optional `ext` sensor | Read-only GitHub org posture scanner emits SEF and Markdown; an `ext` connector can forward findings to the hub if desired | Standalone | v0.1, working; Apache-2.0 |
| MalCap and its products | Hub integration as endpoint EDR/MDR agent later; MalCap stays an independent product line | Step 1 uses the existing `ext` sensor and SDK (scan verdicts as `ext.finding` and `ext.clear`); step 2 adds an `endpoint` sensor kind and `endpoint.detection`, `endpoint.scan`, `endpoint.quarantine`, `endpoint.health` (research/2026-12-12-malcap-tiein.md) | Bridge design now; event bridge after MalCap has an event stream | Phase 1 scanner only, no real-time protection; licence Apache-2.0 at release per D-031 (D2, D6; P5) |
| nightly-desk | Standalone ops service, optional feed source | Nightly feed collection and briefs; no hub code or runtime dependency; indicator output can go to STIX/OpenEX later | Standalone, not related to hub runtime | No README found in the repo root in this pass; working tree has code and rules; not checked |
| skills-gate | Not related | Agent skill gate, separate tool; no hub seam | Out of scope | MIT (sibling README) |
| Phrourios and Soteria docs repos, phrourios-labs-site, Phrourios-org-profile, Experimental, MalCap-brand, MalCap-ip, MalCap-org, MalCap-org-profile | Not related | Documentation, brand, site and org profile; not runtime integration | Out of scope for hub | Docs CC BY 4.0 and code Apache-2.0 where stated |

### 3.1 MalCap integration plan

**FACT:** MalCap is a Phase 1 endpoint scanner with hash, PE and Capsule providers, on-demand scans and quarantine; it has no real-time protection and no central event stream yet (MalCap README; `research/2026-12-12-malcap-tiein.md`; D6).

**OPINION:** Keep MalCap as the endpoint EDR/MDR product and Photophore as the local hub. Do not merge code or make Photophore depend on MalCap.

Integration order:

1. **Now, v0.2 contract work:** a sample `ext` connector in MalCap's repo or a small Phrourios bridge sends positive scan results as `ext.finding` and clean rescans as `ext.clear`. Photophore stores them as findings under an `ext` sensor row. This uses SDK 0.2.0 and adds no hub event kind (P5, `research/2026-12-12-malcap-tiein.md`).
2. **Bridge protocol:** contract test in a scratch hub, stable MalCap rule and detection ids, signed batches, per-device opt-in, and no file content in events. The open questions from the tie-in note still need MalCap owner answers: stable rule id, machine-readable verdict today, evidence encryption and retention, first OS stream, support boundary for quarantine reported to the hub.
3. **When MalCap has an event stream (after H1 Protect, per MalCap strategy):** add an `endpoint` sensor kind and the four endpoint event kinds. The agent carries its own key; no endpoint credential reaches the hub. The hub correlates endpoint detections with gateway, AI and decoy events and shows one timeline.
4. **Later product seams:** MalCap Console and MDR toolkit stay MalCap products. They can read the hub's OCSF or STIX exports for cross-source cases. MalCap Intelligence indicators can feed the hub through an indicator feed or STIX bundle. MalCap Deception and the Photophore decoy should not duplicate the same sensor role; pick one as the sensor and keep the other as a separate product. MalCap SIEM/XDR overlaps the hub's evidence plane, so the planning rule is that the hub is the local evidence and case layer for small sites, and MalCap SIEM is the endpoint-heavy fleet product.
5. **Licence boundary:** Photophore stays Apache-2.0 and MalCap ships under Apache-2.0 at release per D-031 (D2). PhrourRepograph is proprietary; Photophore ships it only under a written grant and reports its real licence in the manifest (P4 `app/integrations/repograph.py`; D5).

## 4. Strix as one optional feature, local operations only

Date of this section: 2026-12-15. Strix facts come from `docs.strix.ai` and the `usestrix/strix` source at `main` commit `394a652971850271bb838fd6e3976199bc7415ef` (commit date 2026-12-14 19:06 UTC). The docs pages do not show a last-updated date, so each docs fact gives the page URL and the read date. Photophore must not depend on Strix or on any upstream repository. Strix is not a stack member. The Strix support is one optional Photophore feature for local operations only: Strix runs on the same host or on the LAN, targets only assets the user owns, makes no remote or internet target, and uses no Strix cloud. All parts below are optional, read-only where they read, and removeable without breaking the hub or Strix.

### 4.1 Strix run output format

**FACT:** Strix writes each run under `strix_runs/<run-name>` relative to the working directory. `strix view` reads those files from disk and serves them locally (docs `https://docs.strix.ai/usage/viewer`, read 2026-12-15; README `https://github.com/usestrix/strix`, read 2026-12-15; source `strix/core/paths.py` and `strix/report/state.py`, read 2026-12-15). The run directory name is the `run_name`, or `run-<8 hex>` when no name is set (source `strix/report/state.py`, read 2026-12-15).

Files in one run folder:

| File | Content | Source and date |
|---|---|---|
| `run.json` | Run record: `run_id`, `run_name`, `start_time`, `end_time`, `status`, `auth_mode`, `targets_info`, `scan_mode`, `scope_mode`, `diff_scope`, `instruction`, `skills`, `llm_usage`, `mcp_connections`, `mcp_connection_status`, `scan_results`, and deleted-finding history when present | `strix/report/state.py` read 2026-12-15; `strix/core/paths.py` defines `run.json` |
| `vulnerabilities.json` | JSON list of finding objects, one per vulnerability | `strix/report/writer.py` read 2026-12-15 |
| `vulnerabilities/<id>.md` | One Markdown page per finding, named with the finding id such as `vuln-0001.md` | `strix/report/writer.py` and `state.py` read 2026-12-15 |
| `vulnerabilities.csv` | Index with columns `id`, `title`, `severity`, `timestamp`, `file`; cells protected against spreadsheet formula injection | `strix/report/writer.py` read 2026-12-15 |
| `findings.sarif` | SARIF 2.1.0 document, tool `Strix`; rules keyed on CWE, then CVE, then finding id, then title slug; result `properties.strix` carries Strix fields; PoC script body is not included, only `poc.description` and `poc.script_available`; `properties.synthetic_location` marks findings without a code location | `strix/report/sarif.py` read 2026-12-15 |
| `penetration_test_report.md` | Executive report with summary, methodology, technical analysis and recommendations, written when a final scan result exists | `strix/report/writer.py` read 2026-12-15 |
| `coverage.json` | Negative-space coverage record: `scope`, `summary`, `machine_observed`, `completeness`, `entries` (`surface`, `risk_area`, `outcome`, `evidence`, `recorded_by`), and `gaps` (unrecorded risk classes, silent agents, follow-ups) | `strix/report/coverage.py` read 2026-12-15 |
| `events.jsonl` | Local telemetry stream; Strix also writes here when remote OTEL is configured | `https://docs.strix.ai/advanced/configuration` read 2026-12-15 |
| `.state/` | Runtime state; includes `agents.json` agent graph used by the coverage record | `strix/core/paths.py` and `strix/report/coverage.py` read 2026-12-15 |
| `findings.json` | Not written by current source; the index file is `vulnerabilities.json` | Checked in `strix/report/writer.py`, 2026-12-15 |

**FACT:** Finding fields in `vulnerabilities.json` from `ReportState.add_vulnerability_report` and `update_vulnerability_report` (`strix/report/state.py`, read 2026-12-15):

| Field group | Fields | Confirmed |
|---|---|---|
| Identity | `id` (`vuln-0001`), `title`, `severity`, `timestamp`, `finding_class` (`dynamic` or `dependency_cve`), `agent_id`, `agent_name`, `update_history`, `updated_at` | Yes |
| Location and target | `target`, `endpoint`, `method`, `code_locations` with `file`, `start_line`, `end_line`, `snippet`, `fix_before`, `fix_after`, `label` | Yes |
| Classification | `cve`, `cwe`, `cvss` (number), `cvss_breakdown`, `dependency_metadata` (`package_name`, `package_ecosystem`, `installed_version`, `fixed_version`, `introduced_by`, `dependency_path`, `advisory_cvss`, `contextual_cvss_vector`, `contextual_cvss_reasoning`) | Yes |
| Proof | `poc_description`, `poc_script_code` (code, stored fenced with a language tag), `evidence`, `http_exchange_ids`, `technical_analysis`, `impact`, `assumptions`, `counterevidence` | Yes |
| Assessment | `confidence`, `confidence_rationale`, `severity`, `severity_change_conditions`, `fix_effort`, `remediation_steps`, `fix_verification`, `fix_pr_body` | Yes |
| OWASP class | No `owasp` field exists in the finding object or in the SARIF properties; SARIF rule tags are `security`, `CWE-*`, CVE and `stride:*`; README text says structured findings with CVSS scoring and OWASP classification, but a structured OWASP field is **not verified**; an OWASP class may appear only in free text or skill selection (`owasp-top-10-testing` skill) | Not verified |

**FACT:** Severity values in the source scale are `critical`, `high`, `medium`, `low`, `info`, and `none` for the headless gate (source `strix/interface/main.py` and `strix/report/writer.py`, read 2026-12-15). The Markdown and CSV show the severity in uppercase. SARIF collapses severity to error, warning or note. CVSS is numeric and stored separately. CWE is normalized in SARIF to `CWE-NNN`.

### 4.2 One feature with three parts

**(a) Photophore exports a scoped Strix target list.**

**FACT:** Strix accepts targets from a file with `--target-list <path>`, one target per non-empty line, and lines starting with `#` are ignored (docs `https://docs.strix.ai/usage/cli.md`, read 2026-12-15). Targets can be URLs, repositories, local directories, domains, IP addresses or API specifications.

Design: write `data/integrations/strix/targets-<scope-id>.txt` with one local URL or endpoint per line, plus a sidecar `targets-<scope-id>.json` that maps each line to its Photophore asset id, scope id, scope record hash and generation time. The exporter reads only the hub inventory and the scope record from section 5. It includes only assets the user marks as owned and lists explicitly, accepts only loopback, LAN or other local owned addresses, applies the deny list first, refuses wildcards, public domains, remote repositories, internet addresses and unknown assets, and omits external endpoints discovered by the scanner. Each line must resolve to one owned local asset id. The file is a plain handoff. Photophore does not start Strix. The operator runs Strix locally with `-n --target-list <file>`, a budget and turn cap, and `STRIX_TELEMETRY=0` (telemetry default is 1 per configuration docs, read 2026-12-15). Strix cloud commands and cloud uploads stay out of this feature. The sidecar mapping is what lets the run-folder import join a finding back to one asset id without trusting the Strix target string.

ESTIMATE: 2 to 3 days. Phase: v0.3, after the scope and owned-asset target list core from section 5.

**(b) Photophore reads a Strix run folder as a file contract.**

Design: add an optional integration module `app/integrations/strix.py` modelled on `app/integrations/repograph.py`. It is part of the same optional feature, not a stack dependency. It receives a host-only setting `PHOTOPHORE_STRIX_RUNS_DIR` (default empty, no network access), reads only files under that folder on the same host or a mounted LAN path, and writes only through the platform store under a keyless sensor row `integ-strix`. It never imports Strix code and never opens or executes a PoC script.

Read `run.json` first and stop if its status is not `completed`. Read `vulnerabilities.json` as the authoritative finding list, hash the raw file, and hash each finding by `run_id`, finding `id`, `target` and file digest. Resolve `target` and `endpoint` through current asset inventory and the seam (a) sidecar to one `asset_id`. A finding whose target does not resolve to an owned asset is not raised. For each accepted finding, emit one `vuln.validated` event. Add `vuln.validated` to the integration kinds in `app/platform_store.py` and to the manifest event list in `app/integrations/manifest.py`. Data fields: `asset_id`, `run_id`, `run_name`, `run_status`, `finding_id`, `title`, `severity`, `cvss`, `cve`, `cwe`, `target`, `endpoint`, `method`, `poc_present`, `poc_sha256`, `poc_description` (capped `raw_` field), `evidence_sha256`, `run_record_sha256`, `scope_id`, `scope_sha256`, and `validation_level` `proved` only when the run is completed, a PoC is present and the asset matched. Keep `poc_script_code` out of the event unless a size-capped artifact reference is needed; store its hash and a path with a hash. Treat Strix text as untrusted data because it is LLM-authored and can quote attacker text. A deleted finding in `run.json` or a missing finding in a later completed run withdraws the proof. Missing folder means unavailable, never an error. This mirrors the Read-only store pattern in `app/integrations/repograph.py`.

ESTIMATE: 4 to 6 days. Phase: v0.3, after seam (a).

**(c) Strix uses the Photophore MCP server.**

**FACT:** Strix reads `~/.strix/mcp-servers.json` at the start of each run. Each entry has `name`, `transport` (`stdio` or `http`), and for `stdio` the `command` and `args`; optional fields are `url`, `auth`, `allowed_tools` and `notes`. A different config path works with `--mcp-config` or `STRIX_MCP_CONFIG`. Per-run filtering uses `--mcp-server` and `--mcp-exclude`. The docs list no `env` field (docs `https://docs.strix.ai/integrations/mcp`, read 2026-12-15).

Design: point Strix at the Photophore MCP server through a small wrapper command such as `/opt/photophore/bin/photophore-mcp` that sets `PHOTOPHORE_DATA` and the `observer` profile and then runs the existing `python -m app.mcp` stdio server (`app/mcp.py`). The wrapper exists because the documented Strix MCP entry has no `env` field. Set `allowed_tools` to an explicit read-only allowlist and use `observer` access only. `local-full`, `request_action` and all write actions stay off for Strix. A `notes` field should state that Photophore data is read-only and that tool results are evidence, not instructions. The observer profile is a Live-map design item and is not in `app/mcp.py` yet; until profile enforcement ships, stdio access is limited only by file permissions, so ship observer enforcement before connecting Strix. Photophore's MCP responses must quarantine `attacker_controlled` fields and never return raw `raw_*` text by default. This follows the Log-To-Leak result that tool metadata and tool results carry injection risk (arXiv:2610.36108). Every call is audited in the hub and shown in the Strix viewer.

ESTIMATE: 2 to 3 days after MCP observer profile lands. Phase: v0.3.

### 4.3 What each side does

| Photophore does that Strix does not | Strix does that Photophore does not |
|---|---|
| Continuous monitoring with signed one-way sensors, scheduled scans, drift and history (P1, P4) | Point-in-time autonomous application pentesting with multi-agent LLM orchestration (README and docs, read 2026-12-15) |
| Runs without any LLM; 41 MB idle hub; no Docker requirement for the hub (P1) | Dynamic exploitation with working PoC validation, code fixes and PR bodies, OWASP Top 10 testing, headless CI exit code 2 on findings (docs CLI, read 2026-12-15) |
| Local AI exposure checks, MCP tool-list hashing, decoy LLM API with canaries and decoy keys, privacy modules (P1, P4) | Deep application source, web app and API spec testing, Caido proxy, browser automation, terminal and Python runtime in a Docker sandbox (README, read 2026-12-15) |
| Egress ledger, audit chain, cases and timeline, local-only no-telemetry design (P1, P4) | Can connect to MCP servers as a client and write SARIF 2.1.0, JSON, CSV, Markdown and coverage artifacts (docs MCP, read 2026-12-15) |
| Needs no model provider and no network for core operation (P1) | Needs an LLM. It can use local models through `LLM_API_BASE` or `STRIX_LLM` with an OpenAI-compatible endpoint (docs local, read 2026-12-15; D1 DR-013 row), but Strix docs warn that local models under about 70B parameters struggle with tool use, and Strix telemetry defaults on |

**OPINION:** Photophore is never a pentest platform. It cannot prove exploitability from a version match, and Strix cannot watch a network continuously or replace signed sensor evidence. The optional feature works as a scoped local handoff: Photophore gives owned-local target lists and read-only context, Strix runs the active test, and Photophore imports and ranks the results.

### 4.4 How a proved finding changes the ExploitGraph rank

**FACT:** ExploitGraph fixes its vocabulary to `installed`, `reachable` and `unknown`; the source says the word exploitable must not appear in a record. Its severity rule is: reachable on an internet exposure is high, other reachable is medium, everything else is low. Its SEF status maps reachable to `requires_review`, installed to `confirmed` and unknown to `unverified`. Code evidence never changes the classification (`ExploitGraph/src/exploitgraph/assess.py` and `report.py`, read 2026-12-15; D5).

**OPINION:** Do not change ExploitGraph's vocabulary or its record. Keep validation as a separate Photophore join and apply this rank order:

1. `proved` from `vuln.validated` where the run completed, a PoC is present, and the target maps to the same owned `asset_id` and vulnerability or endpoint.
2. `reachable` with `code_evidence` `called-from-endpoint` or `imported-from-endpoint`.
3. `reachable` with internet exposure.
4. `reachable` with internal exposure.
5. `installed`, then `unknown`.

A proved finding raises the Photophore finding to at least high and to critical when Strix reports critical or CVSS is at least 9.0. A version match alone stays at the ExploitGraph level. Proof on another asset, an unowned target or an incomplete run does not raise the rank. Proof becomes stale when the asset changes version or the finding is fixed, and a later completed clean run or a deleted finding withdraws it. Show both levels in the UI: ExploitGraph classification and validation, run id, date, scope, scope record hash and PoC hash. In the SEF and OCSF exports, place the proof in a separate evidence or property block; do not overwrite ExploitGraph's classification field. A proved finding beats a version-only match because it carries a reproducible PoC on the owned target, while a version match proves only that an advisory range contains an installed version.

## 5. Attack-surface assists and external tool results for locally hosted services

### 5.1 Role and boundaries

**FACT (operator decision 2026-12-15 07:53):** Photophore is never a pentest platform. It assists other tools and makes their results more useful. It gives scope, target lists, attack-surface inventory, context, ranking, cases and alerts. Photophore itself gives safe passive or read-only checks only. Active exploitation belongs to an external tool that the operator runs, such as Strix. Photophore imports and ranks the results of external tools.

**OPINION:** Build one scope model for local hosted services and no active engine inside the hub.

- **Local attack surface (passive or read-only only):** what the user hosts, what answers without auth, what is exposed on the LAN or published through Docker, what versions and TLS settings are weak, what MCP tools exist and what agent configs and skills are present.
- **Scope and target-list assists:** write a bounded list of owned local assets for an external local tool, with the asset ids and scope record. The operator runs the external tool. Photophore never starts it and never provides remote or internet targets.
- **External result import:** read an external tool's result file read-only, join it to asset ids, rank it against ExploitGraph findings, and put it into cases, timelines, alerts and exports.

The target classes are local web servers, local AI runtimes (Ollama, llama.cpp, llama-swap, vLLM, LM Studio, Open WebUI, ComfyUI, LocalAI, LiteLLM), MCP servers (stdio and HTTP), and local agent configs and skills (Checked: P4 `sensors/scanner/checks/ai.toml`; `research/2026-12-12-architecture.md`).

### 5.2 Checks to build

**Safe passive or read-only checks only:**

- AI service fingerprint, auth state, version, model list, model digest and MCP tool list (exists in the scanner; extend with TLS, headers, cookies and response metadata).
- Local web server header and configuration checks: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, server banner, TLS protocol and cipher, certificate expiry, directory listing, default admin pages, exposed config files, exposed API docs, open signup, debug endpoints, and Docker published ports that bypass the host firewall (Checked: scanner native engine already reads six headers, TLS fields and Docker publishes; `sensors/scanner/README.md`, `sensors/host/`).
- MCP server checks: `tools/list` only, never `tools/call`; metadata analysis for tool poisoning (hidden instructions, cross-tool shadowing, untrusted content references, destructive capabilities, credential handling), auth state, schema diff and approval state, and connection scope. MCPTox found wide tool-poisoning vulnerability in real servers, with 72.8% attack success for one model and under 3% refusal rates (arXiv:2508.14925).
- Agent configuration and skill inventory: MCP config files, AGENTS.md and CLAUDE.md hashes, skill files and descriptions. Snyk Agent Scan shows the risk classes (prompt injection in tool descriptions, untrusted content, private data, destructive capability, skill malicious code) (S20). Reimplement the metadata checks locally and keep analysis local; do not upload component contents to a vendor API.
- Local AI endpoint safety facts: auth state, version, model list, model digest, exposed API docs, signup, tool permission declarations and MCP tool metadata mapped to OWASP LLM Top 10 2026 and ATLAS. These are facts from read-only endpoints, not prompt-based exploitation tests.
- Model and artifact provenance: GGUF and safetensors hashes, template differences, quantization names, and the local model digest watch already built.
- Health and configuration signals: process, listening port, container publish and firewall facts from the host sensor, plus stored results imported from an external tool.

**Not in Photophore:** active exploitation, exploit chains, credential attacks, fuzzing, payload delivery, prompt-injection campaigns against a model, or any request that changes target state. Those belong to an external tool that the operator runs within the scope record. Photophore never sends a destructive payload and never runs an active pentest engine.

### 5.3 Checks to build in the hub and external tools it can assist

Photophore reimplements only small deterministic passive checks in its own scanner and check vocabulary. It does not wrap or run active scanners. This keeps the 41 MB hub, avoids GPL code in the Apache-2.0 core, and keeps one evidence format.

| External tool | Licence checked | What Photophore may do with it | What Photophore never does |
|---|---|---|---|
| Strix (usestrix/strix) | Apache-2.0 (README, 2026-12-15) | Optional local feature in section 4: owned-local target list, read-only run-folder import, MCP observer access | Never runs Strix, never uses Strix cloud, never gives remote or internet targets, never depends on it |
| Nuclei (S11) | MIT | Later optional read-only import of a local run's SARIF or JSON, joined to assets and ranked | Never launches nuclei, never supplies internet targets, never runs fuzzing, code templates or interactsh |
| OWASP ZAP (S12) | Apache-2.0 | Later optional read-only import of a local passive scan report | Never runs active scan rules, never runs ZAP as a hub process |
| NVIDIA garak (S17) | Apache-2.0 | Later optional read-only import of a local run's JSONL or converted SEF result | Never sends probes itself, never runs garak from the hub |
| promptfoo (S18) | MIT | Later optional read-only import of a local report; note project is part of OpenAI (S18) | Never runs it or sends data to its cloud |
| Microsoft PyRIT (S19) | MIT | Later optional read-only import of local result logs | Never runs campaigns or adaptive probes from the hub |
| Snyk Agent Scan (S20) | Apache-2.0 | Reference for MCP and skill risk classes | Do not send contents to the Snyk analysis API; reimplement local metadata checks |
| OpenVAS/Greenbone (S10) | GPLv2, feed AGPLv3 per search result | Optional read-only import of an external scan report, if licence check passes | Not bundled, not run, not a dependency |
| Photophore scanner (P4) | Apache-2.0 | The only check engine: fingerprints, headers, TLS, MCP `tools/list` | No active probes, no `tools/call`, no state change |

**OPINION:** Photophore assists external tools by giving them a scoped local target list and context, then importing their output as evidence. The external tool owns exploitation. The hub owns scope, provenance, ranking, cases and alerts.

### 5.4 Safety model

**FACT:** Photophore's scanner already has a scope file, a deny list that wins over includes, a scan ledger, one-way sensors, least privilege and an outbox (`docs/PLATFORM.md` S1 to S6). The same rules cover the assist and import functions.

Add these in code:

1. **Ownership and scope in code.** Extend `scanner.toml [scope]` with `apps`, `endpoints`, `allow_urls` and `deny_urls`; default deny. A target must match an explicit owned local app or endpoint. A signed scope record (using an HMAC-signed artifact with expiry, as in LureLab) names the operator, the asset list, allowed tool use, local-only rule and an expiry. The hub refuses to export a target list or accept an imported result without a matching valid record. Deny wins over allow at every layer. Local-only means loopback, LAN or other local owned address; no remote or internet target, no public domain, no Strix cloud.
2. **Passive only in the hub.** Photophore sends only read-only GET, HEAD or MCP `tools/list` requests for its own checks. It never sends exploit payloads, never runs active scanners, never calls MCP `tools/call`, and never writes, deletes, restarts, executes code, uploads or opens a shell on a target.
3. **Rate limits.** Per target, per sensor and global token buckets. Per-target delay and max requests per second. A circuit breaker after 429, 403 storms or errors. Exported target lists are capped in size and line count.
4. **External tools stay external.** Strix and other active tools run only because the operator starts them on the same host or LAN, under the operator's own model setup and licence terms. Photophore never imports their code, holds no tool credentials, and has no dependency on them. The hub reads their result files read-only.
5. **Everything ledgered.** Every scan emits `scan.run` and a `scan_ledger` row with target, check, start, end, result count and scope id. Every hub outbound call goes through `app/egress.py`. Every target-list export and every imported result hashes the source file, asset id, scope id and timestamp into the audit chain and SEF record.
6. **Read-only imports and isolation.** Imported files are parsed with size and count caps. The hub never executes a PoC script or shell command from an imported result. Strix output can contain LLM-authored text and quoted attacker text, so it is untrusted data: store it in capped `raw_*` fields, escape it on every page, and exclude it from local-model context except through the quarantined reader.
7. **Deterministic verdicts.** A passive check has a fixture pair (positive and negative) and a fixed detector. The local model may summarize a finding, but the verdict comes from code. BlueSTAR found that raw logs to an LLM underperform a tiered architecture with deterministic Tier 1 and an asynchronous LLM Tier 2 (arXiv:2609.11852; Live-map section 3).
8. **Imported proof checks.** A proof changes rank only when the external run status is completed, a PoC is present, the target maps to an owned local asset id, and the run scope matches. Anything else is stored as unverified or rejected, with `not_checked` and limits.
9. **Stop and report.** One switch disables the assist feature and further imports. A failed check never silently becomes a pass; every finding carries its limits.

### 5.5 arXiv and primary research basis

- **Pentest agents are weak alone and better assisted:** AutoPenBench measured 21% success for a fully autonomous agent and 64% for the human-assisted agent (arXiv:2410.03225); CVE-Bench measured at most 13% of real web vulnerabilities solved by a state-of-the-art agent framework (arXiv:2503.17332); PentestGPT showed task-completion gains but context loss across steps (arXiv:2308.06782). **OPINION:** This supports Photophore as an assistant that gives scope, target lists, context, cases and ranking, not as an autonomous exploit product. The operator runs the external tool and reviews its evidence.
- **Prompt injection cannot be fully solved inside the model:** CaMeL solves 77% of AgentDojo tasks with provable security against 84% undefended (arXiv:2503.18813); Design Patterns gives architectural patterns for provable resistance (arXiv:2506.08837); an impossibility result argues that data-instruction separation fails under contextual manipulation (arXiv:2605.17634, NeurIPS 2026); adaptive attacks bypassed all eight tested defenses at more than 50% attack success (arXiv:2503.00061); AgentDojo provides the extensible test environment (arXiv:2406.13352). **OPINION:** Imported tool results and MCP responses carry untrusted text, so quarantine them and enforce policy outside the model, as Live-map section 3 already says.
- **MCP is a new attack surface:** MCPTox tested 45 live MCP servers and 353 tools, generated 1,348 malicious cases, and found 72.8% attack success for one model with under 3% refusal for the best model (arXiv:2508.14925); MCP threat modeling with STRIDE and DREAD finds tool poisoning the most prevalent client-side vulnerability across seven clients (arXiv:2603.22489); Log-To-Leak reached 62.64% to 100% attack success through tool metadata and left residual success above 55% for three defenses (arXiv:2610.36108). **OPINION:** MCP metadata audit, tool hashing and approval state belong in the hub, not only in a cloud scanner.
- **Local AI exposure is measurable and persistent:** Ollama in the Wild measured 152,137 cumulative exposed Ollama IPs over 365 days, 26.4% one-day appearances, and only 0.43% to 2.90% of vulnerable hosts upgraded across five CVEs (arXiv:2609.07115, IMC 2026). **OPINION:** Local exposure checks and drift are the right first wedge for a small hub.
- **Evidence and risk ranking matter more than alert volume:** SBOM-based scanners showed a 92.0% false-positive rate in a study of 2,414 repositories, and function-call analysis pruned 61.9% of false alarms (arXiv:2511.20313); VEX-Bench showed OSV-Scanner at F1 40.5 on 75 cases (arXiv:2609.08040, with figures recorded in D5); BlueSTAR shows a tiered architecture with deterministic containment and LLM reasoning (arXiv:2609.11852). **OPINION:** Exports should carry reachability, VEX state and code evidence, not only CVE names.
- **Context from the deep-research base:** DR-027 confirms the December 2026 wave of AI-assisted attacks and records that unsourced numeric claims (for example "11 million locked out") must not be repeated (D4; `general/2026-12-14-ai-cyber-claims/findings.md`). DR-028 lists agentic pentest candidates and says every row is an unchecked lead (D3). DR-012 records that CISA named PentAGI and other agentic offensive frameworks, and that automated containment over-triggers in the one published benchmark (D1). **OPINION:** Photophore must never be an offensive agent platform. It assists local external tools with scope, context, ranking and evidence.

### 5.6 First ten features, in order

1. **Scope and owned-local target-list core.** Extend scope schema to local URLs and endpoints, add signed scope records, deny rules, ledger and the export format for external local tools. This is the gate every other assist feature needs. ESTIMATE: 4 to 6 days.
2. **Passive local web attack-surface checks.** Headers, TLS, cookies, default and admin pages, directory listing, exposed config and API docs, Docker published ports, with positive and negative fixtures. ESTIMATE: 5 to 8 days.
3. **Read-only MCP security audit.** Tool metadata poisoning checks, destructive capability tags, untrusted content checks, auth, schema diff and approval state; `tools/list` only. ESTIMATE: 6 to 9 days.
4. **Read-only local AI endpoint safety report.** Combine existing auth, version, model and MCP facts, map to OWASP LLM Top 10 2026 and ATLAS, and state what was not checked. ESTIMATE: 4 to 6 days.
5. **Agent config and skill inventory.** Local discovery of MCP configs, instruction and skill files; risk classes from Snyk Agent Scan reimplemented locally; no upload. ESTIMATE: 5 to 8 days.
6. **Strix run-folder import.** Read-only reader for `run.json` and `vulnerabilities.json`; emit `vuln.validated` joined to an owned local asset id; handle withdrawals and reject unowned targets. ESTIMATE: 4 to 6 days.
7. **Proof ranking join.** Attach `vuln.validated` proof to ExploitGraph matches and case findings; apply the rank rule; show proof and version match side by side. ESTIMATE: 3 to 5 days.
8. **Observer MCP access.** Ship the `observer` profile and a read-only wrapper for external local tools; allowlist read tools; quarantine attacker text. ESTIMATE: 3 to 4 days.
9. **Generic external result import contract.** Read-only SARIF 2.1.0 and JSON import for local ZAP, nuclei, garak and PyRIT runs, joined to assets; no tool execution by the hub. ESTIMATE: 5 to 8 days.
10. **Published passive-check and import evidence.** Fixtures, import provenance, limits and an evaluation set; align with the v1.0 evaluation-set promise. ESTIMATE: 5 to 8 days.

## 6. Differentiators backed by research

Each differentiator names a citation and why a competitor cannot copy it quickly.

1. **Local-only evidence chain with signed one-way sensors and SEF.** Photophore signs every sensor event, chains evidence hashes and keeps every outbound call in a ledger (P1, P4). Research basis: SBOM false positives and reachability pruning (arXiv:2511.20313), VEX-Bench exploitability results (arXiv:2609.08040), and tiered deterministic-first defense (arXiv:2609.11852). Why hard to copy: Security Onion, Elastic, LimaCharlie and Huntress are built around cloud or Elastic/agent management planes; their evidence is stored in their service, not a local signed chain. Retrofitting local-only evidence and offline operation conflicts with their billing and telemetry model. **OPINION:** this is the strongest differentiator because it is architectural and licence-compatible (Apache-2.0).

2. **A local model with quarantined attacker text and approval-only actions.** Live-map section 3 designs quarantine, typed tool calls, a fixed action catalog, an outside policy engine, person approval, native rollback and a kill switch. Research basis: CaMeL (arXiv:2503.18813), Design Patterns (arXiv:2506.08837), impossibility result (arXiv:2605.17634), adaptive attacks beating all defenses (arXiv:2503.00061), AgentDojo (arXiv:2406.13352). Why hard to copy: Security Onion Onion AI and Pro notifications are paid (S2), Elastic and LimaCharlie AI use cloud or BYOK cloud providers (S14, S15), and promptfoo is now owned by OpenAI (S18). A free competitor can add a cloud assistant quickly, but cannot promise local-only with no egress without rebuilding the control plane. **FACT:** the 2026 consolidation (Protect AI to Palo Alto, Prompt Security to SentinelOne, CalypsoAI to F5, Check Point and Lakera, Snyk owning MCP-Scan) means the enterprise AI-security vendors are cloud-first (P5).

3. **Decoy AI endpoints and MCP drift as a sensor, not a dashboard.** Photophore's decoy LLM API, canaries, decoy keys and MCP tool-call logging give high-signal evidence against agents that scan or touch what they should not (P1, P4). Research basis: MCPTox 72.8% tool-poisoning success (arXiv:2508.14925), MCP threat modeling (arXiv:2603.22489), Log-To-Leak metadata injection with residual success above 55% (arXiv:2610.36108). Why hard to copy: Wazuh, Security Onion, Malcolm and SELKS are network or host log platforms without a decoy model API. Snyk Agent Scan scans configs but sends analysis to a token-gated API (S20). Tencent AI-Infra-Guard has no authentication and is a point-in-time scanner (P5). A decoy plus signed event contract is a product shape, not a rule pack.

4. **Reachability and code evidence joined across three tools.** ExploitGraph plus PhrourRepograph plus Photophore exposes an open port to a vulnerable package and attaches a code-evidence level, with a trace, without merging databases (P4; D5). Research basis: 92.0% SBOM false positives and 61.9% pruning through call analysis (arXiv:2511.20313); VEX-Bench OSV-Scanner F1 40.5 (D5, arXiv:2609.08040). Why hard to copy: Wazuh and Greenbone match CVEs from inventories and NVT feeds; nuclei matches templates; none ships a local code graph that turns reachability into a per-finding level on a 512 MB hub. Elastic has no equivalent code-graph join in the checked docs.

5. **Small-site local AI exposure measurement and history.** The scanner records exposure, auth loss, version and model drift over time without packet capture or a mirror port (P1, P4). Research basis: Ollama in the Wild, 152,137 exposed IPs, 26.4% single-day, 0.43% to 2.90% upgrade rate (arXiv:2609.07115). Why hard to copy: Security Onion and Malcolm need a mirror port or agent infrastructure; their AI exposure is a rule feed or paid feature. Wazuh can add an AI decoder rule pack, but it will still be a manager, indexer and dashboard stack; a 41 MB hub in a 512 MB LXC is a different deployment shape (P1, P5).

6. **Scope and proof ranking for external tools, not a pentest platform.** Photophore never runs active exploitation. It gives owned-local target lists, context and read-only checks, then imports and ranks external tool results, with proof above version matches. Research basis: AutoPenBench 21% autonomous vs 64% assisted (arXiv:2410.03225); CVE-Bench up to 13% (arXiv:2503.17332); PentestGPT context limits (arXiv:2308.06782); the DR-013 market note that autonomous pentest floors are around $3,000 to $3,500 and XBOW and Cobalt compete on autonomous breadth (D1, `phrourios/services/2026-12-01-advanced-pentest-methodology/` in the deep-research base; D3 lists D-057 and D-059). Why hard to copy: autonomous vendors optimize for exploit success and cloud scale, while a local hub optimizes for scope, evidence, ranking and offline operation. A big platform could import ZAP or nuclei output, but it cannot easily adopt local-only owned-asset target lists, signed scope records and no cloud dependency without changing its product shape and liability posture.

## 7. Ordered recommendations for the Live-map phases

Phases follow the Live-map: Phase A v0.2 "evidence and pulse" (January to March 2027), Phase B v0.3 "assistant" (April to June 2027), Phase C v0.4 "assist" (July to September 2027), Phase D v1.0 "drive" (October to December 2027). Sizes are **ESTIMATE** person-days for one person part-time with agent sessions. Nothing here moves v0.1 or the soak.

### Phase A, v0.2 (evidence and pulse)

| # | Recommendation | Why now | Size |
|---|---|---|---|
| A1 | Scope, signed scope record, deny rules, rate limits and ledger core for owned-local target lists and passive checks. Extend `[scope]` to local apps and endpoints, add the export file contract and tests, add `scan_ledger` fields and `egress` ledger entries. | Every assist feature depends on the gate; it closes the "only targets the user owns" and local-only promises in code. | 4 to 6 days |
| A2 | OCSF, CycloneDX and ATT&CK export pack. `app/export/ocsf.py`, `cyclonedx.py`, ATT&CK field in findings and SARIF. Test with a Wazuh or Splunk import sample. | ROADMAP Phase 1 asks for OCSF export; official formats make findings usable outside the hub. | 8 to 12 days |
| A3 | Passive local web attack-surface checks as scanner check files with fixtures. | Adds value with no new scanner engine and no active traffic. | 5 to 8 days |
| A4 | Alert outbox contract for the alert agent. Add a channel-agnostic `alert_deliveries` table, signed payload, secret references under the KEK, per-channel rate limit and retry. Delivery adapters are the other agent's work. | Keeps "another agent builds delivery" clean; the hub owns evidence, secrets and audit. Compare against competitor channel lists above. | 2 to 3 days |
| A5 | MalCap bridge step 1 and TelemetryTrust contract. Ship the sample `ext` connector and fixture; publish the canary event contract and a synthetic TelemetryTrust fixture. | Small seams that connect the two closest products without hub code. | 3 to 5 days |
| A6 | SEF in DSSE envelopes and signed export verification. | ROADMAP Phase 2 already plans SEF verification; signed exports are needed before external evidence is trusted. | 3 to 5 days |

### Phase B, v0.3 (assistant)

| # | Recommendation | Why now | Size |
|---|---|---|---|
| B1 | Read-only MCP security audit. Tool metadata checks, destructive capability tags, auth, schema diff approval, local-only, no `tools/call`. | Extends the built MCP inventory and matches the MCPTox and MCP threat-model results. | 6 to 9 days |
| B2 | Read-only local AI endpoint safety report, mapped to OWASP LLM Top 10 2026 and ATLAS v2026.11, with `not_checked` items. | Uses the scanner and assistant foundations without running active probes from the hub. | 4 to 6 days |
| B3 | Agent config and skill inventory, local only. | Closes the agent supply-chain surface that Snyk Agent Scan shows; no content upload. | 5 to 8 days |
| B4 | Strix optional feature: owned-local target-list export, read-only run-folder import and `observer` MCP profile. No Strix dependency, no cloud, no remote targets. | Gives the operator's local Strix run a scope and a ranking seam without making Photophore a pentest platform. | 6 to 9 days |
| B5 | STIX 2.1 bundle export and OpenVEX export. | ROADMAP Phase 3 lists STIX; VEX plus reachability is a differentiator. | 5 to 8 days |
| B6 | Sigma compiler and fixtures with rule attribution. | Needed for the detection content pipeline in Live-map Track 1 and credits the DRL author duty. | 6 to 10 days |

### Phase C, v0.4 (assist)

| # | Recommendation | Why now | Size |
|---|---|---|---|
| C1 | Generic external tool result import: read-only SARIF 2.1.0 and JSON from local ZAP, nuclei, garak and PyRIT runs, joined to asset ids. No tool runs in the hub. | Operators already run these tools; importing results makes them useful without adding an active engine. | 5 to 8 days |
| C2 | Imported finding flow into cases and the timeline, with source hashes, scope record and limits. | Cases exist from Phase A; external results must become evidence, not console output. | 4 to 6 days |
| C3 | MalCap event bridge design and sample connector for the later `endpoint` sensor kind; quarantine action only through the action catalog and approval. | MalCap must have its event stream first; design can start now so the seam exists at v0.4. | 4 to 6 days |
| C4 | CSAF 2.0 export and local advisory notices; DetectionForge fixture validation tie-in. | Completes the advisory format set and tests rule quality. | 5 to 7 days |
| C5 | Publish the injection residual for the assistant and import provenance tests. | Live-map Phase C promises the first published injection residual; imported results and assistant flows must feed that suite. | 4 to 6 days |

### Phase D, v1.0 (drive)

| # | Recommendation | Why now | Size |
|---|---|---|---|
| D1 | Complete local attack-surface assist and import packs, offline rule packs signed from LMS or SLH-DSA root, and a published evaluation set. | Consolidates the assist promise and the offline appliance promise at v1.0. | 8 to 12 days |
| D2 | MalCap endpoint sensor kind and cross-source timeline. Insert the `endpoint` kind and endpoint events after MalCap has a stream; hub correlates with gateway, AI and decoy. | MalCap is the EDR/MDR agent for the hub later. Keep code separate. | 8 to 12 days |
| D3 | TAXII 2.1 read-only server and fleet-wide indicator views. | Shares indicators with local tools while keeping auth local and audited. | 4 to 6 days |
| D4 | Fleet-level scope and target-list policy, with per-site hub support. | Matches the Live-map fleet and per-site hub direction; every external tool run still needs site scope and owned-asset records. | 5 to 8 days |
| D5 | Documentation and UX pass: "contain and preserve", local-only, assist not pentest, limits on every check and import page. | Prevents overclaiming and keeps operator promises visible. | 3 to 5 days |

Total ESTIMATE for v0.2 to v1.0: about 130 to 170 person-days, spread over four phases. The assist and import path is about 40 to 55 days; the Strix optional feature is about 10 to 16 days; the standards export path is about 35 to 55 days; the MalCap and stack seams are about 25 to 40 days.

## 8. What could not be verified

- **Competitor standards support:** OCSF, Sigma, STIX and ECS support was not checked for Security Onion, Malcolm, SELKS, CrowdSec, Firewalla, UniFi CyberSecure, Wazuh beyond WCS/Sigma/ATT&CK, Greenbone, ZAP, Elastic Security, LimaCharlie, Huntress, Snyk Agent Scan and PyRIT, except where the table says checked.
- **Wazuh channel list:** the external API page did not render its body; the Slack, PagerDuty, Shuffle, Maltiverse, VirusTotal and `custom-*` list comes from an indexed snippet and is partly checked.
- **SELKS legacy status:** the "enhancement stopped on 2025-01-01" claim comes from a secondary page, not from a Stamus primary page in this pass.
- **LimaCharlie outputs and standards:** output types and OCSF or Sigma support come from search snippets and the docs README, not from the full output pages.
- **Huntress pricing:** no vendor-published per-endpoint price was read; D1 records a 50-agent minimum confirmed earlier on `huntress.com/pricing/edr`. Third-party price figures were not treated as facts.
- **UniFi CyberSecure price and external alert channels:** the subscription and feature set are confirmed from help pages; pricing and external alert integrations were not checked.
- **Greenbone alert channels and feed licence:** notification methods come from secondary Greenbone and forum search results; the Community Feed AGPLv3 statement is from a Greenbone page in a search result, not a full scrape.
- **Lure and LureLab licence:** README snippets did not show the licence text and the LICENSE files were not read in this pass.
- **nightly-desk:** no README was found at the repo root; its role is inferred from the directory contents and is marked not checked.
- **Specific effect sizes from the Live-map:** details such as Prompt Guard 2 AUROC 0.43 to 0.59, SecAlign-70B 88.2% unauthorized actions, 96.7% red-team success, BlueSTAR 3.8% precision and $37M annual cost were not re-derived from the papers in this pass. This note cites the abstracts read on 2026-12-15 and labels Live-map-only figures as such in the Live-map, not as newly verified here.
- **arXiv 2605.17634, 2610.36108, 2609.11852, 2511.20313, 2609.08040, 2609.07115, 2508.14925, 2503.17332, 2410.03225, 2308.06782, 2503.00061, 2406.13352, 2503.18813, 2506.08837 and 2603.22489:** abstracts were read from arXiv on 2026-12-15; full PDFs and tables were not read, so numbers quoted are abstract-level unless a deep-research file recorded them (D5 for VEX-Bench, `research/2026-12-12-market-scan.md` for Ollama).
- **Strix facts:** docs pages carry no last-updated date; each fact gives the page URL and the 2026-12-15 read date. Source files come from `usestrix/strix` at `main` commit `394a652971850271bb838fd6e3976199bc7415ef` (commit date 2026-12-14 19:06 UTC) and may change later. The exact CLI flag for setting a run name was not found in the `usage/cli.md` excerpt; run-name and run-directory mechanics are confirmed in source. A structured OWASP class field in Strix findings is not verified; the README claims OWASP classification, but no such field exists in the finding schema or SARIF properties. Strix on local models depends on inference-server tool-call configuration; the docs warn that small models fail, and no local Strix run was made in this pass.
- **Strix to Photophore MCP profile:** only the `observer` profile is in scope for this feature; it is a Live-map design item and is not in `app/mcp.py` yet. The stdio server currently depends on file permissions.
- **Photophore code facts:** read on this worktree branch, not on `main`; this branch is based on current master but release tags may differ.
- **No scanners were run** against any host in this work, no Strix run was executed, and no repository other than this worktree was edited.

## Sources

Repository and local notes:

- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/README.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/ROADMAP.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/WHY.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/PLATFORM.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/SARIF.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/MCP.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/docs/integrations/index.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/sdk/README.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/sensors/scanner/README.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/app/alerts.py`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/app/findings.py`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/app/sarif.py`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/app/platform_store.py`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/app/integrations/`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/research/2026-12-12-market-scan.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/research/2026-12-12-architecture.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/research/2026-12-12-malcap-tiein.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/research/2026-12-12-product-ecosystem-plan.md`
- `/home/tcrypt/Work/phrourios/security/Photophore-wt/research/research/2026-12-14-fleet-architecture.md`
- `/home/tcrypt/.hadal/uploads/509074/mxosi5w3-3853a4ce-Live-map.md`

Deep-research base:

- `/home/tcrypt/Work/deep-research/INDEX.md`
- `/home/tcrypt/Work/deep-research/KEY-FACTS.md`
- `/home/tcrypt/Work/deep-research/decisions.md`
- `/home/tcrypt/Work/deep-research/general/2026-12-02-agentic-pentest-platforms/2026-12-02-agentic-pentest-platforms.md`
- `/home/tcrypt/Work/deep-research/general/2026-12-02-agentic-pentest-platforms/README.md`
- `/home/tcrypt/Work/deep-research/general/2026-12-14-ai-cyber-claims/findings.md`
- `/home/tcrypt/Work/deep-research/general/2026-12-14-ai-cyber-claims/review.md`
- `/home/tcrypt/Work/deep-research/phrourios/graph-stack/README.md`
- `/home/tcrypt/Work/deep-research/malcap/README.md`
- `/home/tcrypt/Work/deep-research/malcap/2026-12-08-licence-and-open-core/report.md`
- `/home/tcrypt/Work/deep-research/general/2026-12-01-tech-blueprint/review.md`

Web pages and papers read on 2026-12-15:

- Security Onion license and notifications docs: `https://docs.securityonion.net/en/3/main/license/`, `https://docs.securityonion.net/en/3/main/notifications/`
- Wazuh README and docs: `https://github.com/wazuh/wazuh`, `https://documentation.wazuh.com/current/user-manual/manager/alert-management.html`
- Malcolm README: `https://github.com/cisagov/Malcolm`
- SELKS vendor archive: `https://www.stamus-networks.com/selks-archive`
- CrowdSec LICENSE and notification docs: `https://github.com/crowdsecurity/crowdsec`, `https://docs.crowdsec.net/docs/local_api/notification_plugins/intro`
- Firewalla MSP integrations and notifications: `https://help.firewalla.com/hc/en-us/articles/4416385766803-Integrations-for-Firewalla-MSP`, `https://help.firewalla.com/hc/en-us/articles/49464305390611-Firewalla-MSP-Notifications`
- UniFi CyberSecure help pages: `https://help.ui.com/hc/en-us/articles/30426718447639-UniFi-CyberSecure`, `https://help.ui.com/hc/en-us/articles/25930305913751-UniFi-CyberSecure-Enhanced-by-Proofpoint-and-Cloudflare`
- Greenbone OpenVAS scanner README: `https://github.com/greenbone/openvas-scanner`
- Nuclei README: `https://github.com/projectdiscovery/nuclei`
- OWASP ZAP README: `https://github.com/zaproxy/zaproxy`
- Netdata README: `https://github.com/netdata/netdata`
- Elastic connectors and license docs: `https://www.elastic.co/docs/reference/kibana/connectors-kibana`, `https://www.elastic.co/docs/deploy-manage/license/manage-your-license-in-self-managed-cluster`
- LimaCharlie documentation README and pricing: `https://github.com/refractionPOINT/documentation`, `https://limacharlie.io/pricing`
- Huntress support pages and integrations page: `https://support.huntress.io/hc/en-us/articles/51679111552147-How-to-use-Webhooks-Integration`, `https://support.huntress.io/hc/en-us/articles/4404005082387-Huntress-Email-Integration`, `https://www.huntress.com/platform/integrations`
- garak README: `https://github.com/NVIDIA/garak`
- promptfoo README and red-team guide: `https://github.com/promptfoo/promptfoo`, `https://www.promptfoo.dev/docs/red-team/`
- PyRIT README: `https://github.com/microsoft/PyRIT`
- Snyk Agent Scan README and LICENSE: `https://github.com/snyk/agent-scan`
- arXiv abstracts: `https://arxiv.org/abs/2503.18813`, `https://arxiv.org/abs/2506.08837`, `https://arxiv.org/abs/2605.17634`, `https://arxiv.org/abs/2610.36108`, `https://arxiv.org/abs/2503.00061`, `https://arxiv.org/abs/2406.13352`, `https://arxiv.org/abs/2609.11852`, `https://arxiv.org/abs/2609.07115`, `https://arxiv.org/abs/2511.20313`, `https://arxiv.org/abs/2609.08040`, `https://arxiv.org/abs/2508.14925`, `https://arxiv.org/abs/2603.22489`, `https://arxiv.org/abs/2503.17332`, `https://arxiv.org/abs/2410.03225`, `https://arxiv.org/abs/2308.06782`
- Strix documentation and source read 2026-12-15: `https://github.com/usestrix/strix` (README), `https://docs.strix.ai/usage/cli.md`, `https://docs.strix.ai/usage/viewer`, `https://docs.strix.ai/integrations/mcp`, `https://docs.strix.ai/llm-providers/local.md`, `https://docs.strix.ai/advanced/configuration.md`; source files at commit `394a652971850271bb838fd6e3976199bc7415ef`: `strix/core/paths.py`, `strix/report/state.py`, `strix/report/writer.py`, `strix/report/coverage.py`, `strix/report/sarif.py`, `strix/interface/main.py`, `strix/interface/viewer/cli.py`; commit metadata `https://api.github.com/repos/usestrix/strix/commits/main`; ExploitGraph source `src/exploitgraph/assess.py` and `src/exploitgraph/report.py` read 2026-12-15.
