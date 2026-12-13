# Photophore product and ecosystem plan

Status: proposal, 2026-12-12. Not a release commitment.

This note sets the next product shape after the connector manifest. It covers
the telemetry catcher, first-class sensors, the native scanner and check packs,
the expert domain area, and production deployment. It also says what not to
build.

## Decision

Photophore is the local operations platform of the Phrourios stack. It is the
larger sibling of Security Onion for networks that cannot supply a mirror port,
a server room or a cloud account. The core must work with no third-party
security product, no cloud account and no telemetry.

The product is not only an AI exposure scanner. It is the hub that ties local
network, endpoint, deception and evidence products into one console. Each
supporting product keeps its own repository and contract.

Photophore and MalCap are the two open-source flagships. MalCap is the
endpoint EDR/MDR product. Photophore is the local operations hub. They share
contracts and evidence, not a mandatory cloud. The ecosystem compounds
through local evidence and explicit, consent-based sharing. It does not use
background telemetry. A shared artifact must have a named purpose, a scope
and a removal path.

The product has four layers:

1. Core hub and ingest, with signed events, findings and an evidence ledger.
2. First-class sensors shipped by Photophore: scanner, host, honeypot,
   gateway telemetry and DNS and web statistics.
3. Official extensions in separate Photophore repositories: large device
   tie-ins, check packs and deployment packages.
4. Community connectors through the versioned SDK. They are optional and
   never imported into the hub process.

Repograph and ExploitGraph stay first-class in-process integrations with their
current file and subprocess contracts. Nothing in this plan removes them or
makes them required.

## In-house stack

The ecosystem starts with the Phrourios Security repositories, not with
external vendors. Each tie-in uses a file, CLI or SEF contract. Photophore does
not import their code, and an absent repository is reported as unavailable.

| Repository | Current state | Photophore tie-in | Timing |
|---|---|---|---|
| PhrourRepograph / CyberGraph | v0.3 working graph | Observed inventory and reach document; already integrated | Built |
| ExploitGraph | v0.1 working assessor | Offline OSV and reachability; already integrated | Built |
| TelemetryTrust | v0.1 scaffold, no production collector | Canary events and pipeline integrity report for local telemetry | Design now, integrate after the collector exists |
| DetectionForge | v0.1 scaffold with a rule subset | Validate Photophore detection rules against positive and negative fixtures | Later |
| FirmwareSentinel | v0.1 scaffold | Firmware lineage for UniFi, OPNsense and other gateway releases | Later |
| HardwareTrust | v0.1 read-only scaffold | Secure Boot, TPM and platform-key evidence from the host sensor | Later |
| Continuity Fabric | v0.1 scaffold | Offline authority and signed ledger reconciliation | Later |
| CipherBench | v0.1 scaffold | TLS and crypto configuration verification for gateways and web paths | Later |
| PatchScope | v0.1 scaffold | Binary change intelligence for firmware and updates | Later |
| ProtocolForge | v0.1 scaffold | Protocol evidence for device adapters | Later |
| MissionLoom | v0.1 scaffold | Scenario and mission-effect measurement for the benchmark | Later |
| PNTGuard | v0.1 scaffold | Time-source trust for telemetry timestamps | Later |
| Lure / LureLab | Working sensor and test range | Deception scenarios and isolation tests, not a second honeypot | Research |
| MalCap | Phase 1 scanner; no real-time protection yet | Endpoint detections, scan verdicts and quarantine events feed the hub as signed events; the combined stack is the local EDR/MDR story | Design contract now, integrate after MalCap has an event stream |
| MemoryScope, Basanite, BuriedVia, SkewBench | Research scaffolds | Not product dependencies | Out of scope |

TelemetryTrust is the first tie-in for the telemetry lane. Its job is exactly
the question the new sensor raises: did the event arrive intact, once, in
order and attributed to the right device? Photophore should publish the
event envelope and a canary contract, then consume a TelemetryTrust SEF report.
It must not copy TelemetryTrust logic into the hub. TelemetryTrust has no
production collector yet, so the first step is a contract and a synthetic
fixture, not a dependency.

MalCap is the endpoint half of the platform, not a Photophore sensor. It stays
in its own repository and domain. The tie-in is an event contract: MalCap
emits scan verdicts, detections and quarantine actions; Photophore stores
them under an endpoint sensor row, correlates them with gateway and AI events,
and shows one timeline. Do not move MalCap code into Photophore and do not
make Photophore depend on MalCap for core operation. The first version is a
file or SDK bridge, because MalCap is still a Phase 1 scanner.

## What is already true

- The hub, ingest, scanner, host sensor, honeypot, findings, ledger and the
  two integrations are built and tested. The suite is 760 tests on the
  monitor branch and `scripts/smoke.py` finds six of six seeded exposures.
- The connector manifest and offline verifier merged on 2026-12-12. The SDK
  is installable as `photophore-sdk` 0.2.0. Existing event kinds and signing
  are unchanged.
- The hub still does not install or import third-party code. That boundary is
  a product rule, not a temporary choice.
- The telemetry schema, rollup store and UniFi sensor merged on 2026-12-12,
  with offline fixtures. The OPNsense and dnswatch adapters and the telemetry
  page are not.
- External monitor bridges were added on 2026-12-12: a read-only Prometheus
  target-health bridge and a Wazuh Integrator bridge. Both are first-class
  `ext` sensors with tests and no inbound port. No live Wazuh exists in this
  lab, so that bridge has fixture tests only.
- The native scanner slice merged on 2026-12-12 behind `scan.native = true`.
  It uses no nmap and no raw sockets. Advisory matching and credentialed Linux
  checks are not done.
- The Docker image is public as `docker.io/ttindall/photophore:0.1.0` and
  `:latest`, multi-arch, with SBOM and provenance. Cosign signing and the
  backup and restore drills are pending. Synology and TrueNAS packages do
  not exist yet.

## Market read

The enterprise AI security market consolidated in 2026. Protect AI is now
Palo Alto Prisma AIRS, Prompt Security is SentinelOne, CalypsoAI is F5, and
Check Point announced Lakera. Those products target enterprise budgets and
cloud control planes. They do not fit a 512 MB household box or an air-gapped
site.

The closest free rival is Tencent AI-Infra-Guard. It is Apache-2.0, has AI and
MCP scanning, and its own README says it lacks authentication. It is a
point-in-time red-team tool, not a continuous operations console with signed
events, a host sensor, a decoy and a ledger.

Wazuh is the default free self-hosted security platform for a homelab, but it
has no AI service state, MCP inventory or decoy LLM, and its full stack is
heavier than the target. Security Onion is the reference open NSM platform.
It needs a mirror port, 24 to 32 GB RAM, x86 and an Elastic licence, and it
puts MCP and agent features in Pro.

garak and promptfoo test prompts and models. They do not inventory a network,
hash MCP tools, watch agent configuration or run decoys.

The exposure problem is measured. An IMC 2026 study counted 152,137 exposed
Ollama IPs over 365 days and only 0.43 to 2.90 percent of vulnerable hosts
upgrading. Censys counted 12,520 reachable MCP services on 2026-04-28.

The open gap is not another scanner. It is local evidence, first-class sensors
for the gear people already own, and a connector contract that a third party
can verify offline.

## Layer design

| Layer | Examples | Runs where | Trust boundary |
|---|---|---|---|
| First-class sensors | scanner, host, honeypot, gateway, DNS and web stats | Each sensor host, own user | Push signed events only; no hub credentials |
| Official extensions | UniFi adapter, OPNsense adapter, check packs, Synology and TrueNAS packaging | Separate Photophore repo or package | Manifest, signed release, conformance |
| Direct integrations | Repograph, ExploitGraph | Hub process or fixed subprocess | File and subprocess contract; first party |
| Community connectors | small tool bridges, custom checks that produce findings | Operator host, own user | `ext` sensor, HMAC, kind gate, manifest |
| Expert area | LAIOS reference, compatibility matrix, benchmark, evidence library | Website and docs | Dated evidence, no unmeasured claims |

The default install needs only the core and the sensors the operator chooses.
No extension may be required for the core.

## Telemetry lane

Goal: catch network and web telemetry from existing gear without a packet
mirror and without TLS interception.

### First-class sensors

Three native, out-of-process sensors ship in this repository. They run under
their own user, hold their own device credentials, and push signed rollups to
the existing ingest app. The hub never holds a UniFi or OPNsense credential.

- `unifi`: local Network API with a read-only local key. Devices, clients,
  WAN health, top destinations and threats. Optional IPFIX and syslog CEF
  listeners, off by default. The cloud Site Manager API is not the default.
- `opnsense`: read-only API key and secret. Interface and system health,
  Unbound DNS report, IDS alerts, optional IPFIX v9 and syslog. No write
  privilege is needed.
- `dnswatch`: DNS filter statistics from OPNsense Unbound first, with Pi-hole
  v6 and AdGuard Home as optional source profiles. It reads aggregates, not a
  raw query log.

A pure in-hub aggregator folds stored rollups into views. It makes no network
calls and holds no credentials. It is the only telemetry code that runs in
the hub process.

### Event data

The existing envelope is frozen. All new fields live inside `data`. The first
kinds are:

- `net.flow.rollup` for client, destination, bytes and ports per window.
- `net.dns.rollup` for domain, client, blocked state and blocklist.
- `web.category.rollup` for category and action counts.
- `net.health` for WAN latency, loss and uptime.
- `net.device` and `net.client` for change-driven inventory.
- `net.alert` for a source device alert.
- `ai.egress` for local AI traffic to an external endpoint.

Every record carries a schema id, a time window, bounded dimensions and a
provenance block. Top-N per client per hour plus one `other` bucket caps
cardinality. The raw hostname, SSID or alert text, if needed, goes in a capped
`raw_*` field and is escaped on every page.

Adding a kind is additive and needs an entry in the hub kind gate, the SDK
contract, the docs and a test. A breaking change to a kind gets a new schema
id or a new kind. No existing kind changes.

### Storage

SQLite remains the hot store. Add one `net_rollups` table with a unique key on
window, kind and dimension. Keep discrete events in the existing table.
Retention is 180 days for events, 90 days for network and DNS rollups, and a
500 MB free-space guard stops rollups first. The target budget is 100 to 400 MB
for 90 days at 10 clients; it is an estimate until measured. If it fails, cut
retention or dimensions, not add a database.

### Dashboard

One admin page answers six questions:

1. Which clients and devices generated the most traffic?
2. Which destinations and categories were blocked or allowed?
3. Is the gateway healthy, and what changed since yesterday?
4. Which local AI services are talking to the internet?
5. What is new since the last baseline?
6. Which telemetry source is stale or missing?

The changed view is the default tab, because that is the product identity.

### TelemetryTrust

TelemetryTrust answers whether the event arrived intact, once, in order and
attributed to the right device. The first step is a canary contract: a sensor
emits known canary events, and TelemetryTrust compares emitted and consumed
sets. Photophore consumes a TelemetryTrust SEF report as an optional evidence
artifact. The hub does not copy the comparison logic. TelemetryTrust has no
production collector yet, so this starts as a synthetic fixture.

## Native scanner and custom tools

The scanner stays first-class and self-contained. It already uses scoped
NMAP. The next step is not a Nessus clone. It is a native engine with a small,
testable set of checks and a data-only extension path.

### Native path

The current scanner uses scoped NMAP. That is acceptable for a self-hosted
user who installs NMAP, but it is not acceptable for a packaged appliance or a
NAS app: the Nmap Public Source License restricts redistribution inside
commercial software and hardware products. The production path is a native
engine. NMAP stays an optional, user-installed advanced mode in a tie-in
repository.

- Native discovery and TCP connect scan, with the current scope and deny
  rules. No raw-socket requirement.
- Service probes for the protocols Photophore already understands, with TLS
  certificate, HTTP header and AI-service checks.
- A check pack format with an id, version, licence, required privileges,
  evidence fields, severity and a release hash.
- Read-only credentialed checks for Linux over SSH, limited to approved
  commands. No shell interpolation and no arbitrary command from a pack.
- Version to advisory matching through the offline OSV path and ExploitGraph
  where present. ExploitGraph remains optional.
- A confidence field and a suppression expiry. Two independent signals are
  needed before a version finding can be high severity.

### What "Nessus-like" means here

It means discovery, service inventory, version and advisory matching, a
credentialed configuration check path, evidence and a fix for each finding.
It does not mean plugin-feed parity, ACAS compatibility, STIG certification or
a claim of Tenable equivalence. Those require licences, feeds and a support
organisation that Photophore does not have today. The DISA ACAS requirements
alone include OVAL, XCCDF, SCAP 1.4, CAC PKI, IPv6, passive analysis, agent and
non-agent assessment and offline update sites. That is a programme, not a
feature.

A third-party scanner import is an optional tie-in, not the core path. The
core must work with no external scanner installed. Nessus `.nessus` files,
Greenbone results, Nuclei and osquery can be imported by separate adapters
when those products are already present.

## Rapid exposure watch

The front line is a feed and match pipeline, not a nightly scan. Photophore
watches exploited-vulnerability and advisory feeds, matches them against the
local inventory, and alerts in three states: confirmed, needs investigation,
or not affected. A missing check is never clean.

The first sources are CISA KEV, NVD 2.0 deltas, OSV, GitHub Advisory, CISA
Vulnrichment and FIRST EPSS. The watcher uses conditional requests, hashes,
backoff and the egress ledger. It normalises records, matches packages,
versions, CPEs and fingerprints, and stores the basis for every match.

Emergency scanners such as the Nemesis IIS gist and the PHP2Shell class are
active tools. They do not run automatically and they do not enter the hub.
The hub alerts on a passive match, can offer a signed scoped check pack, and
can import the output of an isolated external run. Each active run needs an
explicit authorization record.

The detailed design, latency budget and first four-week slice are in
`research/2026-12-12-rapid-exposure.md`.

## Self-feeding pipeline

The ecosystem feeds itself local evidence. It does not harvest user data by
default.

- MalCap supplies endpoint inventory, scan verdicts, detections and
  quarantine actions. The first version is opt-in per device and uses the
  signed event contract. It is a Phase 1 scanner today, so do not call the
  combined product a working EDR yet.
- The honeypot supplies attacker attempts, tool calls, canary hits and decoy
  keys. That is the live attack signal: what is being tried now, and which
  local exposure attracts it.
- TelemetryTrust supplies an integrity verdict for the telemetry that feeds
  the matcher.
- Repograph and ExploitGraph supply code, package and reachability evidence
  in their own lanes.

Every hop is signed, scoped and ledgered where it leaves a process. A local
signal can raise confidence or create a needs-investigation finding. It
cannot mark an exposure confirmed without an authorized check or a named
local fact. No component auto-runs an exploit, and no component blocks
silently.

## Expert domain area

Working title: **The LAIOS Reference**. LAIOS means Local AI Operations
Security. It is a descriptive category, not a new standard and not a
trademark claim. A separate brand name can be cleared later if the operator
wants one.

The reference hub has eight topics:

1. Exposure baseline for local runtimes.
2. Gateway and front-end hardening.
3. MCP inventory and tool drift.
4. Agent instruction and skill drift.
5. Model and artifact provenance.
6. Decoy design for agent traffic.
7. Evidence and ledger design.
8. Offline operations.

Three proof assets:

1. A reproducible LAN exposure measurement with method, hardware and scope
   limits.
2. A connector conformance suite and a dated pass/fail matrix for runtimes and
   gateways.
3. A hash-checked SEF evidence library, with negative results included.

Every page needs a date, a tested version or a named limitation. A page
without evidence does not ship.

## Deployment and production support

Production support is a gate, not a label. The first supported target is
Docker. TrueNAS and Synology follow only after the same backup, upgrade and
restore tests pass.

### Docker

The first production target is Docker Hub as `docker.io/ttindall/photophore`.
One image carries the hub and the ingest app; two commands run them. Sensors
remain separate. The first public image `0.1.0` was pushed on 2026-12-12 with
SBOM and provenance attestations. Cosign signing is not done yet.

- Versioned tags plus `latest`, multi-arch linux/amd64 and linux/arm64, SBOM
  and provenance, then a signed image. A version tag never moves.
- Host networking is required: the hub must bind the host loopback and the
  ingest app must see each sensor's real source address. Do not publish an
  ingest port to the internet.
- Health checks, restart policy, a `/data` volume and a documented backup and
  restore. Use SQLite `VACUUM INTO` or the online backup path while WAL is on.
- A schema version table and forward-only migrations. A failed migration
  stops the container; it never serves half a schema.
- Upgrade and rollback test from the previous minor release.
- The operator runs `docker login`; the repository never stores a token.
- Compose remains the reference deployment.

### TrueNAS SCALE

- Start with a custom app based on the pinned Docker image, a host-path
  dataset and a documented UID. Default app UID 568 is acceptable only when
  the dataset is owned by that user.
- Add a chart only after the custom app passes install, reboot, backup,
  restore and upgrade tests.
- The hub currently binds loopback. A NAS portal needs an opt-in private
  bind, Tailscale or an SSH tunnel. A public bind stays refused.

### Synology

- Start with Container Manager and a Compose project. This is the only
  Synology path with a near-term support commitment.
- Build a thin manual SPK for DSM 7 for x86_64 and arm64 only after the
  container path is stable. The SPK installs and starts the pinned container;
  it does not embed a second copy of Photophore.
- App Store listing needs a Synology developer account, signing and review.
  It is a later milestone, not a code task with a fixed date. If Synology
  cannot review or sign the package in the beta window, ship Container Manager
  only and say so.

### Support matrix

| Target | Status before the beta gate |
|---|---|
| Docker Engine and Compose, x86_64 | Beta: image published and pull-tested; cosign signing, backup, restore and upgrade drills pending |
| Docker Engine and Compose, arm64 | Beta: image built and published; arm64 run test pending |
| Proxmox LXC and Debian script | Existing path |
| TrueNAS SCALE custom app | Beta after install, reboot, backup and upgrade tests |
| Synology Container Manager project | Beta after DSM 7.2 x86_64 and one arm64 model |
| Synology SPK sideload | Experimental, after the container path is stable |
| Synology Package Center | Not promised; decide after the beta |
| Kubernetes or Helm | Not supported |
| Windows or macOS host | Not supported; sensors are Linux only |

No target is called supported before the tests pass.

## Ecosystem

The ecosystem is official and self-contained, not a marketplace that depends
on a vendor.

- Official extensions live in Photophore-owned repositories. Each has a
  manifest, a release, a conformance result and a compatibility line.
- A static `extensions/index.json` in the Photophore repository lists approved
  extensions, versions and manifest hashes. There is no registry service at
  run time.
- Community connectors use the SDK. A connector is installed by the operator,
  not by the hub.
- Signatures come after the manifest and conformance kit are stable. Hash
  locks come first. Do not invent a new signing standard.
- Check packs are data, not code. They can add a finding check without
  importing code into the hub.

The first official extension candidates are UniFi, OPNsense, Synology
packaging and TrueNAS packaging. The scanner check pack format stays in the
main repository until a second author exists.

## Sequence

0 to 30 days:

- Merge the connector manifest PR.
- Add the conformance kit and one reference connector.
- Write the LAIOS index, reference architecture and threat model.
- Define the telemetry event schema and the first gateway adapter.

30 to 60 days:

- Ship the gateway sensor MVP for UniFi or OPNsense, whichever has the smaller
  read-only API surface.
- Ship DNS statistics for one local filter.
- Add the stats page and retention controls.
- Add native check packs and a signed lock for the scanner checks.

60 to 120 days:

- Ship the second gateway adapter and the web log adapter.
- Add read-only SSH checks for Linux.
- Publish the compatibility matrix and the first exposure measurement.
- Build the TrueNAS custom app and the Synology container path.
- Start the production beta.

## What not to build

- No packet capture engine, mirror-port requirement or TLS interception.
- No full Nessus, ACAS, SCAP, OVAL, XCCDF or STIG engine, and no
  compatibility claim.
- No bundled NMAP in an appliance, NAS package or commercial image. NMAP is
  an optional user-installed advanced mode in a tie-in repository.
- No SIEM, log lake, Elasticsearch, Kafka or Fleet server.
- No cloud console, hosted service, telemetry or connector marketplace
  service.
- No arbitrary third-party code in the hub process.
- No Synology App Store promise before the manual package passes the beta.
- No second database or microservice before the rollup budget is measured.

## Production gates

- Docker backup, restore, upgrade and rollback pass.
- TrueNAS custom app installs, upgrades and keeps data.
- Synology SPK installs on both architectures and keeps data.
- No severity downgrade; no unledgered outbound call.
- Full test suite and smoke test stay green.
- Scanner seeded set has no false criticals; credentialed checks run only in
  the lab.
- Telemetry storage stays inside the measured budget at the stated retention.
- External security review before a 1.0 production claim.

## Execution agents

Two implementation agents at a time. Both work in separate git worktrees and
branches, so they never share a working tree. The main agent owns contracts,
docs, review and merge order.

| Agent | Branch and worktree | Owns | Does not touch |
|---|---|---|---|
| Telemetry core | `feat/telemetry-mvp` in its own worktree | `net_rollups`, aggregator, `unifi`, `opnsense`, `dnswatch`, telemetry page, `docs/TELEMETRY.md`; proposes the event-kind gate patch to the main agent | scanner, packaging, built-in integrations, shared gate files |
| Scanner and production | `feat/scanner-prod` in its own worktree | native scanner, check packs, Docker image, TrueNAS and Synology files, migration and backup tests | event kinds, telemetry sensors, hub UI outside scanner pages |

The main agent owns `app/platform_store.py`, `sdk/photophore_sdk/contract.py`,
`AGENTS.md`, `CHANGELOG.md`, the PR queue and cross-repo contracts. A subagent
proposes a change to those files; it does not edit them directly. The main
agent adds the Stage 0 event-kind gate and contract constants before the
telemetry agent starts, so both lanes never edit the same tuples. This avoids
the conflict that would otherwise happen when both lanes add event kinds or
change a shared count.

Merge order:

1. Foundation: connector verifier and compatibility notes.
2. Event schema and aggregator from the telemetry agent, with no sensor yet.
3. Scanner native engine and Docker hardening in parallel with the sensor
   work, because they touch different files.
4. Telemetry sensors and dashboard.
5. NAS packaging and beta gates.

The two agents may not change an existing event kind, a settings key, the
SDL signing contract or a built-in integration. Each PR states the tests run,
the backward-compatibility checks and the files left alone.

## Stages

### Stage 0: foundation, now to 2 weeks

- Merge the connector manifest PR. Add the conformance kit and one reference
  connector.
- Add the `app/version.py` compatibility line and a generated compatibility
  matrix test.
- Write `docs/TELEMETRY.md` and the additive event schema, with no sensor yet.
- Add `PRAGMA user_version` and the first forward-only migration, with a
  backup and restore test.
- Publish the AGENTS rule updates for Photophore and the security root.

Gate: existing suite and smoke stay green; the new schema has a test; a
failed migration stops the container.

### Stage 1: telemetry MVP, weeks 2 to 6

- `unifi` and `opnsense` sensors with local read-only APIs, fixtures and one
  live read-only smoke each.
- `dnswatch` with OPNsense Unbound first, Pi-hole and AdGuard profiles after.
- The aggregator, retention, per-device suppression and the six-question
  dashboard.
- A TelemetryTrust canary contract and a synthetic SEF fixture. No dependency
  on a TelemetryTrust collector that does not exist.
- A measured 7-day rollup run on a 10-client test.

Gate: 7 days under 50 MB; all six questions answer; no hub egress; no packet
capture and no TLS interception; existing tests unchanged.

### Stage 1b: rapid exposure watch, weeks 3 to 8

- KEV watcher with conditional requests, a feed hash, backoff and a feed
  health row.
- Normalized advisory and match tables. Match scanner, host and agent
  inventory with the basis shown.
- Tri-state findings and alerts for confirmed and needs-investigation. Never
  report a missing check as clean.
- OSV and EPSS next, then NVD deltas and GitHub Advisory.
- Active checks stay opt-in. External scanners run in the lab and return
  evidence; the hub never executes them.

Gate: a seeded KEV record matches a seeded asset in under one minute; every
alert names the feed date and the local evidence; latency p50 and p95 are
published.

### Stage 2: native scanner and Docker production, weeks 6 to 12

- Native discovery, connect scan, service, TLS and HTTP checks, offline OSV
  matching, confidence and suppression.
- Data-only check packs with hashes and provenance.
- Signed multi-arch image, SBOM, health checks, resource limits, backup and
  restore drill, upgrade and rollback.
- An optional NMAP expert mode in a tie-in repository, never in the image.

Gate: 50-host reference scan under 10 minutes; no false critical on the
seeded set; no bundled NMAP; restore and rollback pass.

### Stage 3: NAS and beta, weeks 12 to 20

- TrueNAS custom app YAML, host path, UID note and portal access through
  Tailscale or a tunnel.
- Synology Container Manager project, then a thin SPK for x86_64 and arm64.
- Decide whether the hub needs an opt-in private bind for NAS portals. Refuse
  public addresses.
- Start a beta with a named support matrix and known limits.
- MalCap event contract draft, owned by MalCap, reviewed here. No MalCap code
  in this repository.

Gate: install, reboot, backup, restore and upgrade pass on both NAS targets;
no privileged container; beta support load is measured.

### Stage 4: ecosystem and 1.0, months 5 to 9

- Official extension repositories for UniFi, OPNsense and packaging.
- A static extension index with manifest hashes and conformance results.
- TelemetryTrust, DetectionForge, FirmwareSentinel and other in-house tie-ins,
  each with its own contract and release.
- The LAIOS reference hub, compatibility matrix, benchmark and evidence
  library.
- External security review before a 1.0 production claim.

Gate: two external sites run the beta; evidence is reproducible; every
supported target has a backup, restore and upgrade path; no claim lacks a
measurement or a named limitation.

## Repository changes

- `Photophore/AGENTS.md` is the product contract. It now covers the platform,
  the sensor and extension classes, the in-house stack, telemetry, scanner
  and deployment rules.
- `security/AGENTS.md` has a dated amendment that names Photophore as the hub
  and MalCap as the endpoint product, with a no-code-copy rule.
- MalCap needs its own dated amendment and event contract. That is a separate
  domain task; do not edit MalCap from a Photophore branch.
- TelemetryTrust, DetectionForge and the other tie-ins add their own amendment
  when a contract exists. A scaffold is not a dependency.
- `.wt/` worktrees are local working state, not repository content. Do not
  commit them.

## Open decisions

1. Which telemetry source ships first: UniFi or OPNsense?
2. Is DNS and web protection metadata enough, or does the product need a
   proxy mode? A proxy mode is a new security and privacy product and is not
   in this plan.
3. Does Synology packaging mean a manual SPK for beta, or an App Store
   submission with its review risk?
4. Is the scanner one native engine with check packs, or a thin shell around
   optional external scanners? The first-class path says native engine.
5. Does Photophore stay free and open source with paid support, or is there a
   paid product tier? No pricing decision is made here.

## Sources

The full research notes are in this folder:

- `2026-12-12-market-scan.md`
- `2026-12-12-architecture.md`
- `2026-12-12-telemetry.md`
- `2026-12-12-scanner-deployment.md`

Primary sources for the market claims are listed in the market note with URLs
and access dates. The exposure figures come from the IMC 2026 Ollama study and
Censys. The local deployment claims come from the Security Onion, Wazuh,
UniFi, OPNsense and Synology documentation read for this plan.
