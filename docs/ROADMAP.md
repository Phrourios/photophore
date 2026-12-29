# Roadmap

Status: 2026-12-16. Release 0.2.0, the first production hardening, shipped
2026-12-12. Release 0.3.0 shipped 2026-12-14 (tag `v0.3.0`, commit
`ca517c4`): fleet step 1, the standalone stack, `scripts/migrate.py` and
ExploitGraph 0.3.0 in the image. Fleet step 2 (code nodes) is on `master`
and unreleased; steps 3 to 6 of the fleet plan are not built. Dates are
targets for a small team, not promises. The detailed phase plan and exit criteria are in
[BLUEPRINT.md](BLUEPRINT.md).

## Maturity stage, 2026-12-16

Dated note. From 2026-12-16 Photophore moves
from adding surfaces to maturing the product, closing the Phase 0 gates
and making the status pages match the code. This adds to the plan and
does not rewrite past dates.

**State on 2026-12-16.** Release candidate `v0.4.0rc1` is tagged
(2026-12-15) for the 7-day soak, and `master` is ahead of it. The public
release remains `v0.3.0`. TOTP, recovery codes and scoped API tokens are
merged in `v0.4.0rc1` (`app/migrations/0006_admin_auth.sql`,
`tests/test_admin_auth.py`). At the start of the day the suite collected
1,492 tests and the open Phase 0 gates were TLS default for remote
sensors, signed releases, upgrade and restore evidence from 0.2.x,
hermetic CI, the 7-day soak and the external review. The closeout below
records what changed.

**Order of work for this stage.**

1. Gate board truth and docs honesty: record merged work, remove stale
   status, and tie every count to a dated command. Done for 2026-12-16 in
   `docs/PRODUCTION-READINESS.md`, `docs/index.md` and this roadmap.
2. TLS default for remote ingest. Installers generate and enable the local
   CA and certificate with `scripts/photophore_ca.py`, sensors use
   `https://` with `ca_file`, and a test checks that plain HTTP to a
   non-loopback hub is refused.
3. Upgrade and restore evidence from 0.2.x, 0.3.0 and rc1, plus a recorded
   appliance restore drill.
4. Signed releases: sign the image digest with cosign, sign the tag and
   checksums, then verify the downloaded artifacts.
5. Hermetic CI: the suite passes with no network beyond loopback and no
   writable home directory.
6. The 7-day soak of rc1 finishes and publishes measured RAM, disk, alert
   rate and false-positive numbers.
7. An independent external security review is booked after a clean soak.

**Closeout, 2026-12-16.** Items 1 to 5 are done on the engineering path:

- TLS default: both installers generate the local CA and hub certificate
  through `scripts/photophore_ca.py`, write the TLS environment and
  `PHOTOPHORE_HTTPS=1`, and start TLS 1.3. The ingest app, sensors and SDK
  refuse plain HTTP to a non-loopback address unless explicitly opted out.
  Tests are in `tests/test_tls.py`, `tests/test_sdk.py`,
  `tests/test_appliance_units.py` and `tests/test_packaging.py`.
- Upgrade and restore: `tests/fixtures/schema-v0.2.0.sql` and the 0.2.0 and
  0.3.0 tag tests are in `tests/test_schema_migrations.py`, with a release
  backup, restore and upgrade test for both. The local encrypted restore
  drill restored 2 audit rows with integrity `ok` and schema version 6.
- Signed releases: `scripts/publish-image.sh` signs the pushed image digest
  with cosign by default, and `scripts/release-sign.sh` signs and verifies
  the image digest, `SHA256SUMS` and the annotated tag. Tests are in
  `tests/test_release_signing.py`. Published 0.2.0 and 0.3.0 images stay
  unsigned; signing runs at the v0.4.0 release after the soak.
- Hermetic CI: `ci.yml` runs the suite in a user, mount and network
  namespace with loopback only, a read-only `HOME` and no pytest cache. A
  full local run under the same terms on 2026-12-16: 1509 passed, 4
  skipped, 0 failed, exit 0.
- The suite collects 1,513 tests on 2026-12-16; the gate table and evidence
  are in [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

Remaining Phase 0 work on 2026-12-22: the alert-rate gate (the 7-day soak of
`v0.4.0rc1` passed on that date), the independent external security review booked after a clean soak, signing
the public v0.4.0 image and tag at release, and an LXC appliance restore
drill record.

**Release, 2026-12-23.** `v0.4.0` is public. It was released with the alert-rate
gate open. GitHub Actions builds and signs it. The seeded soak ran on
`v0.4.0rc1`. The next alert preview is due on 2026-12-29 or later, after 14 days
of learning. `v0.4.1` follows on the same date: findings close by themselves, and
the rest wait in a decision queue.

**Scope guard.** No new product surface lands before the gates close. The
endpoint agent, the browser extension, passkeys and OIDC, the add-on
catalog and third-party publishing, new sensors or connectors, and broad
SOC breadth (connector packs, LLM triage copilots, large detector
libraries) wait until after Phase 0. Items already placed in later phases
stay in the roadmap; they are frozen now.

**Wedge kept.** The research-backed separation stays local AI and MCP
exposure truth, decoys and canaries, signed one-way sensors, the egress
ledger and metadata-only evidence, deterministic-first verdicts, and the
41 MB hub. Work that chases a broad AI SOC without adding that layer does
not enter this stage.

## Next stage, 2026-12-21

Dated note. This follows the first review of the hub against its own real data
instead of seeded data, and starts the next stage of local AI security.

**What the review showed.** The hub was judged by a soak where nothing changes.
On a real network the same build raised about 75 production alerts per day,
showed one host where two were exposed, and never closed a fixed host exposure.
The lesson is a rule: a detection is done when it has run on a real event log,
not when its seeded case passes.

**The position.** The product question has five parts: infrastructure,
artifacts, identity, execution and impact. Infrastructure is built. The next
stage is the other four, in this order, each a slice that is useful by itself:

| Step | Question it answers | State | Done when |
|---|---|---|---|
| 1. Caller of a model | What called this model, and what did it displace? | Built for llama-swap (`sensors/ai-activity/`) | It runs on a real model host for 7 days, at least 90% of loads name a caller, and no wrong name is found |
| 2. Model integrity | Is this the model I approved? | Tickets 7 to 10 built (2026-12-29): header readers, model directory walk, `model.artifact`, `model_approvals` and distinct findings. Model page in [MODELS.md](MODELS.md); design in [ai-integrity.md](design/ai-integrity.md) | A changed chat template, adapter, quant and weight file each open their own finding |
| 3. Tool calls | Which tools did an agent use, and was each allowed? | Schema and fixtures only | One view shows a seeded run from model to tool call to network |
| 4. More runtimes | The same answers for Ollama, vLLM and llama.cpp | Not started | Each adapter passes a recorded stream and one real host |
| 5. Export | Can another SIEM read this? | Mapping in the design | OCSF and OTel GenAI output validates against pinned schemas |

Step 2 is before step 3 on purpose. The chat template is code that a model
carries, a changed template changes every agent on the host, and a header read
finds it without a proxy or a change to any client. Tool calls need a proxy in
the path, which more people will refuse to install.

**Order for step 2.** Read GGUF and safetensors headers with strict bounds in
the host sensor. Report the template hash, quant and adapter first: they need a
header read only. Hash whole weight files after that, once per file and at idle
priority, because a 50 GB read is work an owner notices.

**Added on 2026-12-23: AI automations.** The operator put this lane ahead of the
scope guard. It lists what starts by itself and whether it needs a model. Step 1
(hosts), step 2 (git server), the first container slice of step 3, the first
ownership slice of step 6 and the review-due finding are built (2026-12-27 to
2026-12-29). The workstation schedule parsers of step 5 are built (2026-12-29)
with offline fixtures and are not in default collection yet. Design notes for
the rest of step 3 and runtime proof (step 4) are written at
[automation-platforms.md](design/automation-platforms.md) and
[runtime-proof.md](design/runtime-proof.md). Implementation, workstation wiring
(step 5) and the gaps in [ai-automations.md](design/ai-automations.md) remain.
The plan is in that file.

**Candidate, not scheduled: what-if on a case.** Compare actions before you take
one, with the simulation in Watchpost and Photophore read-only. Its first part,
an asset match that survives an address change, is useful by itself. See
[case-what-if.md](design/case-what-if.md).

**What stays out.** No prompt or answer capture, no blocking by default, no
verdict from a language model, and no claim that an unchanged model is a safe
one.

## Planned work, 2026-12-28

Dated review after PRs #118 to #122 (git server, containers, model header
readers, automation ownership). Next slices in priority order. Each is useful
alone and has offline tests; new event kinds still need the operator to lift
the scope guard for that slice.

1. **Ownership review-due finding (step 6 polish).** Built (2026-12-29):
   `automation.review` with code `review-due` opens for overdue rows and closes
   when a review date today or later is set, the owner is cleared or the row is
   gone. Tests are in `tests/test_automation_ownership.py`; docs are in
   `docs/AUTOMATIONS.md`. The decision flow is unchanged.
2. **Model integrity tickets 9 and 10.** Built (2026-12-29): `modelwatch.py`
   walks `model_dirs`, emits `model.artifact`, the hub stores approvals in
   migration 10 and the Models page signs them. Codes `model.changed`,
   `model.template-changed`, `model.quant-changed`, `model.config-changed` and
   `model.adapter-unapproved` open from the approved baseline. Tests in
   `tests/test_model_watch.py` and `tests/test_model_integrity.py`. Tickets 11
   to 14 remain.
3. **Automation platform read (step 3 remainder), design note first.** Design
   note written 2026-12-29:
   [automation-platforms.md](design/automation-platforms.md). It defines the
   bounded n8n SQLite or loopback API read, the field projection that drops
   workflow bodies, node names, credentials and parameters, and the readable
   container bind-mount script read. The offline fixture and code remain.
4. **Runtime proof design note (step 4).** Design note written 2026-12-29:
   [runtime-proof.md](design/runtime-proof.md). It defines `automation.call`
   (needs the operator to lift the event-kind freeze), host socket and process
   evidence, gateway flow join, `not_checked` states and the first-call and
   new-hour findings. No packet capture and no default blocking. Implementation
   remains.
5. **Workstation schedules (step 5).** Parsers built (2026-12-29) in
   `sensors/host/photophore_host/launchd.py` and `taskscheduler.py`, with
   fixtures in `tests/fixtures/workstations/` and tests in
   `tests/test_workstation_schedules.py`. They are not in default collection on
   Linux yet. Remaining: wire them behind macOS and Windows platform detection,
   then run them on those systems.
6. **Phase 0 gates and release.** The 2026-12-29 preview on the hub log
   measured 8.78 alerts/day against 1 or fewer on master `1a35409`, and 7.12
   after the noise fixes in `fix/alert-rate-noise-20261229`. The gate stays
   open. Then book the external review, finish Windows and macOS signing,
   record an LXC restore drill and soak the 0.5.0 build before tagging it.
7. **Later phase work.** Next-stage steps 3 to 5 (tool calls view, Ollama, vLLM
   and llama.cpp adapters, OCSF and OTel GenAI export) and Phase 2 tickets 11
   to 14 (deployed mismatch, signatures, ML-BOM, static checks) stay planned.
   Candidate not scheduled: what-if on a case, starting with an asset match
   that survives an address change (`design/case-what-if.md`).

## Local AI activity origin, 2026-12-16

Dated design note. The operator requested on 2026-12-16 that Photophore
track the origin of local model API calls, model loads and model swaps on
model hosts, including autonomous and scheduled agents and large fleets.

The design is [Local AI activity origin](design/local-ai-activity.md). It is
design only. The Phase 0 scope guard keeps the sensor and event kinds
frozen until the gates close; schema drafts and seeded fixtures can start
now.

The proposed shape:

- an optional first-class sensor `ai-activity` on model hosts, separate from
  the host sensor;
- new first-party kinds `ai.request`, `ai.model_event` and `ai.request.rollup`;
- joins runtime lifecycle events, API request metadata and live kernel
  process and socket evidence with explicit confidence and `not_checked`;
- local hop chains through gateways and consoles, with header claims marked
  self-reported;
- hourly top-N rollups for routine calls and raw events for lifecycle,
  control and exception events;
- findings `swap-during-active`, `unattributed-load`, `origin-new`,
  `schedule-drift` and `origin-conflict`, subject to learning mode.

Phase 1 preparation item 3 (model selection) includes this stream.

## Product direction and phase order, 2026-12-15

Each line below is a decision dated 2026-12-15.

**What Photophore is.** Security monitoring for self-hosted AI (wording
updated 2026-12-22). It is not a general SIEM. It serves home labs and small
teams first, and larger organizations later. The product question
is: can Photophore establish what AI components were present, what was
approved, what actually executed, which identity authorized it, and what
happened afterward? Infrastructure, artifacts, identity, execution, impact.
Full statement in [VISION.md](VISION.md).

**Tiers.** One product, three configurations: basic (everyday user, safe
defaults, plain language), intermediate, and advanced (full integration,
custom features, add-ons, a hardened posture: separation of duties, least
privilege, signed evidence).

**Phase order** (adopted from the critical review; this replaces the
sequence in "Scope and sequence, 2026-12-12" below):

1. Phase 0, production foundations. Gates in
   [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).
2. Phase 1, AI asset and execution inventory. Exit: reconstruct a seeded
   workflow from model selection to tool call, authorization and network
   activity.
3. Phase 2, model integrity and provenance. Exit: a changed artifact, a
   changed chat template, an unapproved adapter and an altered quant each
   raise a distinct finding.
4. Phase 3, agent behavior and campaign correlation, with a measured
   false-positive rate.
5. Phase 4, lightweight network evidence (DNS first-seen, flows,
   process-to-network, beacons, optional Suricata, Sigma) only to enrich AI
   investigations.
6. Phase 5, fleet maturity: signed policy, asymmetric identity,
   revocation, multi-site isolation, delegated admin, the public add-on
   catalog and third-party publishing.

**Decisions, 2026-12-15:**

- Feature freeze after the 2026-12-15 branches until the Phase 0 gates close:
  TOTP, TLS default for remote sensors, signed releases, upgrade and
  restore test, a passed 7-day soak. The endpoint agent and the browser
  extension stay design only until then.
- Release path: run the build on our own hub, tag `v0.4.0rc1`, soak it for
  7 days, and update public claims only after that soak passes.
- Release gate: after learning, a home LAN in production mode averages 1
  or fewer alerts per day that are not never-normal, over the soak.
- Observe and alert by default. Blocking is only in the advanced tier,
  opt-in per policy; add-ons fail open when the hub is down.
- Privacy: never capture prompts, pasted text, file contents or tool
  arguments by default on any tier. An organization admin can enable
  content capture per policy only with a visible notice on the endpoint,
  an audit row per change and a retention limit.
- Repo review entry point: `phrour-repograph review <url>`. It clones into
  a sandboxed temporary directory and never runs repo code (no install, no
  build scripts, no hooks). It calls ExploitGraph if installed and pushes
  to a hub if configured.
- Endpoint agents for macOS, Windows and Linux: one Go codebase, small
  static signed binaries. The hub and sensors stay Python.
- Code signing: Microsoft is validating our organization identity for
  Azure Artifact Signing (2026-12-16); Apple Developer Program enrolment
  (D-U-N-S) is next. Windows and macOS agents ship signed only.
- The hub keeps its internal event schema and exports OCSF and
  OpenTelemetry GenAI. Add-ons use the same names where they fit.
- One site per instance through 2027 H1, no MSP multi-tenant mode. 1.0
  waits for an independent external security review, booked after v0.4
  soaks clean.
- AI usage monitoring add-ons (browser, desktop): independent add-on
  repositories, never part of the core hub install. Compliance decisions
  and defaults are in `docs/design/endpoint-ai-activity.md`.
- Add-on catalog, growing toward a marketplace: two layers (main stack
  first, then add-ons); Phrourios-only publishers at first, then reviewed
  third parties, never unreviewed uploads; signed manifest, signed release
  and pinned hash per version; static signed index on photophore.dev plus
  a read-only page in the hub; free and official add-ons only before 1.0.
  Manifest format and trust rules are Phase 0; public catalog and
  third-party publishing are Phase 5. Design:
  [docs/design/addon-catalog.md](design/addon-catalog.md).
- Vulnerability feeds: opt-in live updates in all three products, off by
  default, bulk mode by default, authoritative sources first (NVD, CVE
  List, CISA KEV; EUVD for EU parity; EPSS as a score only). This is Phase
  0 because stale advisory data causes missed findings. Design:
  [docs/design/vuln-feeds.md](design/vuln-feeds.md); safety page
  [docs/FEED-SAFETY.md](FEED-SAFETY.md).
- An organization that must meet EU or other compliance rules must be able
  to run Photophore with the AI usage monitoring add-on completely absent:
  not installed, not only turned off. The core hub holds no endpoint or
  browser usage collection code. The hub accepts add-on event kinds only
  after an admin enrols an add-on.

**Will not become.** No general EDR, no packet platform, no cloud service,
no AI firewall that blocks every call. Photophore does detection and
correlation for self-hosted AI, fed by other tools. The old "Not doing" list below still
holds; it is the longer form of this line.

**Scope kept.** Photophore stays the LAN hub that teams feed: code nodes
with PhrourRepograph, the security team with ExploitGraph, the SOC with
Strix. The full stack runs on one box or hub plus nodes. Scanner and
honeypot are optional advanced installs. Basic, intermediate and advanced
tiers all use one product.

## Scope and sequence, 2026-12-12

Dated note 2026-12-15: the phase order above (Phase 0 to Phase 5) replaced
the four-step sequence in this section. The scope lines stay.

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

## Graph extensions: three truths, 2026-12-12

An internal review of Photophore, ExploitGraph and PhrourRepograph set one
truth per product. The review is internal and its text is not published.
This section adds to the plan; it does not change the dates above.

| Product | Owns | Question |
|---|---|---|
| Photophore | What is observed | What is running and exposed now, who touched it, what changed? |
| PhrourRepograph | What is declared | What does the code and infrastructure do, and what does a change touch? |
| ExploitGraph | What is assessed | Which known weaknesses can hurt this deployment, through which path, and what first? |

Photophore stays the hub and the only component that sends a packet: the
scanner, the host sensor, the decoys and the console. The other two read
and write files through the contracts in `docs/integrations/`, never each
other's databases. PhrourRepograph freezes its own `observe` probe and reads
the observed inventory instead; ExploitGraph owns advisory refresh.

The joins are where the value is. The pair features on the integrations
page, shipped in release 0.2.0, are the first version of these:

| Join | Gives |
|---|---|
| Photophore + PhrourRepograph | Drift: undeclared ports and services (`asset.unlisted`), declared services not seen |
| Photophore + ExploitGraph | Advisories matched to what runs on live hosts, ranked by observed exposure and decoy contact |
| ExploitGraph + PhrourRepograph | VEX justified by code reach; code paths attached to findings |
| All three | Exposure path from an open port to a vulnerable function, with detection coverage and decoy contact on the same host |

Every output carries a coverage block, so a missing partner shows as a named
limit, never as a silent "not affected".

### Hub work by phase

Phase 0, before v0.1 (2027-01-05). ExploitGraph's own ecosystem and version
range fixes are pulled forward to this date, because v0.1 lists advisory
matching through ExploitGraph and those bugs make it wrong.

- The integration manifest (`app/integrations/manifest.py`) hardcodes
  `Apache-2.0` for both first-party integrations. Read the licence from each
  integration module. *Check:* a test asserts PhrourRepograph reports its
  real licence. *Done 2026-12-14:* each module sets `LICENSE`;
  `tests/test_repograph_declared.py` checks `LicenseRef-Proprietary` and
  `Apache-2.0`.
- Read PhrourRepograph's declared inventory instead of `graph.db`, and turn
  it into port drift (added 2026-12-14). *Check:* with the file present the
  sync never opens `graph.db`, and an undeclared open port raises one
  `asset.unlisted`. *Done 2026-12-14:* rules in
  `docs/integrations/repograph.md`; `graph.db` is the fallback.
- `build_inputs` sends every service as `exposure: internal`, so ExploitGraph
  can never rate a finding high. Fill `exposure` from WAN port-forward data in
  the UniFi and OPNsense sensors. *Check:* a forwarded port yields
  `exposure: internet` and a high ExploitGraph finding. *Done 2026-12-15
  (hub and UniFi sensor):* the `net.portforward` kind, read from the UniFi
  sensor's `exports.port_forwards_file`; `tests/test_exposure_seam.py` runs
  the forwarded-port case against ExploitGraph 0.4.0. OPNsense may send the
  kind, but no OPNsense sensor exists yet.

Dated note 2026-12-12: the security half of Phase 0 shipped in release 0.2.0:
sessions and lockout, response headers, native TLS 1.3, secrets at rest under
a KEK, the tamper-evident audit log, encrypted backups and the pinned supply
chain. The gate status and what is still open are in
[PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

Phase 1, with v0.2 (2027-01 to 2027-03).

- Move `PRODUCT_TO_PACKAGE` (20 entries, distro packages skipped) out of hub
  code into an ExploitGraph data pack with CPE to purl; the hub passes product
  and version strings. ExploitGraph owns the map (operator decision,
  2026-12-12).
  *Check:* the hub no longer holds the table.
  *Done 2026-12-14:* the hub writes `observed-products.json` and calls
  ExploitGraph's `map-products`; the table, the ecosystem map and the version
  cleaner are gone from hub code, and a test asserts it. No CPE yet: that
  comes with a later pack version.
- Code evidence may lower an ExploitGraph finding to `installed-not-reached`
  only when PhrourRepograph reports full coverage for that ecosystem and
  package; it never raises one (operator decision, 2026-12-12). The finding
  page shows which rule applied.
- Store the VEX status and the SSVC outcome on `vuln.match`, beside the
  classification, code evidence level and record hash the pair work adds.
- Export OCSF Vulnerability Finding (class 2002) and Detection Finding for a
  SIEM. *Check:* a Wazuh or Splunk import of the export parses.
- Add `exposure` (the zone) to `photophore.observed-inventory` 1.x.
- Show one timeline from the three history files through a shared
  `phrourios.change-event` envelope, without importing either product's code.

Phase 2, evidence plane (2027-04 to 2027-06).

- Sensor and extension event auth: HMAC-SHA-384 with keys sealed at rest now,
  then hybrid Ed25519 + ML-DSA-65 so the hub holds public keys only. This
  replaces the Ed25519-only proposal in
  [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md): Ed25519 alone is not
  post-quantum, and the near-term risk is key theft, not a quantum attack on
  HMAC.
- Verify signed evidence (SEF records in DSSE envelopes, hybrid Ed25519 +
  ML-DSA-87) on ingest. Verification is mandatory in the hub, optional in the
  two extensions. The extensions ship signing in an optional `[sign]` extra
  (`cryptography>=48`); the appliance requires it (operator decision,
  2026-12-12).
- Hub TLS at the proxy: hybrid X25519MLKEM768 now, ML-KEM-1024 when a CNSA
  2.0 mode is selected.
- An optional signed push for remote extensions: an extension on another
  host registers as an `ext` sensor and pushes outputs through the ingest
  gate. No shared database.

Dated note 2026-12-12: the keys-sealed-at-rest step shipped in release 0.2.0,
as AES-256-GCM wrapping under a KEK (`app/keystore.py`). Sensor keys stay
HMAC-SHA256 wrapped at rest; the hybrid Ed25519 + ML-DSA-65 step is not
planned for them. Hub TLS is native now: release 0.2.0 serves TLS 1.3 with
hybrid X25519MLKEM768 on OpenSSL 3.5 or later, so "at the proxy" is no longer
the only path.

Phase 3, toward v1.0 (2027-07 to 2027-12).

- The exposure-to-function view. *Check:* a seeded scenario (forwarded port,
  vulnerable Go package called from the endpoint, no rule for the technique,
  decoy touched) returns SSVC Act.
- Air-gapped data packs and an offline release bundle signed from an LMS or
  SLH-DSA root; `update_osv` through the egress ledger becomes one way to build
  a pack. *Check:* install and assess on a host with no network; a modified
  pack fails verification.
- STIX 2.1 bundle export for exposure paths.
- Bundle PhrourRepograph in the appliance under a written grant from its
  licence holder (operator decision, 2026-12-12). It stays proprietary while
  Photophore and ExploitGraph are Apache-2.0. Fix the manifest licence field
  (Phase 0) first, so the hub reports the real terms.

## Fleet: hub and nodes, 2026-12-14

The fleet direction dates from 2026-12-14. This section adds to the
plan; it does not change the dates above. What is built is
in [FLEET.md](FLEET.md).

Dated note 2026-12-14 (later the same day): steps 1 and 2 are built. Step 1
(node identity: join tokens, approval, heartbeats, the Fleet page) shipped
in release 0.3.0. Step 2 (code nodes: `POST /ingest/v1/artifact`,
`photophore_sdk node push`, `deploy/code-node/`) is on `master` and
unreleased; it is the Unreleased section of `CHANGELOG.md`. Steps 3 to 6
are not built. The user docs are [FLEET.md](FLEET.md). The "proposal, not
built" line above is the state when this section was written; this note is
the current state.

- Photophore is the hub of a modular fleet, with roles like Security
  Onion's: standalone, hub, code node (PhrourRepograph on each developer
  machine, one graph per codebase), review node (ExploitGraph for the
  security team), sensor node, and later relay and offline import.
- Audience is tiered (operator decision, 2026-12-14). Standalone, all three
  products on one box, stays the home and small-site path and must migrate
  to an LXC or Docker hub with one export and one import. Hub plus nodes is
  the team and organisation path. The "Not doing" list still holds for both:
  the hub adds fleet management and joins, not PCAP, Strelka or sensor grids.
- Nodes enroll with a one-time join token, push signed batches through the
  existing ingest gate and pull only signed policy. Source code never leaves
  a code node.
- The hub web UI gets a fleet page and a basic and an advanced SOC view.
- Order (operator decision, 2026-12-14): fleet work starts after Phase 0
  exits. The first fleet step is node identity (join, approve, heartbeat,
  fleet page). *Check:* a batch from an unapproved node is rejected and one
  from an approved node is accepted.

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
