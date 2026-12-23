# Photophore: agent guide

README.md is the product summary. This file is the working contract for
agents and contributors. The rules above this file in the repository tree
still apply. When a rule here conflicts with the global rules, the global
rule wins.

## What this product is

Security monitoring for self-hosted AI. Photophore finds AI services that answer without a login, records what changes on your network, and keeps the evidence on hardware you own.

It serves networks that have no mirror port, server room or cloud account. It
finds exposed local AI services, records agent and MCP drift, runs decoys, and
gives one console for network, endpoint and evidence products. It observes
and alerts; it does not exploit targets. Use the message set in
`docs/brand/BRAND.md` for every description of the product.

Photophore is the hub. MalCap is a separate open-source project, the endpoint
EDR/MDR product. They share contracts and evidence, never a mandatory cloud.

## Hard rules

- The hub must keep working with no third-party security product installed.
  Repograph and ExploitGraph are first-party and optional. TelemetryTrust,
  DetectionForge, FirmwareSentinel and the other Phrourios projects are
  optional evidence sources, not core dependencies.
- The hub never imports or executes third-party code. External connectors
  run as their own process under their own user and send signed `ext` events.
  First-party integrations run in the hub only when they are part of this
  repository.
- No packet capture, no mirror-port requirement, no TLS interception and no
  proxy that decrypts traffic. Telemetry is metadata and rollups.
- No telemetry, analytics, hosted control plane or mandatory cloud account.
  Every hub outbound call goes through the egress ledger.
- A sensor holds only its own key. Credentials for UniFi, OPNsense, DNS
  filters or other gear live in the sensor's own config, never in the hub.
- Do not bundle NMAP in an appliance, NAS package or commercial image. The
  Nmap Public Source License restricts redistribution. NMAP is an optional,
  user-installed advanced mode in a tie-in repository. The native scanner is
  the production path.
- Do not claim ACAS, Nessus, STIG, SCAP, OVAL, XCCDF or "DoD compliant"
  compatibility. Do not claim production support for a deployment target
  before its gate passes.
- Do not copy code between Phrourios repositories. Meet through files, CLIs,
  SEF records or signed events. MalCap stays in its own domain.
- Every finding and every published measurement carries what was tested, what
  was not tested, and the engine and version that produced it.

## Sensor and extension classes

| Class | Where it runs | Contract | Required |
|---|---|---|---|
| First-class sensor | Own host or container, own user | Signed event push; first-party code in this repository | Core supports it; user chooses it |
| Official extension | Separate Phrourios repository or package | Manifest, release, conformance result | Optional |
| Community connector | Operator host, own user | `connector.json`, HMAC, `ext` kind gate, SDK | Optional |
| Direct integration | Hub process or fixed subprocess | File or CLI contract; first-party code | Optional |

First-class sensors are the default. A tie-in that needs vendor-specific
code can live in an official extension repository, but the core must not
depend on it. Each connector has one job. A connector that needs a new event
kind gets a hub release; it does not get its own runtime in the hub.

The official extension path is:

1. A `connector.json` manifest with id, version, api, execution, events,
   settings schema, permissions and file hashes.
2. `python3 -m photophore_sdk verify connector.json` passes.
3. The extension declares its compatibility range.
4. The release has a hash, a changelog and a tested install path.
5. The hub lists it as installed and healthy, but never imports its code.

Repograph and ExploitGraph stay first-class in-process integrations. Do not
change their file contracts or module behaviour without a migration note and
tests. A future TelemetryTrust, DetectionForge or MalCap bridge is a separate
integration, not a rewrite of these two.

## In-house stack

The default path is the Phrourios projects:

- PhrourRepograph / CyberGraph: code and infrastructure graph. Already
  integrated through the observed inventory and reach file.
- ExploitGraph: advisory reachability. Already integrated through files and a
  fixed subprocess.
- TelemetryTrust: evidence integrity for the telemetry pipeline. First tie-in
  for the telemetry lane; starts with a canary contract and a SEF report.
- DetectionForge: detection rule validation against fixtures.
- FirmwareSentinel, HardwareTrust, Continuity Fabric, CipherBench, PatchScope,
  ProtocolForge, MissionLoom, PNTGuard: optional evidence and check sources.
- Lure and LureLab: deception research and isolation tests.
- MalCap: endpoint EDR/MDR. It emits scan verdicts, detections and quarantine
  events to the hub through a contract. Do not move MalCap code here.

Every tie-in must name its contract and its current maturity. A v0.1
scaffold is not a production dependency. Report it as unavailable when it is
absent.

## Telemetry rules

The telemetry lane adds three first-class sensors: `unifi`, `opnsense` and
`dnswatch`. They push rollups, not raw data. The hub adds one pure aggregator
and a dashboard, not a second product.

- Keep the nine-key event envelope frozen. New fields live inside `data`.
- New kinds need an entry in `app/platform_store.py`, the SDK contract, docs
  and tests. Existing kinds do not change.
- Top-N per client per hour plus one `other` bucket. No per-query DNS rows,
  no per-flow raw storage, no URLs, no TLS SNI, no payloads.
- Retention: 180 days for events, 90 days for network and DNS rollups. The
  disk guard stops rollups first.
- The default UniFi path is the local Network API with a read-only key. The
  cloud Site Manager API is optional and off by default.
- The default OPNsense path is the read-only API and IPFIX v9. No write
  privilege and no IPS control.
- Web protection is DNS metadata. Say in the UI that URLs and TLS contents
  are not collected.

## Scanner rules

The current scanner uses scoped NMAP for a user who installs it. That is not
the packaged production path.

- Build the native engine: connect scan, service and TLS probes, HTTP
  security headers, offline OSV matching and confidence.
- Custom checks are data-only packs with id, version, licence, source date,
  SHA-256, a fixed read-only probe grammar and finding codes. No arbitrary
  code, no shell, no eval.
- Credentialed Linux checks over SSH use a dedicated read-only account and a
  fixed command set. Never store a credential in SQLite or a log. Credential
  failure is reported as failed, not clean.
- Importers for Nessus, Greenbone, Nuclei and osquery belong in a separate
  `photophore-tieins` repository. They are optional.
- Seed the lab with known-answer hosts. A release with a false critical or a
  bundled NMAP does not ship.

## Rapid exposure rules

The rapid exposure lane watches public vulnerability feeds and matches them
against the local inventory. It is not a licence to run exploit scanners.

- Feed fetches go through `app/egress.py` and the ledger. Cache the result,
  store its hash and show the fetch age.
- Normalise feed records before use. A malformed or oversized record is
  rejected; the last good snapshot stays.
- Findings are tri-state: confirmed, needs investigation, not affected. A
  check that did not run is never reported as clean.
- Emergency scanners such as the Nemesis IIS gist or the PHP2Shell class are
  active tools. They never run automatically, never run in the hub, and never
  run without a per-target authorization record and a scope check.
- External scanner output is evidence imported from an isolated run. The hub
  does not execute the scanner.
- MalCap and the honeypot are local intelligence sources. They push signed
  events under their own sensor rows. Honeypot text is attacker-controlled:
  cap it, escape it and never follow a URL or command from it. A local signal
  can add confidence but cannot mark a CVE confirmed.
- Do not promise to be first. Publish feed freshness and latency instead.

## Deployment rules

The supported order is Docker, TrueNAS SCALE, Synology Container Manager,
then a thin Synology SPK. A Package Center listing is a later milestone and
may be refused; it is not a promise.

- The hub binds loopback. A NAS portal needs Tailscale, an SSH tunnel or an
  opt-in private bind that refuses public addresses.
- Images are multi-arch, digest-pinned, signed and accompanied by an SBOM.
- Migrations use `PRAGMA user_version` and forward-only files. A failed
  migration stops the container.
- Backup and restore, upgrade and rollback are tested before a target is
  called supported.
- The support matrix names the OS, architecture, install method and status.
  No target is "production" before its gate passes.

## How to work

1. Look up the current code and docs. Do not invent a path, port or config
   key. The repositories are the source of truth.
2. Small steps, each checked. Run `python3 -m pytest -q` and
   `python3 scripts/smoke.py` for a change that touches the hub or sensors.
3. Never change event kinds, settings keys, the `ext` signing contract or a
   built-in integration without a compatibility note and tests.
4. Keep the site and docs in sync with measured counts. A test count or
   benchmark is a dated measurement, not a slogan.
5. Append dated decisions to the relevant docs. Do not rewrite history.
6. Work on a feature branch. Open a pull request. Do not push the default
   branch without the operator's explicit approval.
7. Stop any server you start. Do not run a long build in the main session
   when a subagent or a scheduled job can own it.

## Current state, 2026-12-23

- `v0.4.0` is the public release. It adds `scripts/check.py`, the one-file quick
  check. `scripts/sync_check_rules.py` copies the scanner's AI rules into it and
  the file into `web/`; run it after a change to `checks/ai.toml`.
- `v0.4.0rc3` adds grouped findings, a page for each finding and ExploitGraph
  0.4.0 in the image. Finding rules are version 6, the schema is version 7.
- `v0.4.0rc2` holds everything after `v0.4.0rc1`: production-mode alert fixes,
  host findings scoped to one host, `scripts/preview_production.py` and the
  `ai-activity` sensor.
- A detection is done when it has run on a real event log, not when its
  seeded case passes. Run `scripts/preview_production.py` before a release.
- Working notes live in the private research repository, not here. A design
  that a reader needs goes in `docs/design/`.
- Public pages speak to a reader outside the project. Do not name internal
  hosts, tools or sessions, and do not write "today".

## Current state, 2026-12-14

- Hub, ingest, scanner, host sensor, honeypot, findings, ledger and the two
  first-party integrations are built. The suite is 1122 tests (2026-12-14); the smoke test
  finds six of six seeded exposures.
- The 2026-12-13 integration stack merged scanner fixtures with an offline
  verifier, SARIF export, the MCP 2026-07-28 probe with approved pins, the
  agent-watch skill hashing and the ExploitGraph match trace. Its docs are
  `docs/SARIF.md`, `docs/MCP.md`, `docs/sensors/scanner.md` and
  `docs/integrations/exploitgraph.md`.
- External monitor bridges added 2026-12-12: `sensors/prometheus/` reads
  target health and fixed PromQL checks, and `sensors/wazuh/` maps Wazuh
  Integrator alerts to findings. Both are out-of-process `ext` sensors,
  open no port and hold no hub credential beyond their own key. Their docs
  are `docs/sensors/prometheus.md` and `docs/sensors/wazuh.md`.
- Connector manifest and offline verifier merged on 2026-12-12. The SDK is
  0.2.0.
- The telemetry schema, rollup store, UniFi sensor and native scanner slice
  merged on 2026-12-12. OPNsense, dnswatch, the telemetry page and NAS
  packaging are not shipped.
- Release 0.3.0 shipped on 2026-12-14 (tag `v0.3.0`, commit `ca517c4`);
  release 0.2.0 shipped on 2026-12-12 (tag `v0.2.0`). The Docker image is
  public as `docker.io/ttindall/photophore:0.3.0` and `:latest`, multi-arch
  (amd64, arm64), with SBOM and provenance. Fleet step 1 (node enrollment)
  is in 0.3.0; fleet step 2 (code nodes: `POST /ingest/v1/artifact`,
  `photophore_sdk node push`, `deploy/code-node/`) is on `master`,
  Unreleased. Cosign signing and the backup and restore drills are still
  pending.
- The public source repository is `Phrourios/photophore` on GitHub. Forgejo
  remains the source of truth.
- The Proxmox helper, Synology package and TrueNAS app are not supported
  targets yet.
