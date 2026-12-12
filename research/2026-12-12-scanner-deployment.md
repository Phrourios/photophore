# Photophore scanner and deployment architecture, 2026-12-12

Read-only research. No repository files were changed. Web sources were accessed on 2026-12-12. All prototypes are under `/tmp/photophore-research/prototype-deploy/`.

Labels:

- **FACT**: stated by a primary source (vendor documentation, licence file, standard body) at the cited URL.
- **ESTIMATE**: my inference from facts.
- **OPINION**: my judgement.

Constraint from the operator, 2026-12-12 14:36, is applied throughout: Photophore sensors are first class, the core scanner is self contained, no Nessus, ACAS, OpenVAS or other third party scanner is required, integrations live in a separate tie-in repository, Synology and TrueNAS are first-class targets and not dependencies, and no ACAS compatibility claim is made.

## 1. Bottom line

**Recommendation: build a narrow native engine, and integrate only as optional tie-ins. (OPINION)**

The core scanner must stand alone:

1. A native network engine in the existing scanner sensor: host discovery, TCP port scan, service and banner probes, TLS certificate checks, HTTP security-header checks, the existing AI-service checks, and offline version-to-advisory matching.
2. An optional credentialed module for Linux over SSH (read-only package inventory, OS release, listening sockets, patch state), added only after the unauthenticated path is stable.
3. A separate `photophore-tieins` repository with importers and runners: Nessus `.nessus` import, Greenbone GMP import, Nuclei runner, osquery result import. These are optional adapters. The product works, and is tested, without them.

The core does not bundle nmap. The Nmap Public Source License does not allow Nmap to be "used and redistributed within commercial software or hardware products (including appliances, virtual machines, and traditional applications)" without an OEM licence (FACT, https://nmap.org/book/man-legal.html). A NAS app and an appliance image are exactly that case. Nmap can stay an optional, user-installed advanced scan path in the tie-in repo, and the scanner's own engine must not need it.

**What not to build (OPINION):**

- Do not build a SCAP 1.4 / OVAL / XCCDF compliance engine, a STIG or CIS benchmark content pipeline, or an agent fleet. The ACAS 2026 requirements show that this is a programme, not a feature: OVAL 5.12, XCCDF 1.2, CAC PKI, IPv6, passive traffic analysis, agent and non-agent assessment, hierarchical DoD tagging, offline update sites (FACT, ACAS 2026 requirements via GovTribe, https://govtribe.com/file/government-file/842674622-acas-2026-requirements-final-2-dot-xlsx).
- Do not build a DAST or web application scanner, an exploit framework, a password sprayer, or a CVE feed curation team.
- Do not turn the hub into a SIEM: no raw log lake, no packet capture, no mirror port, no always-on correlation engine. Keep the 4 GB disk target and the no-packet-capture rule.
- Do not claim ACAS, Nessus, STIG or "DoD compliant" compatibility. No licence and no test evidence exist for that claim.

## 2. What a credentialed scanner actually needs

### 2.1 Tenable Nessus

FACT, from Tenable documentation and product pages, accessed 2026-12-12:

- Credentialed checks log in to the target and read local state. On Linux they need a local account; full configuration and permission data needs root. On Windows they need a local administrator account because registry and file reads at patch level are unreliable without it (https://docs.tenable.com/nessus/Content/NessusCredentialedChecks.htm).
- "Credentialed checks: yes" is only true when authentication and the OS package or patch inventory both succeed. Authentication alone does not count, and plugin 21745 detects failed credentials (same page). This is the correct detection model for any scanner.
- Nessus Professional is priced at $4,790 per year, Expert at $6,790 per year, with Advanced Support at $400 per year (https://www.tenable.com/products/nessus). Both list compliance and configuration audits, CVSS v4, EPSS and VPR, community support, 319K+ plugins, 117K+ CVEs and 100+ new plugins per week.
- The plugin feed is vendor content under vendor terms. No public licence permits embedding it, and it is not redistributable (ESTIMATE from the absence of an open licence and the paid product model; treat as a hard gate).
- False-positive handling is a claim ("six-sigma", 0.32 defects per million scans) plus plugin logic with version checks and safe active tests (vendor page). No independent measurement is offered in the page.

Why it is hard to copy (OPINION): the scanner engine is the easy half. The plugin content, the credential matrix, the false-positive tuning per platform, and the support desk are the product. A small team cannot match the content cadence.

### 2.2 ACAS

FACT, from the DISA ACAS 2026 requirements (accessed 2026-12-12):

- Critical: automated IPv4 and IPv6 discovery, host identity that survives change, optional agents with non-admin operation, OVAL and XCCDF against STIG and USGCB, SCAP 1.4 export (CVE, CCE, CPE, XCCDF), CAC PKI role-based access, non-disruptive scanning, central management, offline updates, open API and SDK, user-authored checks without vendor involvement.
- High: passive traffic analysis, differential reporting, hierarchy rollup with DoD operational tags, SIEM and ticketing integration, a low false-positive and low false-negative rate.
- Desired: attack simulation, OT and IoT assessment, PCI/HIPAA/SOX/GLBA, Office 365.

ACAS is powered by Tenable Security Center (FACT, Tenable solution brief, https://www.tenable.com/solution-briefs/assured-compliance-assessment-solution-acas-powered-by-tenable). It is a DoD programme with an accreditation path, not a product SKU.

Reading (OPINION): Photophore should serve the small network that wants evidence, not the DoD enclave. The importable artifacts (CVE, CPE, CVSS, and later a SARIF or CycloneDX style export) are worth supporting. The compliance programme is not.

### 2.3 Greenbone / OpenVAS

FACT, accessed 2026-12-12:

- The Community Edition is the OpenVAS source stack. The container guide needs 2 CPU / 4 GB RAM / 20 GB disk minimum, 4 CPU / 8 GB / 60 GB recommended, and the guide says it is "not intended for production setups" (https://greenbone.github.io/docs/latest/22.4/container/index.html).
- The Community Feed is free and covers common OS and office software, plus BSI IT-Grundschutz checks. The Enterprise Feed adds enterprise software and network gear, CIS benchmark compliance checks, EPSS prioritisation, signed tests and contractual support (https://www.greenbone.net/en/feed-comparison/).
- Each finding carries CVSS, EPSS and a Quality of Detection score; active tests score highest and the operator sets the reporting threshold (same page).
- The container stack is 20+ services including PostgreSQL, Redis, gvmd, gsad, ospd-openvas, openvasd, nginx and several feed loaders (Greenbone compose, same docs). It needs NET_ADMIN and NET_RAW and unconfined seccomp/AppArmor for the scanner.

Reading (OPINION): Greenbone is the right import source for users who already run it. It is the wrong footprint to bundle into a 512 MB hub, and its feed licence and enterprise content are not ours to redistribute.

### 2.4 CVSS, EPSS and false positives

- CVSS is at v4.0, published November 2023, with an implementation guide for consumers (FACT, https://www.first.org/cvss/).
- EPSS is a FIRST standard for exploit prediction; Greenbone and Tenable both use it in prioritisation (FACT for both vendor pages cited above).
- False positives in a small scanner come from three places (OPINION, grounded in the above): banner or version inference instead of local package state; backported patches that keep an old version string; and EOL or end-of-support inference from dates. Each needs a stated confidence and a suppression path, not a silent drop.

## 3. Open alternatives: integrate or rebuild

| Tool | Licence (FACT) | What it is good at | Decision |
|---|---|---|---|
| Nmap / NSE | Nmap Public Source License; redistribution inside commercial products needs an OEM licence (https://nmap.org/book/man-legal.html) | Discovery, port and service detection, NSE scripts | Do not bundle. Optional user-installed advanced mode in the tie-in repo. Build our own connect scan and probes. |
| Nuclei | Engine MIT, templates MIT (https://github.com/projectdiscovery/nuclei, https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md) | HTTP and network CVE templates, YAML DSL, signed template support (`-sign`, `-dut`) | Integrate as an optional runner in the tie-in repo. Run only a pinned, signed or reviewed template set. Its own README warns that running it as a service can be unsafe. |
| Greenbone / OpenVAS | GVM source is open; feed content has separate terms and the enterprise feed is paid (vendor pages above) | Credentialed and compliance scanning with a large feed | Import results through GMP. Do not embed the stack or the feed. |
| osquery | Apache-2.0 OR GPL-2.0-only (https://raw.githubusercontent.com/osquery/osquery/master/LICENSE) | Host inventory and SQL over OS state | Optional host inventory pack, read-only, results imported as events. |
| Nessus | Commercial, per-year licence (https://www.tenable.com/products/nessus) | The reference credentialed scanner | Import `.nessus` files only. No product claim. |

## 4. Native scanner: what v1 is

**Scope (OPINION, sized for the existing sensor):**

- Discovery: ICMP echo where allowed, TCP connect probes on a small port set, and ARP on the local segment when the host has the privilege. No packet capture and no promiscuous mode.
- Port scan: TCP connect by default, no raw socket needed. Optional SYN mode only when `CAP_NET_RAW` is present, feature-flagged and labelled.
- Service identification: our own probes for the services we care about (HTTP, HTTPS, SSH, SMB, RDP, MQTT, AI runtimes already covered). Version strings are evidence with a confidence, never a verdict.
- TLS: certificate subject, issuer, SANs, expiry, protocol and cipher summary. Weak-protocol findings use a fixed rule set.
- HTTP: status, server header, security headers, redirect to HTTPS, exposed admin paths by explicit allowlist only (GET, no mutation).
- Advisory matching: offline OSV data plus distro security trackers where licence permits, matched on CPE or purl where available and on version ranges otherwise. Each finding shows the match basis.
- Credentialed Linux (later): SSH with a dedicated read-only account, run a fixed command set (`/etc/os-release`, `dpkg-query`/`rpm -qa`, `ss -lntup`, kernel and reboot state), hash the output, and keep credentials only in memory or an OS keyring. Never store them in SQLite.
- Evidence: every finding gets a SEF record with what was tested, what was not, engine and version, and a confidence field. The repo already requires this (FACT, root `AGENTS.md` section 4).

### 4.1 The product surface that makes it feel finished

A scanner that only prints ports does not feel like a product. These are cheap
additions on top of the engine, and each maps to existing hub features
(OPINION):

- Scan profiles: Quick (top 100 plus AI ports), Standard (top 1000 plus
  service probes), Deep (all TCP plus credentialed Linux when enabled).
  Each profile states its time and noise cost before it runs.
- Per-host card: open ports, services with confidence, TLS state, AI
  services, credentialed inventory when present, and the last change.
- Findings with severity, CVSS v4 vector, EPSS where available, evidence,
  plain fix and a "why this fired" line. Suppress with an expiry date.
- Diff report between runs: new host, gone host, new port, changed service,
  new advisory match. The hub already stores scan diffs.
- Exports: JSON, CSV and SARIF for the finding list. A `.nessus` importer
  lives in the tie-in repo. No export claims a compliance format we do not
  produce.
- Credential status per host: success, failed, not attempted. A failed
  login is a finding, not a clean host.
- Scheduling and scope safety: the scope file remains the only authority,
  the scanner refuses out-of-scope targets, and every run is an event.

**Out of scope for v1 (OPINION):** exploitation, default-credential checks, password auditing, web crawling, authenticated Windows, cloud APIs, agents, STIG/CIS benchmarks, passive traffic analysis.

**False-positive controls (all measurable):**

- Two-source rule for version findings: banner plus at least one independent signal (TLS cert, HTTP header set, package inventory when credentialed). Otherwise downgrade to "informational, unverified".
- Backport awareness: for Debian, Ubuntu and RHEL family, prefer the distro's own advisory data over upstream CVE ranges.
- Confidence field on every finding, shown in the UI and in exports.
- Suppression with an expiry date and a reason, recorded as an event.
- A seeded lab set with known-answer hosts, run on every release. The current project already has the "6 of 6 seeded exposures" pattern (FACT, README).

## 5. Deployment matrix

Status meanings: **Supported** = tested and documented, beta quality at minimum. **Experimental** = documented, no support commitment. **Not supported** = refuses to install or no recipe.

| Target | Hub and ingest | Scanner sensor | Status | Notes |
|---|---|---|---|---|
| Docker Engine + Compose, Debian/Ubuntu x86_64 | Yes | Native systemd unit | Supported | Existing compose; host networking required by the loopback and source-address rules |
| Docker Engine + Compose, arm64 (Pi 5 8 GB) | Yes | Native systemd unit | Supported | Multi-arch image is a gate item |
| TrueNAS SCALE 25.10, custom app (YAML) | Yes | Separate host or container (experimental) | Supported after gate G2 | Custom app, host path dataset, UID mapping |
| Synology DSM 7.2, Container Manager project, x86_64 | Yes | Separate host or container (experimental) | Supported after gate G2 | Compose project, host network |
| Synology DSM 7.2, Container Manager, arm64 models | Yes | Same | Experimental | Model-dependent; Container Manager availability varies |
| Synology SPK via Package Center | n/a yet | n/a yet | Not yet; planned after G4 | Application, verification and signing by Synology |
| Synology SPK sideload | Thin wrapper | No | Experimental | DSM 7 always shows a third-party warning |
| Proxmox VE LXC (existing helper) | Yes | Own LXC | Supported | Existing path |
| Debian/Pi script | Yes | Yes | Supported | Existing path |
| Kubernetes / Helm | No | No | Not supported | No chart, no operator |
| Windows or macOS host | No | No | Not supported | Sensors are Linux only |
| NAS without Docker or Container Manager | No | No | Not supported | Direct users to the LXC path |

Two design facts drive the matrix:

- The hub hard-codes `HOST = "127.0.0.1"` (FACT, `app/config.py`). On a NAS the web UI is therefore reachable only through an SSH tunnel, a Tailscale `serve`, or a reverse proxy on the NAS. A first-class NAS product needs an opt-in private bind (`PHOTOPHORE_HUB_BIND`, RFC1918 only, refused for public addresses) plus the existing auth. That is a product change and a gate decision, not part of this note.
- The ingest app must see real sensor source addresses, so host networking is required (FACT, `compose.yaml` comments). TrueNAS and Synology both support host networking for custom apps/projects, but it removes port mapping and needs a clear warning.

## 6. 90-day production path

Start: 2026-12-12. Dates are targets for one small team.

| Phase | Dates | Work | Gate (measurable) |
|---|---|---|---|
| P0 Spec | D0 to D10 (Dec 22) | Freeze scanner v1 scope, data model, confidence and suppression rules, scope-file safety, rate limits. Write the support matrix and the claim list. | G0: spec reviewed; no claim without a test that proves it; list of non-goals signed off |
| P1 Native engine | D10 to D30 (Jan 11) | Connect scan, discovery, service probes, TLS and HTTP checks, offline advisory matching, seeded lab set. | G1: 50-host reference scan under 10 minutes; 0 false criticals on seeded set; every finding has SEF evidence and confidence; denies out-of-scope targets |
| P2 Docker production | D20 to D40 (Jan 21) | Multi-arch image, signed image and SBOM, migration/version table, backup and restore, health checks, resource limits, upgrade test from previous tag. | G2a: `cosign verify` and SBOM inspect documented; restore drill passes; upgrade keeps data; image runs as non-root with read-only root |
| P3 NAS targets | D30 to D55 (Feb 5) | TrueNAS 25.10 custom app recipe and Synology Container Manager project. Install, upgrade, backup, permissions, portal access through Tailscale or tunnel. | G2b: both installs in under 15 minutes; app survives reboot and upgrade; data on a host path; no privileged mode; smoke passes |
| P4 Credentialed Linux | D45 to D70 (Feb 20) | SSH read-only inventory, credential failure detection (the Nessus plugin 21745 pattern), least-privilege account guide, audit log, per-host enable. | G3: works on 10 hosts across Debian, Ubuntu and RHEL family; failed credentials are reported as failed, not clean; no secret in the database or logs |
| P5 SPK and beta | D60 to D90 (Mar 12) | Decide SPK shape; build thin wrapper; apply to Synology; public beta with support matrix and known limits. | G4: beta users on 3 platforms; support load measured; SPK path either submitted or explicitly deferred |

### Kill criteria (stop, narrow the claim, or drop the target)

1. **Engine accuracy.** If service and version identification is below 80 percent agreement with a reference scan on the 50-host lab after two iterations, do not widen claims. Keep the scanner as "exposure and AI-service checks", and keep nmap as the optional expert path.
2. **Nmap licence.** If any packaged artifact would contain nmap, stop and remove it. Use the OEM licence or the native engine, never a bundled binary.
3. **Synology signing or review.** If a native SPK cannot be signed or listed without a commercial agreement or a review we cannot pass by D90, drop the SPK from v1. Support Container Manager only, and say so.
4. **Credentialed checks.** If Linux credentialed checks cannot be done read-only and with a non-root account, drop them from v1. Do not ask users for root on a NAS to satisfy a feature.
5. **Privilege or exposure.** If any target needs a privileged container, a public bind, or disabling AppArmor/seccomp in the product's own recipe, stop that target.
6. **Feed licence.** If offline advisory data cannot be redistributed or refreshed within its terms, ship match-on-demand only (user-supplied data) and remove "CVE coverage" language.
7. **Support load.** If beta support exceeds 5 engineer-hours per user per month, stop adding platforms and fix the top three install failures first.

## 7. Packaging work

### 7.1 Docker (first step, smallest)

1. Multi-stage `Containerfile` already exists with a digest-pinned base (FACT). Add `ARG TARGETARCH` only if a native dependency appears; the current image is pure Python, so buildx multi-arch is mostly a rebuild.
2. Build and publish:
   - `docker buildx build --platform linux/amd64,linux/arm64 --sbom=true --provenance=mode=max --push -t ghcr.io/phrourios/photophore:<version> .`
   - `cosign sign ghcr.io/phrourios/photophore@<digest>` (keyless via GitHub OIDC, or a KMS key).
   - Verify with `cosign verify` and `docker buildx imagetools inspect --format '{{ json .SBOM.SPDX }}'`.
3. Add `deploy.resources.limits` (CPU, memory, pids), `logging` caps and `stop_grace_period`, and keep `read_only`, `cap_drop: ALL`, `no-new-privileges` (prototype compose). Compose rejects `pids_limit` when `deploy.resources.limits.pids` is also set; keep one of them.
4. Migrations: the schema currently initialises with `executescript(SCHEMA)` and has no version table (FACT, `app/db.py`). Add `PRAGMA user_version` plus forward-only migration files before beta. A failed migration must stop the container, not serve half a schema.
5. Backup: use SQLite's online backup or `VACUUM INTO` while WAL is active, plus the `drops/` directory. Document restore and test it in CI. Retention stays as `docs/STORAGE.md` states.
6. Health: keep the existing HTTP and TCP checks; add a `/healthz` that also reports schema version and data directory writability.

### 7.2 TrueNAS SCALE 25.10 (second step)

FACT: apps are Docker Compose; third-party apps use "Install via YAML" or the custom app wizard; default app user is 568:568; host paths are preferred for production; custom apps get community support only (https://apps.truenas.com/managing-apps/installing-custom-apps/, https://www.truenas.com/docs/scale/25.10/scaleuireference/apps/installcustomappscreens/).

Recipe:

1. Create dataset `apps/photophore` (or a dedicated dataset) and a directory for data. Set an ACL entry for UID/GID 10001 with modify access, or run the container as 568 and chown the dataset to 568.
2. Install via YAML with the prototype file, pinned to a digest tag. Use `network_mode: host`, a single bind mount for `/data`, and no privileged flag.
3. Portal: the hub binds loopback, so the TrueNAS portal cannot reach it. Document Tailscale on the NAS or an SSH tunnel. Decide the opt-in private bind before calling this "supported".
4. Upgrade: pull by digest, keep the old image tag, run the migration on start, and keep a copy of the dataset snapshot. Test a rollback.
5. Publish the YAML in the docs and keep it in sync with `compose.yaml` by generating both from one source.

### 7.3 Synology DSM 7.2 (third step)

FACT: DSM 7 packages run as `sc-<package>`, use `target/`, `var/`, `etc/`, `home/` and a JSON resource file; `start-stop-daemon`, `su` and `synouser` are deprecated (https://docs.synocommunity.com/developer-guide/migration/dsm7/). DSM 7+ trusts only Synology-signed packages; community packages always show a third-party warning and package signing has no effect on DSM 7+ (https://docs.synocommunity.com/developer-guide/publishing/package-server/). Package Center listing is an apply, verify, publish process run by Synology (https://www.synology.com/en-us/support/developer). SPKs are arch-specific and built with Synology toolchains; the filename and `arch` values must come from the current developer guide (verify before build; not asserted here).

Path A, Container Manager (first, smallest):

1. Ship a `docker-compose.yml` for Container Manager Project, same services as the Docker file, pinned image digest, host network, bind mount to a shared folder such as `/volume1/docker/photophore`.
2. Test on DSM 7.2 x86_64 and one arm64 model. Document the package "Container Manager" requirement and the shared-folder permission step (UID 10001 or 568 depending on the mount).
3. Portal: same loopback constraint; Tailscale package or SSH tunnel.

Path B, SPK (later, thin):

1. Build an SPK that is a thin installer: check for Container Manager, pull the pinned image, create the data folder and a service script, start the container. Do not embed Python or a second copy of the app.
2. INFO fields: `package`, `version`, `dname`, `desc`, `arch`, `os_min_ver` (7.0+), `maintainer`, `distributor`, `support_url`, `checksum`, `startable`, `adminport`/`adminprotocol` if a portal is registered. Exact arch tokens must be taken from the DSM 7.2 developer guide at build time.
3. `scripts/start-stop-status` uses the container runtime, not `start-stop-daemon`. `conf/privilege` runs as the package user. No root.
4. Apply to Synology with the package, logo, description, support statement and test accounts. Expect a verification pass and changes.
5. If Synology requires a commercial or signing relationship we cannot meet, keep Container Manager and drop the SPK (kill criterion 3).

### 7.4 First shippable step

**Ship the signed, multi-arch Docker image plus a generated TrueNAS YAML and a Synology Container Manager compose, all from one source, with the restore drill and smoke test in CI. (OPINION)**

That is two to three weeks of work, uses the existing hub and ingest, keeps the security model, and gives users on both NAS platforms a real install path before any SPK work starts.

## 8. Risk list

| Risk | Likelihood / impact | Mitigation | Trigger to revisit |
|---|---|---|---|
| Nmap NPSL blocks redistribution in the appliance or NAS app | High / high | Native engine; nmap only user-installed in the tie-in repo; OEM licence if ever bundled | Any packaged artifact containing nmap |
| Third-party scanner or feed licence (Tenable plugins, Greenbone enterprise feed, CIS/STIG content) | High / high | No embedding; import files only; state the source and terms in the UI | A feature request that needs redistributed content |
| CVE and advisory feed: rate limits, latency, coverage, withdrawal | Medium / high | Offline OSV and distro trackers; cache with timestamps; show match basis and date; never claim full CVE coverage | Feed outage or licence change |
| False positives from banner-only matching and backports | High / medium | Two-source rule, distro advisory preference, confidence field, measured seeded set | FP rate above 5 percent on the lab |
| Appliance security: raw-socket scanner, host network, NAS containers | Medium / high | Separate scanner image with only NET_RAW/NET_ADMIN; hub and ingest stay unprivileged; no privileged mode; read-only root | Any recipe that needs privileged or unconfined |
| Credential handling in credentialed scans | Medium / high | Read-only account, in-memory or OS keyring only, never in SQLite or logs, explicit per-host enable, audit event | Credential leak or a request for domain admin |
| Support burden across NAS models, DSM builds and arm64 | High / medium | Narrow support matrix, one compose source, version pinning, diagnostics bundle with no secrets, kill criterion 7 | Support hours per user above threshold |
| Synology Package Center review or signing | Medium / high | Container Manager first; SPK thin; apply early; drop if blocked | No path by D90 |
| TrueNAS app changes between releases | Medium / medium | Custom app YAML, digest pins, test on 25.10 and the next release candidate | Breaking schema or storage change |
| Security claims that outrun evidence | Medium / high | Claim list tied to tests; no ACAS, Nessus or "enterprise-grade" wording; publish limits | Any marketing copy that names a standard |
| Upgrade or migration data loss | Low / high | `user_version`, forward-only migrations, pre-upgrade snapshot, restore drill | Any migration without a rollback test |

## 9. Sources (accessed 2026-12-12)

- Tenable, Nessus credentialed checks: https://docs.tenable.com/nessus/Content/NessusCredentialedChecks.htm
- Tenable, Nessus product and pricing: https://www.tenable.com/products/nessus
- Tenable, ACAS solution brief: https://www.tenable.com/solution-briefs/assured-compliance-assessment-solution-acas-powered-by-tenable
- DISA ACAS 2026 requirements (text via GovTribe): https://govtribe.com/file/government-file/842674622-acas-2026-requirements-final-2-dot-xlsx
- Greenbone Community Edition docs (container guide, hardware, compose): https://greenbone.github.io/docs/latest/22.4/container/index.html
- Greenbone feed comparison: https://www.greenbone.net/en/feed-comparison/
- Nmap legal notices and NPSL: https://nmap.org/book/man-legal.html
- Nuclei: https://github.com/projectdiscovery/nuclei
- Nuclei templates licence: https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/LICENSE.md
- osquery licence: https://raw.githubusercontent.com/osquery/osquery/master/LICENSE
- Synology DSM 7.2.2 developer guide: https://help.synology.com/developer-guide/
- Synology developer centre and publish flow: https://www.synology.com/en-us/support/developer
- SynoCommunity DSM 7 migration and package server/signing notes: https://docs.synocommunity.com/developer-guide/migration/dsm7/ and https://docs.synocommunity.com/developer-guide/publishing/package-server/
- SynoCommunity package anatomy: https://docs.synocommunity.com/developer-guide/basics/package-anatomy/
- Synology Container Manager project: https://kb.synology.com/en-global/DSM/help/ContainerManager/docker_project
- TrueNAS 25.10 custom apps: https://apps.truenas.com/managing-apps/installing-custom-apps/
- TrueNAS 25.10 custom app screens: https://www.truenas.com/docs/scale/25.10/scaleuireference/apps/installcustomappscreens/
- Docker SBOM attestations: https://docs.docker.com/build/metadata/attestations/sbom/
- Sigstore cosign container signing: https://docs.sigstore.dev/cosign/signing/signing_with_containers/
- FIRST CVSS: https://www.first.org/cvss/

## 10. Prototypes and static checks

Files under `/tmp/photophore-research/prototype-deploy/`:

- `docker/compose.production.yaml`: hardened compose, limits, logging, healthchecks, no build section.
- `truenas/photophore-app.yaml`: TrueNAS "Install via YAML" file with host path and UID note.
- `synology-project/docker-compose.yml`: Container Manager project file.
- `synology-spk/`: INFO, `scripts/start-stop-status`, `scripts/postinst`, `conf/privilege` and a build script. Static only; not a signed or installable SPK.

Checks run on 2026-12-12, with real output:

- `docker compose -f ... config -q` passed for all three files after removing the `pids_limit` conflict (Compose rejects `pids_limit` together with `deploy.resources.limits.pids`).
- Python `yaml.safe_load` found `hub` and `ingest` with an image and a healthcheck in each file.
- `bash -n` passed on `build-spk.sh`, `scripts/start-stop-status` and `scripts/postinst`.
- `build-spk.sh` produced `photophore_x86_64-7.2_0.1.0.spk`; `tar -tf` listed `INFO`, `package.tgz`, `scripts/`, `conf/` and `README`. It warned that `IMAGE_TAG` is still a placeholder, as intended.
- The `INFO` key check found all required keys and no missing key.

No container was built or started, no package was installed, and no Synology or TrueNAS system was touched. Nothing was validated on real NAS hardware.
