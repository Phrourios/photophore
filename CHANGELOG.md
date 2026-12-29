# Changelog

All notable changes to Photophore are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- A sensor batch refused only because its timestamp is outside the window (a
  host clock out of sync, as after sleep) is still refused and shown on the
  sensor, but it no longer raises a high "Sensor key failure or tamper" alert.
- Hypervisor syncs compare guest NIC settings without the derived asset join.
  A guest that starts or stops no longer raises "NIC or firewall setting
  changed" when its address moves it to another asset.

### Added

- **Automations page.** It lists the services, timers, cron jobs and agent
  schedules of each host with a host sensor, and says if the code of each one
  needs an AI model when it runs. See `docs/AUTOMATIONS.md`.
- A finding for each active job that starts an agent or can call a model. It is
  high when the agent's permission prompts are off. It closes by itself.
- The page lists what is not covered, and the machines that a gateway sensor saw
  talking to a cloud AI provider.
- Event kind `host.automation`. Update the hub before the host sensor.
- **Git server integration.** It reads GitHub and Forgejo repositories with a
  read-only token: scheduled workflows that can call a model, new and removed
  repositories, commit sign strings and bot accounts. Every call goes through
  the egress ledger, the token stays in the hub environment, and no commit or
  file content is stored. It runs from `photophore-integrations.timer`.
- Event kinds `git.workflow`, `git.repo`, `git.commit` and `git.bot`, and two
  finding rules under `git.exposure`. See `docs/integrations/git-server.md`.
- **Automation ownership and report.** Each row on the Automations page can
  carry an owner, an ISO review date and a short budget note from the page.
  The row shows a review state of no owner, overdue, due soon or current, and
  every change writes an `automation.ownership_changed` audit row. Schema
  migration 9 adds the `automation_ownership` table. An admin can download
  `/automations/report.csv` for a manager or auditor. See `docs/AUTOMATIONS.md`.
- A review-due finding for each overdue automation row. Kind
  `automation.review`, code `review-due`, on the row target for host jobs,
  containers, git workflows and git repositories. A row with no owner opens
  nothing. It closes when a review date today or later is set, the owner is
  cleared, or the row is gone.
- **Model integrity approvals and findings.** The host sensor walks configured
  model directories (`model_dirs`) and emits `model.artifact` with GGUF,
  safetensors, ONNX and diffusers metadata and hashes, never template text or
  tensor bytes. Schema migration 10 adds `model_approvals`; an admin approves
  current hashes from the Models page with an HMAC-signed baseline and audit
  rows. `model.changed`, `model.template-changed`, `model.config-changed`,
  `model.quant-changed` and `model.adapter-unapproved` are distinct findings.
  See `docs/MODELS.md`.
- **Workstation schedule parsers.** Host sensor modules `launchd.py` and
  `taskscheduler.py` read macOS launchd plist jobs and Windows Task Scheduler
  job XML with strict bounds and the same automation record and code signs as
  systemd and cron. They never store arguments, environment values or file
  contents and are not enabled in default collection on Linux yet. See
  `docs/AUTOMATIONS.md`.

### Fixed

- A guest that is gone from Proxmox, libvirt or Incus is reported once. Each sync
  reported it again, and a guest that came back was not reported as new.
- A new caller that runs in Python, Node or a shell shows its script in the
  finding title, such as "python3 needle.py".
- The host sensor skipped a systemd unit that is a link into a project's own
  `systemd/` folder. It now watches that unit, so expect new findings for those.
  The watch scope records that rule change, so an upgrade rebaselines the
  units already on disk instead of reporting them as added.
- The ExploitGraph integration records the RFC 8785 canonical SHA-256 of the
  SEF record in `record_sha256`, so record formatting does not change the hash.
- One agent instruction or config file change raises one alert, not two. The
  event alert and the new-finding alert both fired for the same change.
- A service whose version was not known in the baseline no longer raises
  "Version changed ... before to ..." when the scanner first reads a version.
- Nmap's `tcpwrapped` pseudo-service is no longer stored as a service, and a
  new service label on an already-known host and port no longer opens a
  new-service alert.

## [0.4.1] - 2026-12-23

Findings close by themselves, and the ones that stay open say what to do.

### Known limits

- This build has not been soaked, and the alert volume has not been measured
  again since 0.4.0.
- The hub does not use NVD. Its data is a 261 MB download.
- The host sensor names the program that changed an agent file only when it runs
  with the optional `agent-writer.conf`. A program that ends at once stays unknown.
- It does not watch cron or shell profiles.

### Upgrade notes

- From 0.4.0: make a backup, change the tag to `0.4.1` and restart. The database
  upgrades itself to schema 8. Then open Findings and run **Rebuild findings
  now**: the finding rules are version 7.
- Update the scanner and the host sensor too. The hub closes less with an older
  one, because an older sensor does not say what it checked.
- On a code node, update `photophore_sdk` and `code-node-sync.sh` together. The
  new script sends the host list with the new SDK.
- `list_findings` changed: `by_state` now counts every finding. The count for
  your filter is in `filtered_by_state`.

### Added

- Each finding says when it closes, when it was last checked, and which event
  proved that it is over. `docs/FINDINGS-LIFECYCLE.md` lists the rule for every
  finding.
- Decisions: mark a finding as reviewed, accepted or a known device, once, with a
  reason and an optional end date. A page lists what waits for you, and the hub
  reminds you at most once a day.
- Vulnerability findings rank their CVEs by CISA KEV, EPSS and severity, with a
  safe check command where a nuclei template allows one.
  `scripts/update_intel.py` downloads the public lists. Its timer is off.
- Your own verdicts: the hub reads vulnerability notes from any tool that writes
  the open export format in `docs/INTELLIGENCE.md`.
- Findings show detection rules in Sigma form, so you can see an attack as well as
  close the hole.
- Mark an authorised test with a scope file, and its events get a label.
- `scripts/export_finding.py` and a button write a finding as Markdown.
- The host sensor watches the settings, hooks, MCP servers, skills and projects of
  19 coding agents, and the systemd units that start them.
- A code node can send its host list, so asset drift works when Repograph runs on
  another machine.
- MCP: `decision_queue`, a read-only list of what waits for a person.

### Changed

- Suppressing a finding needs a reason.
- An agent that changes its own settings gives a low finding and no alert.
- Counters and history in `.claude.json` open no finding.
- Asset drift is active only when it compared something. Before, the page said
  active when the hub had no host list at all.

### Fixed

- Findings for closed ports, changed service versions and agent files close.
- A match that a hub before 0.4.0 stored without its CVE id gets the id at the next
  ExploitGraph run, so it can be ranked.
- Rebuilding the findings keeps what you closed by hand. Before, it opened again.
- A scanner timeout no longer closes an AI finding, and an unreadable certificate
  no longer closes a certificate finding.

## [0.4.0] - 2026-12-23

Everything in the three release candidates below, plus a one-minute check that
needs no install.

### Known limits

- Alert volume: 3.2 alerts per day on a real network at the last measurement,
  after 3 days of learning. The goal is 1 or fewer. A new hub learns for 14 days,
  and most alerts are not sent during that time.
- This build has not been soaked. `0.4.0rc1` passed a 7-day soak.

### Upgrade notes

- From 0.3.0: make a backup, change the tag to `0.4.0` and restart. The database
  upgrades itself. Then open Findings and run **Rebuild findings now**. The
  notes under `0.4.0rc3` apply too.

### Added

- `scripts/check.py`, also at `https://photophore.dev/check.py`: one Python file
  that lists the AI services on a private network that answer without a login.
  It uses the scanner's fingerprints and needs no install. See `docs/CHECK.md`.

- Signed releases: GitHub Actions builds the image from the tag, signs it
  without a stored key and starts it once. `docs/VERIFY.md` shows how to check
  the image, `check.py` and the source archive.
- Documentation: a new structure with a shorter quickstart, a guide to securing
  self-hosted AI, and the quick check.

### Changed

- The Compose files and the install scripts use `0.4.0`.

### Fixed

- A web exposure finding closes when a later scan checks the service in full and
  the problem is gone. Before, it stayed open after the fix. Update the scanner
  and the hub.
- The scanner and the host sensor include port 9931, the llama.cpp server default
  since October 2026. Add it to `extra_ports` and `ai_ports` in an existing
  config.
- Adding a finding to a case that already had it left the database locked, so
  sensors could not save events until the same worker ran again.
- The scanner named KoboldCpp as Ollama, and called it open when it had a
  password. It now reads the server's own `protected` flag.
- The scanner called an OpenAI-compatible server open when only its model list
  was public and the API needed a key, as llama.cpp server did before August 2026.

## [0.4.0rc3] - 2026-12-23

Third release candidate. It has not been soaked; `0.4.0rc1` was. The final 0.4.0
still waits for the alert-rate gate in `docs/PRODUCTION-READINESS.md`.

The 7-day soak opened 224 findings, and 217 of them were two outdated services
with one finding per advisory. The same events now give 9 findings: the six
planted exposures, one opened port and the two services.

### Upgrade notes

- Finding rules move to version 6 and the schema to version 7. The appliance
  installer rebuilds findings itself; on other installs open Findings and run
  **Rebuild findings now**, or run `scripts/rebuild_findings.py`.
- A suppression carries over to a grouped finding only when every one of its
  members was suppressed. Otherwise the group is open.
- The first ExploitGraph sync after the upgrade raises each current match once
  more, with its fixed version. It adds no findings for hosts already listed.

### Added

- A page for each finding: what to do, the items one fix covers, the evidence
  events, linked cases and history.
- Findings has search (title, address, fix, advisory id), a kind filter,
  counts per severity and state, and pages of 50. Events has pages of 100.
- Overview shows a 14-day chart of events by severity and the AI services
  with their login state.
- `scripts/demo.py` opens the console on a fictional network. It scans nothing
  and deletes its data when it stops.
- `scripts/build_screenshots.py` rebuilds the README, docs and website images
  from that demo. The docs have a console gallery.

- Findings can hold members. All advisories that match one package at one
  address are one finding, and so are guests with the same problem on one
  hypervisor bridge. The Findings page and the MCP tool `get_finding` list the
  members.
- A vulnerability finding names the version to update to, from the OSV record.
- In production, a new high advisory on a finding that is already open and high
  raises an alert.

### Fixed

- Scanner: the missing-HSTS check is gone. The scanner reaches services by IP
  address, where browsers ignore HSTS, so every result was noise.
- The Sanitizer page did nothing: its script had a syntax error. A test now
  parses every console script.
- The hub did not stop while a live stream page was open. It now waits 5
  seconds at most.
- The evidence link of a host finding could open an empty event list.
- Case indicators listed event kinds such as `pot.hit` as domains, and
  `0.0.0.0` and loopback as addresses.
- Sensors showed the last report as a Unix number.

- A vulnerability finding closes after the service is updated or removed. It
  used to stay open until a person resolved it.
- A hypervisor finding closes after the setting is fixed. It used to stay open.
- ExploitGraph matches: when several hosts ran the same outdated version, only
  the first one was reported. Each host now has its own finding.
- ExploitGraph matches: the sync after a failed run raised every match again.
- An OSV update that could not fetch one package dropped that package's
  advisories from the feed. It now keeps the last ones.
- A decoy from a registered honeypot sensor with one address is listed as
  information, not as an exposed AI service. A sensor registered with a range
  or with loopback no longer marks other services there as decoys.
- Host sensor: an upgrade that watches more files no longer reports every
  file it had not watched before as added. Moving a sensor from 0.2.0 to
  0.4.0rc2 raised 197 such findings on one machine. Changes to files that were
  already watched still report, and the inventory event carries the count of
  files taken into the new baseline.
- Host sensor: a file that leaves the watched set but is still on disk is no
  longer reported as removed.
- Connectors: advisories that were not checked against code were shown as
  checked with no code path found. The page and the MCP tools now say that they
  were not checked, and why. The evidence chain no longer counts them.
- Host sensor: an instruction or config file that is a link, for example into a
  dotfiles repository, is watched. It was skipped without a word. A link to a
  private file of another owner is not read; it gives a low finding.
- Host sensor: a skill that is a link to a directory is watched again. Versions
  0.3.0 to 0.4.0rc2 skipped it and did not say so. Many skill managers install
  skills as links.
- Host sensor: deleted skills in `<skills>/.trash/<id>/` are no longer watched.
  Files directly in `.trash` still are, because an agent can load a skill from
  there.

### Changed

- `scripts/publish-image.sh` tags a prerelease with its version only, never
  `latest`.
- The image carries ExploitGraph 0.4.0 instead of 0.3.0. When two hosts run
  different versions of one service, an advisory names only the affected one.
- The console uses the two self-hosted fonts of the website. Findings, cases,
  sensors and the live stream have a new layout for desktop and phone.
- Change password is on Access & TLS for admins, and the list of hosts the hub
  may call is on the Egress ledger. Both were on Overview.

- The README, docs, site and artwork describe the product one way: "Security
  monitoring for self-hosted AI." The wording is in `docs/brand/BRAND.md`.
- Hypervisor posture is written when it changes and once a day, not on every
  sync. It was 76 percent of the events on a three-node lab.
- Host sensor: `agent_watch_max` defaults to 1000 instead of 200. One
  development machine had 564 files to watch, so the old cap left most of them
  unwatched. A config file that sets the value keeps it.

## [0.4.0rc2] - 2026-12-22

Second release candidate. The 7-day soak ran `0.4.0rc1` and passed on
2026-12-22; it did not run this build. The final 0.4.0 waits for the alert-rate
gate: a replay of a real network's events gives 3.2 alerts per day that are not
never-normal, and the limit is 1. See `docs/PRODUCTION-READINESS.md`.

### Upgrade notes

- Finding rules move to version 5. The appliance installer rebuilds findings
  itself; on other installs open Findings and run **Rebuild findings now**, or
  run `scripts/rebuild_findings.py`.

### Added

- `ai-activity`, an optional sensor for a model host. It says which process,
  container or remote address called a local model, which load that caused, and
  which model in use it displaced, each with a confidence and a list of what was
  not checked. First runtime: llama-swap. New kinds `ai.request`,
  `ai.model_event` and `ai.request.rollup`, findings `swap-during-active`,
  `unattributed-load` and `origin-new`, and an AI activity page. It collects no
  prompt, answer or tool argument, and the hub refuses an event that has one.
- `scripts/preview_production.py` replays a hub's own events and says what
  production mode would have alerted on, per day and per class, against the
  release gate. It opens the database read-only and sends nothing.

### Changed

- The repository no longer holds `research/` (working notes) or `site/` (built
  documentation). Designs stay in `docs/design/`, and CI builds the site on
  every push. Security fixes for 0.2.x end on 2027-03-31.

### Fixed

- The scanner no longer reports a Mac's AirPlay receiver on port 5000 as a
  protected MCP server. A 401 or 403 on `/sse` counts only when a path that
  does not exist gets a different answer.
- Production mode no longer alerts on ordinary use of a host. The baseline
  compared listener and process lines with the PID in them, so each restart was
  "new", and each rewrite of an agent file opened its own finding. A replay of
  four days of events from a real network raised 263 production alerts before
  this change and 11 after it. See "What counts as the same listener, process
  or file" in `docs/LEARNING.md`.
- Host findings belong to one host. Two hosts with the same exposure, such as
  a wildcard bind on port 9090, shared one finding, so the second host replaced
  the first. The sensor name is now part of the target.
- A fixed host exposure closes. Host findings for a wildcard bind, a Docker
  publish or a UFW rule had no way to resolve. The host sensor now lists what
  each completed check found, and the hub resolves what is gone. A check that
  did not run resolves nothing. Update the host sensor to get this; an older
  sensor keeps working and its findings stay open as before.
- A known device that gets a new DHCP address is no longer a new host in
  production mode. The MAC address is the identity when the scanner reads one.
- An alert for several new listeners or processes now says how many there are.
- The code node and standalone user timers use `OnActiveSec=` instead of
  `OnBootSec=` and no longer set `Persistent=`. A user timer activated more
  than 2 minutes after boot had missed its one boot deadline, had no previous
  active time for `OnUnitActiveSec=`, and `Persistent=` applies only to
  calendar timers, so it never fired. We found one of our own code nodes stale
  for 21 hours after a reboot.
- The alert drain marks pending alert rows as local when no channels are
  configured, so rows queued with a removed or stale channel config do
  not stay pending forever.
- A successful integration run now updates its sensor row's `last_seen`,
  so an integration that produces no new events does not show stale in
  sensor health.
- `scripts/install.sh` now starts the hub through `scripts/run_hub.py`, so
  the TLS and HTTPS environment values are used. The SDK, Wazuh bridge and
  Prometheus bridge pass the sensor `allow_plaintext` setting to the SDK
  client. `tests/test_tls.py` no longer defines the SDK copy test twice.
- The security workflow's gitleaks job passes again. `.gitleaks.toml`
  ignores the synthetic `.env` fixture in one old commit, and the test now
  builds the value at run time.
- A rules-version change no longer stops findings silently. Every admin
  page shows a "Findings paused" banner with the rebuild action, derive
  opens one `hub.findings` self-check finding while stale, and the
  appliance installer rebuilds findings itself after an upgrade.
- A hypervisor sync retries one transient connect timeout or connection
  error before it marks the node unreachable. Each attempt is a separate
  egress ledger row.
- Learning mode on a hub with less than a day of data started at the first
  page load, so hosts and findings seen before it were missing from the
  baseline. The period now starts at the oldest event.
- MCP `initialize` now follows version negotiation: a request for an older or
  unknown protocol version gets a normal result with `protocolVersion`
  `2025-11-25` instead of error -32602, and the client decides whether to
  continue. A `2026-07-28` initialize still points at `server/discover`.
- Rebuilding findings no longer breaks case links or alert references. The
  new rows used to get new ids; a finding whose key derives again now keeps
  its case items and alerts pointed at the new row, and `GET /api/v1/cases/{id}`
  returns the linked `items` as well as the notes.
- Resolving or reopening a finding that does not exist returns 404 instead of
  500.
- A code node's reach artifact is named after its Repograph repo. Repo names
  that carry a host and a path (like `git.example.test/team/project`) were
  refused with 422 because the artifact name allowed no slash or colon;
  those two characters are now allowed in an artifact name (stored text,
  never a file path).

### Added

- TLS default for both installers. `scripts/install.sh` and
  `scripts/install-appliance.sh` generate a local CA and hub certificate
  with `scripts/photophore_ca.py`, write `PHOTOPHORE_TLS_CERT`,
  `PHOTOPHORE_TLS_KEY` and `PHOTOPHORE_HTTPS=1`, and start TLS 1.3. The
  ingest app refuses a plain HTTP non-loopback bind unless
  `PHOTOPHORE_INGEST_ALLOW_PLAINTEXT=1` is set. Sensors and the SDK refuse
  plain HTTP to a non-loopback hub; the SDK CLI takes `--ca-file` and
  `--allow-plaintext`.
- Hermetic CI. The test job runs in a user, mount and network namespace
  with loopback only, a read-only HOME bind mount and no pytest cache.
  `tests/test_integrations.py` honours `PHOTOPHORE_TEST_EXPLOITGRAPH_SRC`.
- Upgrade and restore evidence from 0.2.0 and 0.3.0: a 0.2.0 schema fixture,
  tag-built database tests and an encrypted backup, restore and upgrade test
  in `tests/test_schema_migrations.py`.
- Signed release tooling. `scripts/publish-image.sh` signs the pushed image
  digest with cosign by default (set `PHOTOPHORE_COSIGN_KEY` or use keyless;
  `--no-sign` for test builds). `scripts/release-sign.sh` signs and verifies
  the image digest, `SHA256SUMS` and an annotated git tag. Tests are in
  `tests/test_release_signing.py`.
- Phase 1 preparation note `research/2026-12-16-phase1-prep.md` and the Phase
  0 closeout records in `docs/PRODUCTION-READINESS.md` and
  `docs/ROADMAP.md`.
- Design note `docs/design/local-ai-activity.md` for the origin of local
  model API calls, loads and swaps: event kinds, attribution confidence,
  scale limits, privacy boundaries and implementation tickets. Design
  only; no event kind or sensor is registered.
- Phase 1 fixtures and schema drafts: `tests/fixtures/phase1/workflow.json`
  and `workflow.schema.json` with `tests/test_phase1_workflow.py`;
  `tests/fixtures/phase1/local-ai-activity/` with
  `tests/test_phase1_local_ai_activity.py`. Operator decisions are recorded
  in `docs/design/local-ai-activity.md` and
  `research/2026-12-16-phase1-prep.md`. No event kind or app code changed.
- Generic webhook alert channels support any receiver format: `url` or
  `url_file`, `format` `json` (default), `text`, or a JSON `template` body
  with `{{text}}`, `{{title}}`, `{{severity}}`, `{{target}}` and `{{kind}}`,
  and optional HMAC-SHA256 through `secret_file`. Template values are
  JSON-escaped and invalid bodies fail at config load. Docs: `docs/ALERTS.md`.
- Repository automation and triage: issue forms for bugs, features, scanner
  check reports, documentation and usage questions; a `needs-triage`
  workflow; a path labeler; labels kept in `.github/labels.json`; CodeQL for
  Python and JavaScript/TypeScript; dependency review; OpenSSF Scorecard;
  and weekly Dependabot updates for GitHub Actions. The process is in
  `.github/TRIAGE.md`.
- `GET /api/v1/findings` takes `limit`, `offset`, `state` and `severity`, and
  reports `total`, `returned` and `truncated`; `GET /api/v1/events` takes
  `since`, `limit` and `offset`. Unknown filters answer 400 instead of being
  ignored. `GET /api/v1/cases?entity=finding:<id>` lists the cases that link
  that entity, and findings returned by the API carry `confidence` and
  `coverage`.
- `contrib/pi/` has the setup for the Pi coding agent and an extension for case
  handling.
- Case writes over `/api/v1` with `write:cases`: `POST /api/v1/cases/{id}/state`
  (with optional note), `/notes` (`text`) and `/items` (`kind` finding or event,
  `ref_id`, optional note). `POST /api/v1/cases` also accepts optional
  `finding_id` and `note`. Each route uses the limits and audit rows from
  `app/cases.py` and answers 404 for an unknown case, 400 for bad input and
  403 without the scope.

### Changed

- The README, docs index, roadmap, production readiness page and
  photophore.dev status say Microsoft is validating our organization
  identity for Azure Artifact Signing, Apple Developer Program enrolment is
  next, and Windows and macOS agents will ship signed only.
- The console got a quieter, denser pass. The wordmark is uppercase, cyan is
  reserved for one focal element per view, the Learning and sensor pulse rows
  collapse into one telemetry bar with a heartbeat drawer, the sidebar is
  grouped into Triage, Topology, Evidence graph, Privacy suite and System, and
  Overview accounts for every open finding by severity. Alerts can group
  same-second bursts, filter by severity, delivery and text, copy paths and
  ISO timestamps on click, and move with the keyboard (`j`, `k`, `e`, `c`, `/`,
  `?`).

## [0.4.0rc1] - 2026-12-15

Release candidate. It starts the 7-day soak; public release and site claims follow only if the soak passes.

- Admin second factor and API tokens (2026-12-15): the Security page has a
  basic view with the two-step login status and an advanced view with TOTP
  enrolment, recovery codes, the `auth.require_2fa` setting and scoped API
  tokens. TOTP follows RFC 6238 (SHA-1, 6 digits, 30-second step) with the
  secret wrapped under the KEK, replay protection by last counter, 10 one-time
  recovery codes stored hashed, a 5-minute login challenge at step-up, and
  failed codes counted in the sign-in lockout. API tokens use the `pph_`
  prefix, 32 random bytes, a SHA-256 hash and display prefix, explicit scopes
  (`read:findings`, `read:events`, `read:cases`, `read:fleet`, `read:audit`,
  `write:cases`, `write:alerts-ack`), a required 1 to 365 day expiry (default
  90), an optional LAN-only source list, per-address failure rate limit, and
  audit rows for create, revoke, first use and failed use. Tokens work only on
  the new `/api/v1` endpoints and never on HTML pages or session-only POSTs.
  Passkeys stay planned in docs/SECURITY.md.
- Learning mode: a hub that upgrades with data older than 24 hours starts in production with a
  baseline of its existing data, so an upgrade never silently stops its alerts.
- Exposure from WAN port forwards. A new state kind, `net.portforward`, lets a gateway sensor
  (`unifi`, `opnsense`) report each forward; the UniFi sensor reads it from
  `exports.port_forwards_file` (plain rows or the classic `rest/portforward` answer) and re-sends
  unchanged forwards every 20 hours. The ExploitGraph sync marks a host and port with an enabled
  TCP forward `exposure: internet`, so a reachable finding there ranks `high`. Every other
  service stays `internal`.
- The ExploitGraph sync sends a versioned package reference per service (the purl with its
  version, else `name@version`). With ExploitGraph 0.4.0, hosts on different releases each get
  only their own finding.

### Changed
- The ExploitGraph sync checks the `assess` contract: another schema name or a major version
  other than 1 stops the sync in the `error` state with a named reason, and output that is not
  JSON is an error instead of a traceback. 0.3.0 output (no schema key) is read as 1.0.
### Fixed (found on our own hub, 2026-12-15)

Found by running 0.4.0 on our own hub against real Proxmox VE 9.2 nodes.

- Egress: a size-capped fetch of a gzip or deflate response failed with a
  decompress error, because the rebuilt response kept `Content-Encoding` and
  httpx decoded the body twice. Every Proxmox sync failed this way.
- The integrations timer unit allowed `AF_UNIX` only, so hypervisor syncs had no
  network. It now allows IPv4 and IPv6 to loopback and private ranges only
  (`IPAddressDeny=any` plus a private `IPAddressAllow` list).
- The appliance installer made `/etc/photophore` `root:root 0750`, so services
  running as `photophore` could not read configs placed there, such as
  `hypervisors.toml`. It is now `root:photophore 0750`; a rerun fixes an
  existing install.

### Fixed (pre-merge review, 2026-12-15)

- Alert channels and hypervisor endpoints: one bad entry no longer drops the
  valid ones; the bad entry is skipped and reported.
- Hypervisors: a sync now derives findings at once; the integrations timer runs
  due endpoints by `interval_s` as the reserved non-login user `@system`; `client_key_file` gets the same mode and
  symlink checks as `token_file`.
- API tokens behind a local proxy: with `PHOTOPHORE_TRUST_PROXY` set, the source
  list and the failure lockout use the client address from `X-Forwarded-For`,
  read only from a loopback peer. Without it, behavior is unchanged.
- The first alert after an upgrade is classed by the hub's real mode, not as
  learning.
- Hub TLS findings resolve after a certificate renewal; an expiring certificate
  that expires leaves one open finding, not two.
- The findings list sorts in SQL before its 500-row limit, and the dashboard
  links to every high finding instead of showing only five.
- MCP `pending_events` counts every event kind that findings are derived from;
  Strix no-scope target files can be listed and downloaded; hypervisor posture
  findings carry direct confidence.
- Docs: the disk cap, warning and stop-writing path are marked planned; the
  MkDocs not-found link override is removed.

### Fixed (soak day 1, 2026-12-15)
- An integration sync derives findings at once. `vuln.match` findings used to wait for the next
  sensor batch or page view.
- The appliance installs `photophore-integrations.timer` (hourly, no network). Before, nothing ran
  the integrations on an appliance.
- Community scripts download v0.3.0, not v0.1.0. The scanner config they write sets
  `allow_plaintext = true`; without it the scanner refused the plain-HTTP appliance hub and exited.
- Host sensor: a secret-looking variable that points at a file (a name ending in `_FILE`, `_PATH`,
  `_DIR` or `_DIRECTORY`, or a value that is an existing absolute path) is no longer listed as a
  secret name.
- Honeypot egress sample: a reload kept the old hub allowed next to the new one. The file now
  deletes its table before it adds the rules.
- Fleet docs: the artifact push budget (70, then 1 per 10 s) and what to do with many repos.
- `photophore_sdk node join` stored `--ca-file` as typed. A relative path broke every later
  push from the timer. It now stores the absolute path.
- The SDK did not build with setuptools 77 or later: its licence classifier conflicts with the
  PEP 639 `license` expression. The classifier is gone, so `pip install ./sdk` works on a code node.
- `install-appliance.sh` did not restart running services on an upgrade, so the old code kept
  running and new migrations never applied (soak day 1: schema stayed at 2). It now runs
  `systemctl try-restart` after `enable --now`.
- `install-appliance.sh` rewrote `/etc/photophore/photophore.env` on every run, so an upgrade
  dropped TLS, webhook and other settings and the sensors lost the hub. A rerun now keeps the
  file and its values, and changes only a key given as a flag.
- Host sensor README: a wildcard listener or publish on a non-AI port is not a finding; two table
  rows said it was. UniFi README: the install steps copy `photophore_sdk`, which the sensor imports.

### Fixed
- Audit detail redaction is recursive (critique 4.1, 2026-12-15):
  `app/audit.py` `_redact` now masks secret-named keys at any depth in
  dicts, lists and tuples, not only one level deep. Test:
  `tests/test_audit.py::test_redact_masks_secrets_at_any_depth`.
- New-user install (tested 2026-12-14 on clean Debian 13, Ubuntu 24.04,
  Rocky Linux 10, Fedora 45 and Debian 12 VMs): `scripts/install.sh` now
  prints the exact `pip install --require-hashes` command when dependencies
  are missing, names `python3-venv` when the venv cannot be created, and
  points a Python 3.11 host to Docker Compose. QUICKSTART lists the packages
  per distro, shows the dependency step as a normal step, installs Docker
  with the group step, and says where the setup token appears (the
  launcher's terminal; there is no systemd unit).

### Added

- Hypervisor integrations (2026-12-15): read-only GET integrations for
  Proxmox VE, Proxmox Backup Server, libvirt and Incus in
  `app/hypervisors/`. Endpoints live in the operator-only TOML file named by
  `PHOTOPHORE_HYPERVISORS`, one `[[hypervisor]]` block each. API tokens and
  client certificates stay in mode 0600 files, every call goes through
  `app/egress.py` with an egress ledger row, and hosts must be loopback or
  private LAN addresses. Proxmox VE documents a custom `PhotophoreAudit`
  role because `PVEAuditor` lacks Sys.Syslog and `PVESysAdmin` adds
  Sys.Console. Adds asset upsert by MAC or IP, posture findings with fix
  text, change events, syslog and task cursors in the settings table,
  `hv.*` integration event kinds, and basic and advanced views on the
  Integrations page. Incus TLS can pin a certificate sha256 or use a CA
  file. Plan only for XCP-ng, ESXi/vCenter and Hyper-V. Docs:
  `docs/integrations/hypervisors.md`.
- Critique response (2026-12-15): findings carry two dimensions beside
  severity, derived in code with no migration: `confidence` (confirmed,
  likely, possible) and `coverage` (direct, derived, unverified). They
  show in `findings.list_findings`, the MCP finding tools and the finding
  outbox payload. Sort ranks severity, then confidence, then kind.
  `tests/test_certcheck.py`.
- Hub TLS certificate check (2026-12-15): `app/certcheck.py` reads the
  certificate in `PHOTOPHORE_TLS_CERT` and the local CA `ca.crt.pem` beside
  it, and records a `hub.tls` event when the certificate or CA is expired
  or within 30 days of expiry, or when the CA is missing or unreadable. The
  hub turns it into a finding with a plain fix. `tests/test_certcheck.py`.
- Product direction and designs (2026-12-15, docs only): `docs/VISION.md`
  (operator direction, tiers, product question, will-not-become list),
  `docs/design/ai-integrity.md` (Phase 1 and Phase 2),
  `docs/design/endpoint-ai-activity.md` (browser extension, desktop agents,
  sandbox sensor, compliance constraints),
  `docs/design/addon-catalog.md`, `docs/design/vuln-feeds.md`,
  `docs/FEED-SAFETY.md`, `research/2026-12-15-critique-triage.md` and
  `research/2026-12-15-repo-review-flow.md`. `docs/ROADMAP.md` adopts the
  Phase 0 to Phase 5 order and the dated decisions;
  `docs/PRODUCTION-READINESS.md` records the real gate state; `docs/MCP.md`
  documents a low-privilege MCP account.
- Learning mode (2026-12-15): a new install starts in learning for 14 days
  (setting 7 to 30) and stores every event and finding without hiding any.
  Only one never-normal table in `app/learning.py` alerts during learning:
  internet exposure, exposed `.git`, `.env` or backup files, an AI endpoint
  or MCP server without auth on the LAN, a honeypot hit, a validated proof, a
  sensor key failure or tamper, and a broken audit chain. Other findings are
  recorded with delivery `learning` (local inbox only, no channel send).
  Findings in a learnable class are marked learned. At the end of the period
  or after an admin ends it early, `/learning` shows the baseline counts and
  the high and medium findings with accept as normal (suppress with reason),
  keep as a finding, or fix later; `Start production` accepts the baseline.
  Production alerts on a new host, port or service, listener, version change,
  new pair, new finding, learned finding severity change and all never-normal
  classes, and stays quiet on accepted items unless they change. Settings
  extend the period, end it early or go back to learning with a confirm.
  Mode changes and settings write audit rows. A banner shows learning status
  on every admin page, and the Alerts page shows `learning only` delivery.
  State lives in the existing `settings` table. Docs: `docs/LEARNING.md`;
  short section in `docs/QUICKSTART.md`.
- Web exposure checks (2026-12-15): the scanner runs data-only read-only
  GET checks from `checks/web.toml` against HTTP and HTTPS services and
  sends `web.exposure` events, which the hub turns into findings. Checks
  cover exposed `.git`, `.env` (variable names only), backup and dump files
  by magic bytes or SQL markers with a 512-byte ranged GET, directory
  listing, admin apps without login, public API specs, debug endpoints
  (actuator, Django, phpinfo, Werkzeug), credentialed CORS, missing HSTS
  and login frame protection, TLS expiry and self-signed certificates, and
  default page version fingerprints for ExploitGraph. At most 2 requests
  per check, 4 per second per host, a total cap per host per scan, scope
  and `no_probe` enforced, and per-target `scan.web_opt_out`. A random-path
  probe rejects SPA catch-all false positives. Docs: `docs/CHECKS-WEB.md`.
- Strix integration (2026-12-15), optional and local only: `app/integrations/strix.py` imports finished Strix run folders read-only under `integ-strix` as `vuln.validated` events, exports a scoped local target list with an asset sidecar (download only), and documents MCP observer access. Photophore never runs or ships Strix. The findings rule ranks a validated finding above a `vuln.match` on the same asset and lifts high or critical Strix findings to at least high. Doc in `docs/integrations/strix.md`.
- Live center transport (2026-12-15): migration 3 adds the `outbox`
  table, capped at 2000 rows. Stored events, finding changes and alerts
  write an outbox row in the same transaction. `GET /live/stream` sends
  server-sent events with `fastapi.sse.EventSourceResponse`, resumes from
  `Last-Event-ID` and sends a keep-alive comment every 15 s;
  `GET /live/poll` is the JSON fallback. `GET /live` is the live feed page
  with site, severity and topic filters. Every admin page carries a pulse
  strip with each sensor's last contact, data age and stale state, updated
  from the stream. Doc in `docs/LIVE.md`.
- Cases and entity ids (2026-12-15): `app/entities.py` gives stable
  `kind:<row id>` ids for assets, findings, events, alerts, cases and
  sensors, and `assets` rows are filled from `scan.host` and `host.inventory`
  events at ingest. Migration 4 adds `assets`, `cases`, `case_items` and
  `case_notes`. The Cases pages list, open and change cases with CSRF checks
  and a state machine (`open`, `investigating`, `contained`, `closed`), keep
  notes and items, and write each change to `audit_log`. Finding, event and
  alert pages have a tag-to-case form. A case timeline exports as Timesketch
  JSONL and as Markdown with an IP and domain indicator list. See
  `docs/CASES.md`.

- MCP typed read tool registry and need-to-know profiles (2026-12-15): all
  read tools now live in one registry in `app/tools.py` with typed
  arguments, row and byte caps, offset pagination, a `read` tag, and
  provenance on every answer. Server-side profiles in
  `app/mcp_profiles.py`: `local-full` (default), `observer` (counts and
  statuses only) and `cloud-need-to-know` (aggregate counts; no shared
  cases exist on this schema, and IP addresses and hostnames use a keyed
  HMAC pseudonym). A client cannot choose the profile. Every tool call
  appends one JSON line to `<data dir>/mcp-audit.jsonl` with mode 0600.
  Tool descriptions are pinned by full-text SHA-256 in
  `app/mcp_tools_manifest.json`; the server exits with code 2 when a
  description changed without a manifest update and version bump. See
  `docs/MCP.md`.
- Alert channels (2026-12-15): operator-only TOML file
  (`PHOTOPHORE_ALERT_CHANNELS`, mode 0640 or stricter, secrets only in
  `*_file` files). Channel types: Slack, Microsoft Teams Workflows,
  Telegram, ntfy, Gotify, Pushover, Matrix, local signal-cli REST API,
  generic webhook (`json`, `text` or a JSON `template` body; optional
  HMAC-SHA256 with `X-Photophore-Signature` and a 300 s replay window),
  and SMTP email (port 465 TLS or 587 STARTTLS, verified certificate). Per channel `min_severity`, `kinds` and rate limit (default
  10 messages per 10 minutes), with held alerts folded into one digest at
  the window end. Migration 5 adds `alert_deliveries`. Every send is
  ledgered with secrets redacted; message text is plain and escaped per
  channel. `scripts/run_alerts.py --list` and `--test CHANNEL` added, plus a
  channel list with "Send test" on the Alerts page. `PHOTOPHORE_ALERT_WEBHOOK`
  keeps working as one channel. Docs: `docs/ALERTS.md`.
- Numbered schema migrations (2026-12-15): `app/schema.py` runs the
  forward-only files in `app/migrations/`, each in one transaction, and
  keeps the applied number in `PRAGMA user_version`. Migration 1 is the
  0.3.0 schema; migration 2 adds `fleet_artifacts`. An existing database
  without `user_version` is adopted as version 1 with no row change. A
  database from a newer release is refused, and the hub and the ingest app
  do not start on it. `export_sarif.py` and `audit_verify.py` refuse a newer
  schema too; `restore.py` reports the schema version.
- CI `lint` job (2026-12-15): ruff 0.17.6 on `app/`, `sensors/` and `sdk/`
  (default rules E4, E7, E9 and F plus the S rules) and mypy 2.4.1 on the
  modules listed in `pyproject.toml`.

- Console redesign (`docs/brand/BRAND.md`, "Suite palette"): the hub, its
  PWA icons, photophore.dev and the docs site use the PhrourRepograph and
  ExploitGraph ramp and type. Overview gains a "Three truths" strip
  (observed by sensors, declared by PhrourRepograph, reachable by
  ExploitGraph); the sidebar gains an Extensions group with each
  companion's last run state; every page uses one page header; severity
  reads the same on every page; the footer shows the real version. PWA: a
  manifest `id`, shortcuts to Findings and Fleet, a root `/favicon.ico`, new
  icons at every size, and service worker cache `photophore-static-v2`.

- Fleet step 2, code nodes (`docs/FLEET.md`): `POST /ingest/v1/artifact`
  takes a declared inventory or a reach document from an approved code
  node, signed like a batch, size, hash and schema checked. The Repograph
  integration reports port drift over the union of all code nodes'
  inventories, per team, and a code node's wildcard binding covers only its
  own team's hosts. The ExploitGraph integration uses the newest pushed
  reach document when no `reach_path` is set. The SDK adds `node push` with
  `--drop-paths`; `deploy/code-node/` holds the sync script and user timer.
  The Fleet page shows artifacts. Additive: no existing kind or route changed.

### Changed

- The table definitions moved from `app/db.py` and `app/platform_store.py`
  (`SCHEMA`) into `app/migrations/`. `db.init_schema()` is still the one
  start call. Small lint fixes: two unused imports removed and the
  ambiguous name `l` renamed in the host sensor.
- Security policy (2026-12-15): `SECURITY.md` supported versions list
  0.3.x as supported, and 0.2.x as security fixes only until 2027-03-31
  (proposed date).
- Remote sensors and TLS (2026-12-15): `docs/DEPLOY.md`, the installer
  output (`scripts/install.sh`, `scripts/install-appliance.sh`), the env
  examples and the scanner helper config now say plainly that plain HTTP
  on the ingest port is for sensors on the same host only; remote sensors
  use TLS. The wire and config behaviour are unchanged.

## [0.3.0] - 2026-12-14

The `v0.3.0` tag is the merge of PR #43, so fleet step 1 shipped in this
release (moved here from Unreleased on 2026-12-14).

### Upgrade notes

- ExploitGraph 0.3.0 or later is required for advisory matching: the hub
  calls `exploit-graph map-products`. The image carries 0.3.0; a native
  install needs `pip install phrour-exploitgraph>=0.3.0` or
  `PHOTOPHORE_EXPLOITGRAPH_COMMAND` pointing at a 0.3.0 install. An older
  ExploitGraph leaves the sync at `inputs-only` and says why.
- Moving a native install into Docker, or a hub to another host, is
  `scripts/migrate.py export` then `import`; see `deploy/standalone/README.md`.

### Added

- Fleet step 1, node identity (`docs/FLEET.md`): one-time join tokens
  (hash stored, single use, expiry, source allow list), `POST
  /ingest/v1/join` on the ingest app, pending nodes whose batches get 403
  until an admin approves them, `node.heartbeat` with tool versions, and a
  Fleet page with a basic and an advanced view that lists sensors, nodes and
  integrations. The SDK adds `photophore_sdk node join` and `node
  heartbeat`. Additive: no existing event kind, sensor kind or route
  changed.

- Standalone stack, the first fleet role (`deploy/standalone/`): the hub,
  ingest and an alert loop from the published image, with ExploitGraph
  inside it and the host's PhrourRepograph as a local code node.
  `node-sync.sh` runs the four-step trio sync and moves files into the data
  volume with `docker compose exec`; it never opens the hub database. User
  timer units are in the same folder. Not run end to end on a host yet.
- `scripts/migrate.py export|import`: one encrypted bundle (database, KEK,
  TLS files, drops, integration files) moves a hub between a native install,
  the Docker image and an LXC. The bundle uses the backup scheme (hybrid
  X25519 + ML-KEM-768, AES-256-GCM); import checks every file against the
  manifest and the database integrity before it writes, and refuses an
  existing database or a different KEK without `--force`. A drill on the
  a test hub's data on 2026-12-14 moved 13 files and the KEK byte for byte.
- The image installs ExploitGraph 0.3.0 from a vendored, hash-pinned wheel
  (`vendor/wheels/`, `requirements.vendor.lock.txt`) with no network access,
  so the ExploitGraph integration runs inside the container. The image also
  carries `restore.py` and `migrate.py`.

- ExploitGraph owns the product-to-package map. The sync writes the observed
  product and version text to `observed-products.json` and calls
  `exploit-graph map-products`; the 20-entry `PRODUCT_TO_PACKAGE` table, the
  ecosystem map and the version cleaner are removed from hub code. The sync
  summary records the pack version and hash under `product_map`. An
  ExploitGraph without `map-products` leaves the sync at `inputs-only` with a
  reason. See `docs/integrations/exploitgraph.md`.
- PhrourRepograph integration reads Repograph's declared inventory
  (`declared-inventory.json` in the store folder, schema
  `phrour-repograph.declared-inventory` 1.x) and then never opens `graph.db`.
  It compares open ports with the declared Compose host bindings: an open
  port no file declares raises `asset.unlisted` with target `ADDRESS:PORT`,
  and a binding no scanned host answers on is listed in the sync summary and
  in the `asset_drift` MCP tool. With no bindings in the file, port drift is
  off and says so. A bad or unknown-major file is refused with its reason,
  and `graph.db` stays the fallback. See `docs/integrations/repograph.md`.

- Read-only MCP stdio server, `python -m app.mcp`, for both MCP eras
  (2026-07-28 and 2025-11-25). Pair tools appear only when their pair is
  active. See `docs/MCP.md`.
- The scanner probes a 2026-07-28 MCP server with one `tools/list` request
  and keeps the older `initialize` then `tools/list` path as a fallback.
  `mcp-approve` pins the tool set it read; a later change raises a high
  `scan.diff` event until the operator approves the new set. See
  `docs/sensors/scanner.md`.
- Scanner checks run against checked-in positive and negative fixtures.
  `verify-checks` fails a check without both, and the suite fails a check
  with no fixture. See `sensors/scanner/README.md`.
- SARIF 2.1.0 export for findings, `python3 scripts/export_sarif.py`, with
  severity, state and output options. The export reads the database and
  never writes it. See `docs/SARIF.md`.
- The host sensor hashes every file in a watched skill directory, not only
  `SKILL.md`, and reports each added, changed or removed file as one medium
  event. See `docs/sensors/host.md`.
- ExploitGraph bridge: `packages.json` carries `ecosystem` and `purl` for a
  package with a known ecosystem, so ExploitGraph can match by purl or
  ecosystem instead of by name alone. An older ExploitGraph ignores both keys.
- ExploitGraph bridge: each `vuln.match` event carries the finding's
  `match_trace` (observed package, advisory, every version comparison, the
  verdict and the comparator limit), clipped to the event body limit. A result
  from an ExploitGraph without the trace still raises the event, and the run
  summary carries a note.

### Fixed

- The integration manifest reported `Apache-2.0` for both first-party
  integrations. Each module now states its own licence, so PhrourRepograph
  reports `LicenseRef-Proprietary`.

## [0.2.0] - 2026-12-12

Security hardening release. It starts the Phase 0 production work: sessions,
TLS, secrets at rest, audit, backups and the supply chain. Read the upgrade
notes before you update a live install or a sensor.

### Upgrade notes

- Sensors: set every sensor key file to mode 0600. A sensor now refuses a
  key file that group or others can read.
- Sensors: a sensor refuses a plain `http://` hub URL that is not loopback.
  Switch it to `https://` with `ca_file`, or set `allow_plaintext = true`.
- Hub: the first start creates a key-encryption key (KEK) at
  `~/.config/photophore/hub.kek`, `PHOTOPHORE_KEK_FILE` or
  `$CREDENTIALS_DIRECTORY/photophore.kek`, and wraps every stored secret.
  Back up `data/` before you update, and back up the KEK apart from the
  database. The migration only goes one way.
- Hub: admin sessions end after 10 idle minutes and user sessions after 15;
  every session ends after 12 hours. Over TLS the cookie is renamed to
  `__Host-photophore_session`, so users sign in once more.
- Hub: a new install prints a one-time setup token to the server log, and
  `/setup` asks for it.
- New and changed passwords need 15 characters. Existing passwords still
  work.

### Security

- Content-Security-Policy with a per-request script nonce,
  `frame-ancestors 'none'`, nosniff, `Referrer-Policy: no-referrer`,
  Permissions-Policy and COOP on every response. HSTS goes out over TLS
  only.
- Sign-in lockout after 10 failures in 15 minutes per username, plus a
  per-IP limit for non-loopback clients. Admins can unlock an account.
- Native TLS 1.3 for ingest and the hub with `PHOTOPHORE_TLS_CERT` and
  `PHOTOPHORE_TLS_KEY`, and a local CA tool, `scripts/photophore_ca.py`.
  On OpenSSL 3.5 or later the key exchange is hybrid X25519MLKEM768. All six
  sensors accept `https://` hub URLs with a pinned `ca_file`.
- Secrets at rest: sensor keys, the CSRF server secret and user secrets are
  wrapped with AES-256-GCM under a KEK that lives outside the database.
  `scripts/keys.py status` and `rewrap`.
- Sensor key rotation from the sensors page, with a 24-hour overlap for the
  old key.
- Tamper-evident audit log: 18 admin and account actions in a SHA-256
  hash chain, with SQLite triggers that refuse UPDATE and DELETE, an admin
  page at `/audit`, and `scripts/audit_verify.py`.
- Encrypted backups to a recipient key the hub cannot read: hybrid X25519
  plus ML-KEM-768, HKDF-SHA-384 and chunked AES-256-GCM.
  `scripts/backup.py --keygen DIR` and `scripts/restore.py`.
- Sensor key files go through one SDK reader that refuses symlinks,
  non-regular files and group or other permission bits.
- Drops: one atomic statement claims a download slot, and new drops use
  600,000 PBKDF2 iterations. Old drops keep their stored count.
- Appliance systemd units drop all capabilities and add
  `SystemCallArchitectures=native` and `ProtectProc=invisible`. The backup
  unit has no IP network.

### Supply chain

- `requirements.lock.txt` and `requirements-dev.lock.txt` pin every
  package with sha256 hashes, and the image installs with
  `--require-hashes`.
- New `security.yml` workflow: pip-audit on the lock, Ruff bandit rules on
  `app/` and `sensors/`, and gitleaks over the full history.

### Console and integrations

- New console design: a compact sidebar with line icons, an overview with
  one readout strip, a sensor chain, a findings queue and a privacy index,
  and card rows for findings, alerts and events on phones and tablets.
- Installable app: favicon, app icons, a web app manifest and a service
  worker that caches static files only and never caches a page or an API
  response.
- The integrations page shows the four pair features: observed inventory
  and asset drift (Photophore and Repograph), network advisory matching
  (Photophore and ExploitGraph), code evidence on advisories (Repograph and
  ExploitGraph), and the evidence chain (all three). `vuln.match` events
  carry the code evidence level and the SEF record hash.
- Prometheus and Wazuh bridges as out-of-process `ext` sensors.

## [0.1.0] - 2026-12-12

First public release.

### Privacy modules

- Scorecard: password breach check in the browser (HIBP k-anonymity, only a
  5-character hash prefix leaves), password strength, WebRTC local address
  exposure, fingerprint surface, email breach check with your own HIBP API
  key, and SPF and DMARC posture for your domain.
- Sanitize: strip JPEG and PNG metadata and redact images in the browser.
  Files never upload.
- Drop: end-to-end encrypted file links (AES-256-GCM in the browser), with
  key links or password links, expiry and download caps.
- Optout: a people-search broker list with status tracking and generated
  opt-out letters.
- Watch: email breach and domain DNS change checks, from the UI or
  `scripts/run_watch.py`.
- Egress ledger: every outbound server call goes through `app/egress.py`
  and is shown in the UI.

### Platform

- Hub: sensor registry with per-sensor keys and source allow lists, events
  page, scan ledger page and sensors page, admin only.
- Ingest app (`scripts/run_ingest.py`): `POST /ingest/v1/events` with
  HMAC-SHA256 signed batches, timestamp and nonce checks, a body cap, a
  batch cap and rate limits, and `GET /metrics` for Prometheus with a bearer
  token. Binds 127.0.0.1 or one private LAN address, never a wildcard or a
  public address.
- Scanner sensor (`sensors/scanner/`): scoped nmap discovery with a deny
  list and `no_probe` ports, read-only AI service checks (llama-swap,
  llama.cpp server, Ollama, LM Studio, vLLM, Open WebUI, ComfyUI, KoboldCpp,
  LocalAI, text-generation-webui, MCP HTTP endpoints and a generic
  OpenAI-compatible check), snapshot diffs, a local outbox and signed push
  to the ingest app, and a systemd service and timer.
- Host sensor (`sensors/host/`): listening sockets with owners, AI
  processes, secret variable names only (values never leave, and secret
  argv values are redacted), Docker published ports and UFW rules. Runs as
  root with three capabilities, read-only.
- Prometheus bridge (`sensors/prometheus/`): read-only target health and
  fixed PromQL checks, one finding per target or check identity, recovery
  clears, bounded input and no inbound port.
- Wazuh bridge (`sensors/wazuh/`): Wazuh Integrator alerts as `ext.finding`
  events, per-agent and per-rule dedupe, optional TTL clear, an explicit
  operator clear and a serialized outbox for concurrent alerts.
- Honeypot sensor (`sensors/honeypot/`): decoy Ollama, OpenAI-style and LM
  Studio APIs, an MCP JSON-RPC endpoint with decoy tools, canaries, decoy
  keys, capped bodies, rate limits and a local outbox.
- Findings: one tracked list with severity, evidence links, a plain fix,
  resolve, suppress and reopen; derived from scan diffs, AI exposures, host
  exposures, vuln matches and decoy hits, with a watermark and no severity
  downgrade.
- Integrations: ExploitGraph (offline OSV snapshot, reachability matches)
  and PhrourRepograph (observed inventory import), each with its page,
  sync, settings and run log. ExploitGraph accepts an optional
  PhrourRepograph reach document (`PHOTOPHORE_EXPLOITGRAPH_REACH_PATH`):
  findings and `vuln.match` events carry the code evidence level.
  Contract: `docs/integrations/exploitgraph.md`.
- Connector SDK: versioned `connector.json` manifest, offline validator and
  file-hash check (`python3 -m photophore_sdk verify`), contract constants,
  a reference manifest for the arr-guard example, and manifest chips on the
  Integrations page. Existing event kinds, HMAC signing and the two built-in
  integrations are unchanged.
- Blueprint, roadmap and the Security Onion comparison in `docs/`.

### Packaging and project

- `Containerfile` and `compose.yaml` for the hub and the ingest app: non-root
  user, data in a named volume, hub on 127.0.0.1:8420 and ingest on
  127.0.0.1:8421 by default.
- Production Docker image: OCI labels and a version build arg, no tests or
  `.git` in the image, a login-page health check. Published-image compose
  file `deploy/docker/compose.published.yaml` for
  `docker.io/ttindall/photophore`, and `scripts/publish-image.sh` for a
  multi-arch build with optional SBOM and provenance. The first public image
  was pushed on 2026-12-12 as `0.1.0` and `latest`, with SBOM and provenance
  attestations. Host, backup and rollback notes are in
  `deploy/docker/README.md`.
- CI on Python 3.12 and 3.13 with the node-based browser tests, actions
  pinned by commit SHA.
- `SECURITY.md`, `CONTRIBUTING.md`, issue templates and a pull request
  template.
- Apache-2.0 license.
