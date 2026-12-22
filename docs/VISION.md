# Vision

Status: 2026-12-15. This page states the product direction the operator set on
2026-12-15. Every numbered line below is a decision dated 2026-12-15.

## What Photophore is

Photophore is SIEM-capable, built for local AI operations: the security
layer for agents that work for people, on their behalf, on their own
machines. It is not a general SIEM, and it is more than one. It serves SOC
operators, security professionals and enthusiasts, homelabs, small
organizations and later large ones. Organizations now have many AI fronts at
once, and Photophore shows what each one exposes, runs and changes.

## The product question

Can Photophore establish what AI components were present, what was approved,
what actually executed, which identity authorized it, and what happened
afterward?

The answer has five parts: infrastructure, artifacts, identity, execution and
impact. Integrity, provenance and behavioral safety are different properties.
A matching hash never makes a model safe.

## Who it serves and the three tiers

One product, three configurations, low end to high end:

- Basic: the everyday user. Safe defaults and plain language.
- Intermediate: the team or homelab that adds sensors, nodes and
  integrations.
- Advanced: full integration, custom features, add-ons and a hardened
  posture up to military-grade practice: separation of duties, least
  privilege and signed evidence.

Photophore is the LAN hub that teams feed: code nodes with PhrourRepograph,
the security team with ExploitGraph, the SOC with Strix. The full stack runs
on one box, or as a hub plus nodes. The scanner and honeypot are optional
advanced installs.

## Areas of coverage

- Safe operations.
- Monitoring of sandboxed AI agents.
- Review and logging of AI operations: what agents used, sent, ran and
  wrote.
- Validation of locally made AI code and products before they ship.

## Observe first

Photophore observes and alerts by default. Blocking is only in the advanced
tier, opt-in per policy, and add-ons fail open when the hub is down.

The privacy rule holds on every tier: metadata and hashes by default. The hub
never captures prompts, pasted text, file contents or tool arguments by
default. An organization admin can enable content capture per policy only
with a visible notice on the endpoint, an audit row per change and a
retention limit.

## Repo review before install

A user pulls a repository and checks it before installing it. Repograph alone,
ExploitGraph alone, or Photophore alone each gives a useful answer. Any pair
gives more. All three give the most. No tool requires another.

The entry point is `phrour-repograph review <url>`. It clones into a
sandboxed temporary directory and never runs repository code: no install, no
build scripts, no hooks. It calls ExploitGraph if installed and pushes to a
hub if configured. The full flow and combination matrix are in
`research/2026-12-15-repo-review-flow.md`.

## Endpoint AI activity and the compliance rule

Endpoint and browser AI usage monitoring is an add-on, never part of the core
hub install. Its independent repositories are one browser extension and one
desktop agent each for Linux, macOS and Windows. The desktop agents are one
Go codebase with small static signed binaries; the hub and sensors stay
Python. Linux comes first; macOS and Windows are the stretch target for
organizations.

An organization that must meet EU or other compliance rules must be able to
run Photophore with the AI usage monitoring add-on completely absent: not
installed, not only turned off. The core hub holds no endpoint or browser
usage collection code. The hub accepts add-on event kinds only after an admin
enrols an add-on. The docs state what the core hub itself collects (network,
services, AI endpoints, MCP definitions, host config hashes) so a data
protection impact assessment can be written without the add-on.

The add-on design is `docs/design/endpoint-ai-activity.md`. Its defaults
follow from compliance: metadata only, visible notice on the endpoint,
per-policy content capture with audit and retention limits, data on the
organization's own hub, and export and delete per user.

Dated note, 2026-12-16: local model service activity on a model host is
separate from endpoint and browser usage monitoring. The design in
`docs/design/local-ai-activity.md` covers an optional first-class sensor
that records metadata for local model API calls, loads and swaps. It stays
outside the hub install until the Phase 0 gates close. If an organization
treats local client process metadata as endpoint monitoring, the note puts
those kinds behind add-on enrolment.

Dated note, 2026-12-21: that sensor is built (`sensors/ai-activity/`), first
for llama-swap. For a data protection impact assessment: a hub with no
`ai-activity` sensor registered collects none of this. With one, the hub
stores, per caller of a local model, the program, its arguments without
secrets or free text, user id, working directory, unit, parent processes and
source address, plus model names, times and counts. It stores no prompt, answer
or tool argument, and refuses an event that carries one. `hash_paths = true`
replaces paths with keyed hashes and drops the arguments.

## Add-ons

The product has two layers: the main stack (Photophore, PhrourRepograph,
ExploitGraph), shown first on the site, then add-ons. The first catalog
entries are the add-ons that exist today: scanner, honeypot, Strix import,
and the hypervisor integrations (Proxmox VE, PBS, libvirt, Incus). Later come
the AI usage add-ons and third parties.

- Publishers: Phrourios only at first ("official"), then reviewed third
  parties ("verified"). Never unreviewed uploads.
- Trust: every add-on has a signed manifest, a signed release and a pinned
  hash per version. The hub shows permissions and collected data before
  enrolment and refuses unsigned or changed add-ons.
- Distribution: a static signed index on photophore.dev plus a read-only
  catalog page in the hub. The hub works fully offline and can use a local
  mirror. No install button fetches code from the internet by itself.
- Payment: free and official add-ons only before 1.0. Paid add-ons and
  revenue share come later as a separate business decision.

Design: [docs/design/addon-catalog.md](design/addon-catalog.md).

## Vulnerability feeds

All three products get an opt-in live vulnerability feed update, off by
default, from NIST NVD, the CVE List, CISA KEV, EUVD for EU parity, and FIRST
EPSS as a score only. Bulk mode is the default, so no inventory leaves the
machine. Design: [docs/design/vuln-feeds.md](design/vuln-feeds.md); safety
page: [FEED-SAFETY.md](FEED-SAFETY.md).

## What Photophore will not become

- No general EDR.
- No packet platform.
- No cloud service.
- No AI firewall that blocks every call.
- No rushed multi-tenant MSP mode: one site per instance through 2027 H1.

Photophore is SIEM-grade detection and correlation for AI operations, fed by
other tools. It consumes established tools (Prometheus, Wazuh, Suricata,
Sigma) and correlates their evidence. The longer list is under "Not doing" in
[ROADMAP.md](ROADMAP.md).

## Release path and gates

Feature freeze after the 2026-12-15 branches until the Phase 0 gates close:
TOTP, TLS default for remote sensors, signed releases, upgrade and restore
test, and a passed 7-day soak. The endpoint agent and the browser extension
stay design only until then.

Release path, 2026-12-15: merge to Forgejo today, deploy the dogfood hub, tag
`v0.4.0-rc1`, put the soak hub on rc1 for a new 7-day soak, publish to GitHub
and update public site claims only after that soak passes.

Release gate, 2026-12-15: after learning, a home LAN in production mode
averages 1 or fewer alerts per day that are not never-normal, over the soak.

1.0 waits for an independent external security review, booked after v0.4
soaks clean. Gates and proof are in
[PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

Dated note 2026-12-16: the Phase 0 engineering gates are closed: TOTP, TLS
default for installers and remote ingest, 0.2.x and 0.3.0 upgrade and
restore tests, hermetic CI and signed-release tooling. Remaining are the
7-day soak, the external review, release-time signing and an LXC restore
drill. Phase 1 preparation is in
[research/2026-12-16-phase1-prep.md](https://github.com/Phrourios/photophore/blob/master/research/2026-12-16-phase1-prep.md).

Code-signing status, 2026-12-16: Microsoft is validating our organization
identity for Azure Artifact Signing. Apple Developer Program enrolment is
next. Windows and macOS agents will ship signed only.
