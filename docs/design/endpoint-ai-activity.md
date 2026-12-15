# Endpoint AI activity add-on design

Status: design only, 2026-12-15. No code is built. The endpoint agents and
the browser extension stay design only until the Phase 0 gates close
(decision 2026-12-15). This document is a design constraint list, not legal
advice.

## Goal

Give an organization an AI usage inventory with parity to commercial tools.
Checked on 2026-12-15 with `web_search`: Harmonic Security covers a browser
extension, an endpoint agent and an MCP gateway, monitors prompts, agent
actions and data flows in context, and deploys through Intune, Jamf, Kandji
or Group Policy. Photophore's version keeps metadata in Photophore's own
format and pushes signed events to the organization's own hub.

The endpoint add-on covers AI desktop and coding tools, for example Claude
Desktop, Claude Code, Cursor and local agent runtimes. It reports which tools
and MCP servers they use, tool calls, and file and network effects. Metadata
first.

## Shape: independent add-ons, never in the core hub

Decision 2026-12-15: AI usage monitoring at the endpoint and browser level is
an add-on, never part of the core hub install. It ships as independent
repositories, not inside Photophore:

- One browser extension for web AI usage.
- One desktop agent each for Linux, macOS and Windows, for full coverage.
- An optional sandbox monitoring sensor for containers, VMs and sandboxed
  agent processes.

Each add-on pushes signed events to the hub like any other sensor and uses
Photophore as its hub. The desktop agents are one Go codebase with small
static signed binaries (decision 2026-12-15). The hub and the sensors stay
Python. Linux ships first; macOS and Windows are the stretch target because
most organizations run them.

Working names, proposals only: `photophore-web-ai`, `photophore-agent-linux`,
`photophore-agent-macos`, `photophore-agent-windows`, and
`photophore-sandbox`. The operator chooses final names.

### The core hub stays free of collection code

Decision 2026-12-15: an organization that must meet EU or other compliance
rules must be able to run Photophore with the AI usage monitoring add-on
completely absent, not only turned off.

- The core hub contains no endpoint or browser usage collection code and no
  hidden default.
- The hub accepts add-on event kinds only after an admin enrols an add-on.
  A hub with no add-on enrolled refuses those kinds (exit test below).
- The core hub alone is documented as usable and compliance-friendly. The
  data the core hub itself collects is listed in "What the core hub
  collects" below, so a data protection impact assessment can be written
  without the add-on.

## What each add-on observes

### Desktop agent per OS

| Surface | Linux | macOS | Windows |
|---|---|---|---|
| Process start and exit of known AI tools | `/proc` polling (first) or eBPF (later) | Endpoint Security framework entitlement, or `ps` polling | ETW process provider, or WMI polling |
| Tool and MCP config presence and hash | File hash of known config paths (never contents) | Same with macOS paths | Same with Windows paths |
| Local socket and connection events of AI processes | `/proc/net` plus socket inode match | `lsof`/Network Extension (later) | GetExtendedTcpTable with owner PID |
| File writes by AI processes | fanotify or polling of metadata | FSEvents metadata | ReadDirectoryChangesW metadata |
| Model use | Local service API metadata (model id) | Same | Same |

Linux first with polling and procfs only, because it needs no kernel module
or entitlement. eBPF is a later optional path in the advanced tier.

### Browser extension

Web AI usage on supported browser tabs: the tab host matched against an
allowlist of AI service domains, session start and end, request counts,
bytes, and whether a paste or file upload event happened. A paste event is
recorded as a count and size range, never its text. The extension reads no
page text or request body in metadata mode.

### Sandbox monitoring sensor

What can be seen from outside a sandbox, by design:

| Sandbox type | Visible from the host | Not visible |
|---|---|---|
| Container (Docker, Podman) | Lifecycle via runtime events, image digest, mounts, published ports, cgroup network counters and conntrack flows, process list on the host namespace | Syscalls inside the container beyond host-visible process and file metadata |
| VM (KVM, Proxmox, libvirt, Incus) | VM lifecycle, disk and NIC config from the hypervisor API, host bridge flows, guest agent presence | Guest process and file activity unless a guest agent reports it |
| gVisor (`runsc`) | Sandbox start and stop, OCI bundle digest, host-side filesystem and network effects, Sentry logs if enabled | Guest syscall arguments; the Sentry intercepts them inside the sandbox |
| firejail / bubblewrap | Process tree and namespaces from the host, mounted paths, seccomp policy hash | Calls after the filter; no payload |

The sensor states what it cannot see in every result through the
`not_checked` field. A missing engine (no runtime socket, no hypervisor
access) is a visible warning, never a silent clean result.

## Event kinds

All events use the hub's internal schema and map to OTel GenAI attribute
names and OCSF classes on export (decision 2026-12-15). Add-ons use the same
names where they fit.

| Kind | Emitted by | Fields (metadata only) |
|---|---|---|
| `addon.health` | every add-on | add-on id, version, manifest hash, policy hash, collection mode (metadata or content), last push time |
| `ai.app_session` | desktop agent | app id, app version, OS user id hash, session id, start and end time, model id and digest if known, MCP server list hash |
| `ai.tool_call` | desktop agent or MCP proxy | agent id, parent agent id, session id, tool server, tool name, schema hash, call id, authorization result (allowed, denied, unknown), execution result (ok, error, timeout), duration, model id |
| `ai.mcp_server` | desktop agent | server name, transport (stdio, http), config hash, approved state, changed fields count |
| `ai.file_effect` | desktop agent | path prefix hash, extension, operation (create, modify, delete), size, process id, no content |
| `ai.network_effect` | desktop agent | destination domain, port, protocol, bytes in and out, first-seen flag, process id |
| `ai.web_use` | browser extension | AI service host, tab session id, requests count, bytes, paste or upload event count and size range |
| `ai.consent_notice` | desktop agent, extension | notice shown or acknowledged, policy id, capture mode |
| `sandbox.event` | sandbox sensor | runtime type, sandbox id, image or bundle digest, event (start, stop, mount, network, file), no payload |

## What is never collected by default

- Prompts, pasted text, page text and model outputs.
- File contents.
- Tool arguments and tool results.
- Passwords, keys, tokens and cookies.
- Screen content, keystrokes and clipboard text.
- Full URLs with query strings.
- Email addresses and usernames in clear: hashes with a per-site key only.

On every tier, content capture is off by default (decision 5, 2026-12-15).
An organization admin can enable it per policy only with a visible notice on
the endpoint, an audit row per change and a retention limit.

## Add-on contract (third-party buildable)

Reused by [addon-catalog.md](addon-catalog.md).

1. Manifest. A signed JSON manifest: name, publisher, version, event kinds
   it emits, permissions, data it collects, licence, minimum hub version,
   homepage and release hash. The hub verifies the signature and refuses an
   unsigned or changed manifest.
2. Enrolment. An admin selects the add-on in the hub and confirms the
   permissions and collected data screen. The hub creates an enrolment with
   an id and a write-only HMAC key shown once (same pattern as a sensor
   key). Event kinds are refused until enrolment completes.
3. Signing and transport. Events are batched and signed like the existing
   sensors: HMAC-SHA256 over timestamp, nonce and body; TLS 1.3 with the
   hub CA file; local outbox when the hub is down. Later, hybrid Ed25519 plus
   ML-DSA-65, per the roadmap Phase 2.
4. Version check. The add-on sends `addon.health` on start and every 15
   minutes. The hub checks version and manifest hash, accepts only the kinds
   named in the manifest, and raises a finding on a changed manifest or a
   version below the minimum. An update with new permissions needs a new
   enrolment approval.
5. Fail open. The add-on never blocks a tool call when the hub is down. It
   buffers events in a capped outbox and drops the oldest. Blocking is only
   an advanced-tier, opt-in policy and must not be the default (decision 4,
   2026-12-15).

## Compliance constraints (design by the stricter rule)

Decision 2026-12-15: one product works in both the EU and the US. Design for
the stricter rule by default; an organization relaxes it only where its law
allows. This section is a design constraint list, not legal advice. Sources
were checked with `web_search` on 2026-12-15. Anything not confirmed is
marked unverified.

- GDPR: lawful basis (usually legitimate interest with a balancing test),
  data minimisation, purpose limitation, storage limitation, transparency
  and a DPIA for systematic employee monitoring. Article 88 lets member
  states add stricter employment rules. Sources: gdpr-info.eu Art. 88;
  currentware.com GDPR DPIA guide; igdpr.eu employee monitoring guide
  (found 2026-12-15).
- EU AI Act: workplace emotion recognition is prohibited under Article
  5(1)(f); HR and work monitoring uses can be high risk under Annex III.
  Regulation (EU) 2026/1744 (Digital Omnibus on AI), published 24 July 2026,
  moved the high-risk deadlines to December 2027 and August 2028; two new
  prohibitions apply from 2 December 2026. Sources: regulation-ai.eu;
  europarl.europa.eu legislative train; csa research note (found
  2026-12-15). Exact scope for a usage inventory is unverified until legal
  review.
- Works council or employee consultation: required where national law says
  so. Germany BetrVG section 87 gives co-determination over monitoring
  technology, and section 80 an information right. Source: Covington PDF
  "Works Council Rights in AI Implementation Projects", July 2026; Orrick
  article (found 2026-12-15). The product must let the employer record that
  consultation happened.
- US ECPA and the Stored Communications Act: consent from a party to the
  communication is the common basis for company systems; personal
  third-party accounts stay protected even on a company device. Sources:
  batesonlaw.com; ADP workplace monitoring guide (found 2026-12-15).
- State monitoring notice laws: New York Civil Rights Law section 52-c
  requires prior written notice acknowledged by the employee; Connecticut
  section 31-48d requires prior written notice or a posting. Sources:
  pullcom.com; privacylawnetwork.com (found 2026-12-15). One source also
  lists Delaware and Maine (bracton.org, found 2026-12-15); those two are
  unverified against the statute.
- CCPA/CPRA: the employee-data exemption expired on 1 January 2023, so
  notice at collection, right to know, delete and correct apply to employee
  data. Sources: calawyers.org; laborcenter.berkeley.edu (found 2026-12-15).

### Defaults that follow from compliance

- Metadata only unless a policy enables content capture.
- Visible notice on the endpoint: the agent and the extension show a stable
  notice and record `ai.consent_notice`. The default is a visible banner and
  a recorded acknowledgement per organization policy.
- Per-policy content capture with an audit row for every change and a
  retention limit (decision 5, 2026-12-15).
- Data stays on the organization's own hub. No telemetry, no cloud service.
- Export and delete per user: an admin can export one user's events and
  delete them, with an audit row, for data subject access and erasure.
- Consultation record: the policy page carries fields for the lawful basis,
  the DPIA reference and the works council or consultation note. No
  monitoring policy starts until the admin fills them.

### What the core hub collects (DPIA scope without the add-on)

Core Photophore collects: network observations (open ports, banners, DNS
and flow rollups), AI service exposure (versions, models, model digests,
MCP tool lists read without tool calls), host config hashes (instruction and
config files, never contents), scoped scan targets, honeypot request
metadata, sensor health and the audit log. Without an add-on enrolled, it
collects no endpoint usage, browser history, tool calls, prompts or file
contents.

## Tiers

- Basic: metadata only. Browser extension or desktop agent, default policy.
- Intermediate: per-policy controls, retention, export by user, sandbox
  sensor for containers.
- Advanced: content capture opt-in per policy with visible notice and audit,
  eBPF and hypervisor depth, fail-open blocking policy, signed evidence and
  delegated admin.

## Ticket list

1. Add-on contract and manifest schema in the hub (shared with addon-catalog).
   Exit: an admin enrols an add-on, sees its permissions, and its events
   land in `events`.
2. Refuse unenrolled add-on kinds. Exit test: a hub with no add-on enrolled
   refuses `ai.tool_call` with an `unknown kind` or `not enrolled` error and
   writes no event.
3. Desktop agent, Linux, Go skeleton: process start and exit of known AI
   tools, config hashes, `addon.health`. Exit: seeded AI tool start produces
   `ai.app_session`; contents never appear in the payload.
4. Desktop agent, Linux: local model use and network effects. Exit:
   connection from an AI process produces `ai.network_effect` with domain
   and port only.
5. MCP config inventory and `ai.tool_call` through an optional MCP proxy or
   client hook. Exit: one seeded tool call yields one event with tool name,
   schema hash, authorization result and call id, no arguments.
6. Browser extension (Chromium first, Firefox next): `ai.web_use`. Exit: one
   seeded chat start yields counts only; a paste yields count and size
   range only.
7. Sandbox sensor: containers first, runtime events and flows. Exit: a
   seeded container reports digest, mounts and flows, and names what it
   cannot see.
8. Policy page with compliance fields and content capture opt-in. Exit:
   enabling content capture writes an audit row and shows a notice; turning
   it off is immediate.
9. Export and delete per user. Exit: export contains one user's events;
   delete removes them and writes an audit row.
10. Add-on status page and version check. Exit: old version or changed
    manifest raises a finding.
11. Desktop agent, macOS and Windows. Exit: signed binaries install, start
    and push `addon.health`; unsigned builds are refused by the installers.
