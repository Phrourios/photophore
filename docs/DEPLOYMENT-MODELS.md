# Deployment models

Photophore runs as one hub plus nodes and sensors that feed it. The hub
finds, records and shows. Sensors and code nodes send one way. You choose
one path for the site, then add optional parts by tier.

## Choose a deployment model

| Model | What runs | Best for | Requirements |
|---|---|---|---|
| Full stack on one device | Hub, ingest app, and the host sensor on one box. Use the Docker standalone compose file or one LXC | Home lab, first install, one site with one or two machines | 2 cores, 1 GB RAM, 8 GB disk. See [Hardware and sizing](HARDWARE.md) |
| Hub on the LAN | Hub and ingest app on a small LXC, Docker host or appliance installer. Sensors, code nodes and review nodes on other machines feed it over the LAN | Teams, several machines, separate duties | A private LAN address for the ingest app, Tailscale or an SSH tunnel for console access |

**Recommended: the hub on the LAN.** Put the hub on a small always-on box.
Add sensors and nodes where the work happens. A home lab can start with the
full stack on one device and move to a hub-on-LAN later with
`scripts/migrate.py` (one export, one import).

PhrourRepograph and ExploitGraph run on the machines that do the coding.
A code node pushes derived documents only: declared inventory and reach
documents. Source code never leaves the machine, and the hub never stores
it. **Photophore never needs to be on a code machine.**

Ports and firewall rules are in [Deployment plan](DEPLOYMENT.md#ports-and-firewall).
The install steps are in [Quickstart](QUICKSTART.md) and
[Install and run](DEPLOY.md).

## Separation of duties

This is a design rule. Each group runs the tool for its own job and gets
the evidence it needs from the hub. Roles stay separate where possible:
one person can hold two roles in a small team, but the tools and the keys
do not merge.

<img class="diagram" src="brand/separation-of-duties.svg" alt="Development team runs PhrourRepograph code nodes and sends declared inventory and reach documents to the hub. Security team runs Photophore and ExploitGraph review nodes. Internal SOC runs Photophore and optional local Strix import.">

| Role | Runs | Sends to the hub | Never does |
|---|---|---|---|
| Development team | PhrourRepograph code nodes on coding machines | Declared inventory and reach documents, with paths dropped by `--drop-paths` | Share source code, run the hub, or hold hub keys |
| Security team | The Photophore hub, its sensors, and ExploitGraph review nodes | Sensor events, findings, advisory matches | Run code nodes or read source code |
| Internal SOC | The Photophore console, cases, MCP profiles, and optional local Strix import | Case notes, share links and Strix run imports | Run Strix from the hub, or receive full-access MCP |

## Tiers

Pick the tier that matches the job. Each tier adds to the one before it.

| Tier | Who | Adds | View |
|---|---|---|---|
| Basic | Home or small user | The hub, the ingest app and the host sensor | Basic view |
| Intermediate | Small team with coding and security staff | ExploitGraph, PhrourRepograph code nodes, alert channels | Basic view plus integrations |
| Advanced | Internal SOC | Scanner sensor, honeypot sensor, fleet nodes, cases, MCP profiles, Strix import | Advanced view |

### Basic

The hub and the host sensor. The host sensor reads local sockets, AI
processes, Docker publishes, UFW rules and agent config hashes on the
machine that runs the AI stack. You get findings, events and the sensor
pulse. This tier needs no integration and no second machine.

### Intermediate

Add the tools that turn findings into context and action:

- **ExploitGraph** matches observed versions against advisories.
- **PhrourRepograph code nodes** push declared inventory from each
  developer machine, so the hub reports port drift per team.
- **Alert channels** copy alerts to Slack, Teams, Telegram, ntfy,
  Gotify, Pushover, Matrix, signal-cli, a generic webhook or SMTP email.
  See [Alert channels](ALERTS.md) and [Fleet](FLEET.md).

### Advanced (SOC)

The scanner sensor, the honeypot sensor, fleet nodes, cases, MCP profiles
and the local Strix import. The scanner and the honeypot stay in this
repository, but they are optional small installs for experienced users.

- The **scanner** discovers hosts and runs read-only AI and web exposure
  checks. It sends probes on your network. See
  [Scanner](sensors/scanner.md) and [Web exposure checks](CHECKS-WEB.md).
- The **honeypot** answers like a decoy LLM API on the LAN and records
  every session. See [Honeypot](sensors/honeypot.md).
- **Fleet nodes** enroll with a one-time join token and send signed
  batches. See [Fleet](FLEET.md).
- **Cases** group findings, events and alerts with a timeline. See
  [Cases](CASES.md).
- **MCP profiles** give an agent read-only access under `local-full`,
  `observer` or `cloud-need-to-know`. See [MCP server](MCP.md).
- **Strix import** reads finished Strix run folders read-only. See
  [Photophore and Strix](integrations/strix.md).

#### Who should not install the scanner or the honeypot

Do not install the scanner if you cannot write a scope file for networks
you own and may assess. It sends probes, and a wrong scope reaches devices
you do not control. Do not install it on a network you share with others
or cannot deny devices on.

Do not install the honeypot on a production host, a shared network or a
guest network. Nothing should ever talk to it, and it must run on its own
isolated LAN address. It is a decoy, not a production LLM service. If you
need a real model endpoint with authentication, use a real service.

Neither install needs the hub. The hub keeps working with no sensor
installed.

## Who it is for

- Home labs that run local AI
- Small teams that share self-hosted models, including image and video
  generation
- Teams that keep sensitive data on their own hardware

One hub serves one site. There is no multi-site or multi-tenant mode, so a
managed service provider needs one hub per client.

## Where Photophore sits

Photophore is the hub on your network. Sensors, code nodes and local AI tools
report to it, and it keeps findings, events, cases, alerts, a live feed, an
audit log and evidence exports. It does not exploit targets. Active testing
belongs to a separate tool such as Strix; Photophore passes it scope, target
lists and context, and imports the results.

## Current phase

- **Released:** v0.3.0 (2026-12-14). Fleet step 1, the standalone stack,
  `scripts/migrate.py` and ExploitGraph 0.3.0 in the image.
- **Release candidate:** v0.4.0rc3 (2026-12-23). It includes the Phase A
  features (live feed, cases, MCP profiles, alert channels, web exposure
  checks, Strix import, fleet code nodes), learning mode, hypervisors, TOTP,
  recovery codes, scoped API tokens, the AI activity sensor for llama-swap and
  ExploitGraph 0.4.0 in the image.
  The public release remains v0.3.0.
- **Soak:** v0.4.0rc1 passed a 7-day soak (2026-12-16 to 2026-12-22). v0.4.0rc3
  has not been soaked. The alert-rate gate is open.
- **Maturity stage (2026-12-16):** Phase 0 engineering gates are closed:
  TLS default for installers and remote ingest, 0.2.x and 0.3.0 upgrade
  and restore tests, hermetic CI, and signed-release tooling. Remaining:
  the alert-rate gate, the external security review, release-time signing and
  an LXC restore drill record. The order and scope guard are in
  [ROADMAP.md](ROADMAP.md#maturity-stage-2026-12-16) and the evidence is in
  [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).
- **Planned after the gates:** optional local encryption, passkeys,
  and later-phase roadmap work.

See [Roadmap](ROADMAP.md) for phases and targets.
