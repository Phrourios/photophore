# Deployment models

Photophore runs as one hub, plus sensors and nodes that report to it. Use this
page to choose where the hub runs and which optional parts you need.

## Choose a deployment model

| Model | What runs | Best for | Requirements |
|---|---|---|---|
| Hub on the LAN (recommended) | Hub and ingest app on a small LXC, VM or Docker host. Sensors and code nodes on other machines report to it | Teams, or several machines | A private LAN address for the ingest app, and Tailscale or an SSH tunnel for the console |
| Full stack on one device | Hub, ingest app and host sensor on one box | A home lab or a first install | 2 cores, 1 GB RAM, 8 GB disk |

If you start on one device, you can move the hub later with one export and one
import. See [Move a hub](DEPLOY.md#move-a-hub).

You do not need Photophore on a machine where you write code. PhrourRepograph
runs there as a code node and pushes a list of declared services and code
reachability documents. Your source code stays on the machine.

To install, follow the [Quickstart](QUICKSTART.md). For ports and firewall rules,
see [Deployment](DEPLOYMENT.md#ports-and-firewall).

## Tiers

Each tier adds to the one before it.

| Tier | Who | Adds |
|---|---|---|
| Basic | Home or small user | Hub, ingest app and host sensor |
| Intermediate | Small team with developers and security staff | ExploitGraph, PhrourRepograph code nodes, alert channels |
| Advanced | Internal SOC | Scanner, honeypot, cases, MCP profiles, Strix import |

### Basic

The host sensor reads local sockets, AI processes, Docker publishes, UFW rules
and agent config hashes on the machine that runs your AI stack. You get findings
and events from one machine, with no integration to set up.

### Intermediate

- **ExploitGraph** matches the versions Photophore sees against advisories. See
  [ExploitGraph integration](integrations/exploitgraph.md).
- **PhrourRepograph code nodes** tell the hub which ports each team declares, so
  the hub can report a port that nobody declared. See [Fleet](FLEET.md).
- **Alert channels** copy alerts to Slack, Teams, Telegram, ntfy, Gotify,
  Pushover, Matrix, Signal, a webhook or email. See [Alert channels](ALERTS.md).

### Advanced (SOC)

- **Scanner:** finds hosts and runs read-only checks on AI and web services. See
  [Scanner](sensors/scanner.md) and [Web exposure checks](CHECKS-WEB.md).
- **Honeypot:** a decoy LLM API that records who talks to it. See
  [Honeypot](sensors/honeypot.md).
- **Cases:** group findings, events and alerts with a timeline. See
  [Cases](CASES.md).
- **MCP profiles:** give an agent read-only access to the hub. See
  [MCP server](MCP.md).
- **Strix import:** reads the results of finished Strix runs. See
  [Photophore and Strix](integrations/strix.md).

#### Who should not install the scanner or the honeypot

The hub works without either sensor.

!!! warning "The scanner sends probes"
    Install the scanner only if you can write a scope file for networks you own
    and may assess. Do not use it on a network you share with others.

Run the honeypot on its own isolated LAN address. Do not put it on a production
host, a shared network or a guest network. It is a decoy and cannot serve a real
model.

## Separation of duties

Each group runs the tool for its own job and sends its evidence to the hub. One
person can hold two roles in a small team, but keep the tools and keys separate.

<img class="diagram" src="brand/separation-of-duties.svg" alt="Development team runs PhrourRepograph code nodes and sends declared inventory and reach documents to the hub. Security team runs Photophore and ExploitGraph review nodes. Internal SOC runs Photophore and optional local Strix import.">

| Role | Runs | Sends to the hub | Does not |
|---|---|---|---|
| Development team | PhrourRepograph code nodes | Declared inventory and reach documents, with paths hidden by `--drop-paths` | Share source code or hold hub keys |
| Security team | The hub, its sensors and ExploitGraph | Sensor events and advisory matches | Run code nodes or read source code |
| Internal SOC | The console, cases, MCP profiles and optional Strix import | Case notes and Strix results | Run Strix from the hub or use the `local-full` MCP profile |

## Who it is for

- Home labs that run local AI
- Small teams that share self-hosted models, including image and video
  generation
- Teams that keep sensitive data on their own hardware

## Limits

- One hub serves one site. A managed service provider needs one hub per client.
- Photophore does not exploit targets. For active testing, use a separate tool
  such as Strix and import its results.
- ExploitGraph runs on the hub in 0.4.0. A review node can join the fleet and send
  heartbeats, but it cannot push results yet.
- Photophore is pre-1.0. [Production readiness](PRODUCTION-READINESS.md) lists the
  open gates.

## Next steps

- [Quickstart](QUICKSTART.md)
- [Hardware and sizing](HARDWARE.md)
- [Install and run](DEPLOY.md)
