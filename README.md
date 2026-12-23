<h1 align="center">Photophore</h1>

<p align="center">
  <strong>Security monitoring for self-hosted AI.</strong>
</p>

<p align="center">
  <a href="https://github.com/Phrourios/photophore/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Phrourios/photophore/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Phrourios/photophore/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Phrourios/photophore?include_prereleases&amp;sort=semver&amp;color=4fd6cf"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="pyproject.toml"><img alt="Python" src="https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab.svg"></a>
  <a href="#security"><img alt="Telemetry" src="https://img.shields.io/badge/telemetry-none-4fd6cf.svg"></a>
  <a href="https://docs.photophore.dev"><img alt="Documentation" src="https://img.shields.io/badge/docs-photophore.dev-4fd6cf.svg"></a>
</p>

<p align="center">
  <a href="https://github.com/Phrourios/phrour-repograph"><img alt="PhrourRepograph: optional companion repository" src="https://img.shields.io/badge/PhrourRepograph-optional_companion-4fd6cf?logo=github"></a>
  <a href="https://github.com/Phrourios/ExploitGraph"><img alt="ExploitGraph: optional companion repository" src="https://img.shields.io/badge/ExploitGraph-optional_companion-4fd6cf?logo=github"></a>
</p>

<p align="center">
  <a href="#check-your-network-in-a-minute">Quick check</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#the-console">The console</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#proof">Proof</a> ·
  <a href="#security">Security</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#related-repositories">Related repositories</a> ·
  <a href="#development">Development</a>
</p>

<p align="center">
  <img src="docs/brand/screenshots/overview.webp" alt="The Photophore overview: open findings by severity, AI services and which one needs no login, decoy activity, and a 14-day event chart" width="100%">
</p>

Photophore finds AI services that answer without a login, records what changes on your network, and keeps the evidence on hardware you own. It is free and open source under Apache-2.0, with no telemetry. One hub needs a Linux box with 2 cores, 1 GB of RAM and 8 GB of disk. It observes and alerts. It does not block traffic, capture packets or exploit targets.

| Seeded exposures found | Hub and ingest memory | Hub alone, idle | Telemetry |
|---|---|---|---|
| **6 of 6**, every day for 7 days | **130 to 143 MB** | **41 MB** | **none** |

The first two are from the 7-day soak of `0.4.0rc1` (2026-12-16 to 2026-12-22, 3 sensors, a light load). The idle figure is the hub process with no sensors, measured 2026-12-12. Sizing is in [docs/HARDWARE.md](docs/HARDWARE.md).

## Check your network in a minute

Nothing to install. You need Python 3.9 or newer, on Linux, macOS or Windows:

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

```text
OPEN   Ollama 0.12.6  at  192.168.1.40:11434
       It answers without a login. It lists 4 models.
       Fix: Ollama has no login of its own. If only this machine needs it, set OLLAMA_HOST=127.0.0.1. Otherwise put a proxy with a login in front of it.

ok     Open WebUI 0.13.3  at  192.168.1.28:8080: asks for a login
1 AI service on this network is open to anyone who can reach it.
```

It is [one file you can read first](scripts/check.py). It asks before it starts, sends read-only requests to private addresses only, and sends the result nowhere. [What it checks and what it misses](docs/CHECK.md). The rest of this page is the full tool, which watches all the time and tells you what changed.

## The console

| | |
|---|---|
| [![One finding: what to do, the advisories it covers and the evidence](docs/brand/screenshots/finding.webp)](docs/brand/screenshots/finding.webp)<br>**One finding.** The fix first, then every advisory it covers and the signed events behind it. | [![AI activity: model changes and callers](docs/brand/screenshots/ai-activity.webp)](docs/brand/screenshots/ai-activity.webp)<br>**AI activity.** Which process called which local model, and what each load displaced. |
| [![Findings list with severity filters and search](docs/brand/screenshots/findings.webp)](docs/brand/screenshots/findings.webp)<br>**Findings.** One row per problem. It closes when a sensor sees that the problem is gone. | [![A case with notes and a timeline](docs/brand/screenshots/case.webp)](docs/brand/screenshots/case.webp)<br>**Cases.** Findings, notes and one timeline, with Markdown and Timesketch export. |

More pages are in the [gallery](docs/GALLERY.md). The images show 0.4.0 on a fictional network. Open the same demo on your machine; it scans nothing and deletes its data when you stop it:

```sh
git clone https://github.com/Phrourios/photophore.git && cd photophore
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.lock.txt
.venv/bin/python scripts/demo.py
```

## Quick start

Docker Compose is the shortest path. It needs Linux with Docker Engine and Compose v2. Host networking is required, so Docker Desktop on macOS or Windows is not supported. On a fresh Debian or Ubuntu machine:

```sh
sudo apt install git docker.io docker-compose-v2   # Debian 13: docker-compose instead of docker-compose-v2
sudo usermod -aG docker "$USER"                     # then log out and in, or prefix the commands with sudo
```

```sh
git clone https://github.com/Phrourios/photophore.git
cd photophore
docker compose -f deploy/docker/compose.published.yaml up -d
```

Open `http://127.0.0.1:8420/setup` and create the admin account. The hub prints a one-time setup token in its log:

```sh
docker compose -f deploy/docker/compose.published.yaml logs hub
```

| Install path | What it installs | Status |
|---|---|---|
| [Docker Compose](deploy/docker/README.md) | Hub and ingest in two containers | Published image `0.4.0` |
| [Installer](docs/QUICKSTART.md) | Hub, ingest and launchers in a venv | User install |
| [Proxmox LXC](deploy/community-scripts/README.md) | Hub and ingest in one container | Local test pair; not in the catalog |

For a manual install, follow [docs/QUICKSTART.md](docs/QUICKSTART.md). The hub and ingest app bind loopback by default. To reach the hub from another device, use `tailscale serve` or an SSH tunnel. Never bind it to a public address.

Sensors install on the hosts that own the signal: the [scanner](sensors/scanner/README.md), [decoy](sensors/honeypot/README.md), [host check](sensors/host/README.md), [AI activity](sensors/ai-activity/README.md), [Prometheus bridge](sensors/prometheus/README.md) and [Wazuh bridge](sensors/wazuh/README.md).

## What it does

| Pillar | What it covers | Status |
|---|---|---|
| **Exposure** | Scoped scans, AI fingerprints, auth state, model and MCP tool lists, version changes, host checks | Built |
| **Deception** | Decoy LLM APIs, canaries, decoy keys, MCP tool-call logging, enforced egress rules | Built |
| **AI activity** | Which process, container or remote address called a local model, and which model that load displaced. llama-swap only; no prompts are collected | Built |
| **Evidence** | Signed events, findings with evidence, scan ledger, egress ledger, tamper-evident audit log, SARIF export | Built |
| **Privacy** | Scorecard, Sanitize, Drop, Opt-out and Watch for the people on the network | Built |
| **Extensions** | Read-only Prometheus and Wazuh bridges; a read-only MCP server; file contracts for ExploitGraph and PhrourRepograph | Built |
| **Analyst** | Local model digests over findings, advisory only | Planned |

The scanner records auth state, version and model lists, and raises drift events between runs. It does not capture packets and does not need a mirror port. It reads an MCP endpoint's tool list once with `tools/list`, never calls a tool, and compares the list against an approved pin. Version to advisory matching runs through ExploitGraph, and each match carries the full comparison trace.

The decoy answers as an Ollama, OpenAI-style or LM Studio API. It records sessions, canaries and decoy keys. It never runs, evaluates or fetches attacker input, and stores only capped text in `raw_*` fields.

The privacy modules run beside the platform. Breach checks, image metadata stripping, encrypted drops, opt-out letters and watch lists. Sanitize never uploads a file.

ExploitGraph and PhrourRepograph are optional. The hub works with neither installed.

## How it works

Photophore is one hub and a set of sensors.

- **Hub.** The web console, users, findings, ledgers and reports. It binds `127.0.0.1` and stores everything in SQLite. It never connects to a sensor.
- **Ingest.** A small app on one private address. It accepts `POST /ingest/v1/events`, `POST /ingest/v1/join`, `POST /ingest/v1/artifact` and `GET /metrics` (404 until you enable metrics with a token), and returns 404 for every other path. It writes through one store module.
- **Sensors.** The scanner, decoy, host check, Prometheus bridge and Wazuh bridge. Each holds its own config and signing key. Each keeps a local outbox, so a hub restart loses nothing. A sensor sends signed events one way and exposes no API to the hub.

The hub never executes third-party code. Scanner probes are read-only GET requests, with one JSON-RPC `tools/list` read for MCP on a 2026-07-28 server, or `initialize` then `tools/list` on an older one. The decoy never runs, evaluates or fetches attacker input. The hub is one process, the database is SQLite, and the idle target is under 1 GB.

![How Photophore fits together](docs/brand/architecture.svg)

## Proof

- `0.4.0rc1` passed a 7-day soak on 2026-12-22: 6 of 6 seeded exposures found and 0 false high alerts on every day, 130 to 143 MB for hub and ingest. The seeded network does not change, so the soak says nothing about alert volume on a real one. That is a known limit, and `0.4.0` itself has not been soaked. See [production readiness](docs/PRODUCTION-READINESS.md).
- `scripts/smoke.py` starts the real hub and ingest, six seeded AI services with authentication off, pushes signed events and checks the findings page. It passes 6 of 6.
- A Debian 13 LXC installed from `scripts/install-appliance.sh` serves the setup page with HTTP 200, listens on one LAN address for ingest, and used 41 MB for the hub process, idle, with no sensors (2026-12-12). Since 2026-12-16 the installers generate a local CA and start the hub and ingest with TLS 1.3.
- The decoy runs behind nftables: internet blocked, hub reachable, decoy still answering.
- The full suite collects 1633 tests (2026-12-23). CI runs Python 3.12 and 3.13, pip-audit on the lock, Ruff bandit rules and gitleaks over the full history.
- Every scanner check ships with a positive and a negative fixture; the fixture verifier fails a check that lacks either.
- Breaking the scope deny list or the event signature check makes tests fail.

## Security

- Report privately through [SECURITY.md](SECURITY.md) or [security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
- Signed events with a replay window, per-sensor keys, source allow lists, and event kinds limited by sensor kind.
- Secrets at rest under a key-encryption key. Encrypted backups use a recipient key the hub cannot read.
- The decoy holds no capabilities, and its egress rule allows only the hub.
- Attacker text lives only in capped `raw_*` fields, escaped on every page.
- No telemetry, no analytics, no third-party CDN or font. Every hub outbound call appears in the egress ledger.

**Scope:** Only scan networks you own or may assess. The scanner sends probes to every address in its scope. Put only networks you own, or have written permission to assess, in that scope. The scanner refuses targets outside its scope file, but the scope file is your responsibility.

## Documentation

| Start here | What it covers |
|---|---|
| [Quickstart](docs/QUICKSTART.md) | One box in 15 minutes |
| [Documentation site](https://docs.photophore.dev) | The published docs |
| [Platform design](docs/PLATFORM.md) | Hub, ingest, sensor rules and the event contract |
| [Why not Security Onion](docs/WHY.md) | The comparison, and when Security Onion is the better tool |
| [Deployment](docs/DEPLOYMENT.md) | Docker, Debian, Raspberry Pi and Proxmox paths |
| [Roadmap](docs/ROADMAP.md) | Phases, targets and what the project will not build |
| [Agent and swarm defense](docs/AGENT-SWARM.md) | What agent swarms change, and what Photophore sees |
| [SARIF export](docs/SARIF.md) | Findings as SARIF 2.1.0 for CI dashboards and advisory pipelines |
| [MCP server](docs/MCP.md) | The read-only stdio server, its tools and pair gating |
| [Integration SDK](sdk/README.md) | External connectors, signing and the manifest |
| [Support](SUPPORT.md) | Where to ask for help and what to include |
| [Docs index](docs/INDEX.md) | Every guide in the repository |

## Related repositories

Both are optional. Photophore runs without them.

| Repository | What it does |
|---|---|
| [PhrourRepograph](https://github.com/Phrourios/phrour-repograph) | Code and infrastructure graph. `import-observed` reads Photophore's inventory, and `reach --json` gives ExploitGraph the code chains. `declared` (the declared inventory that code nodes push) needs PhrourRepograph 0.4.0 or later. |
| [ExploitGraph](https://github.com/Phrourios/ExploitGraph) | Package-level advisory matching. It reads Photophore's packages, services and OSV snapshot; Photophore raises `vuln.match` events from its assessment. Photophore 0.3.0 needs ExploitGraph 0.3.0 or later: the hub calls `exploit-graph map-products`. |

## Development

Photophore needs Python 3.12 or newer. Node 24 runs the browser crypto tests.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

The hub runs at `127.0.0.1:8420` with `scripts/run.sh`. Set `PHOTOPHORE_DATA` to a scratch directory if you do not want to touch `data/`. The full test command before a pull request is `python -m pytest -q`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the code and writing rules.

## Contributing

Photophore runs on home networks and holds private data. Every change is reviewed, tested and explained.

- Read [docs/DESIGN.md](docs/DESIGN.md) and [docs/PLATFORM.md](docs/PLATFORM.md) before a change that touches an invariant or a sensor rule.
- Open an issue for anything larger than a bug fix. Labels and triage steps are in [.github/TRIAGE.md](.github/TRIAGE.md).
- Add a test that proves each new behavior.
- Keep each pull request to one logical change.
- No AI attribution in commits, pull requests, issues or tags.

Security problems go through [SECURITY.md](SECURITY.md), never a public issue.

## Project status

Photophore is pre-1.0. APIs and the schema can change between minor releases, and the changelog lists each change.

| | |
|---|---|
| **Latest release** | `0.4.0` (2026-12-23). `0.4.0rc1` passed a 7-day soak; the final build has later changes and has not been soaked |
| **Known limits** | On a real network it raised 3.2 alerts per day at the last measurement, after 3 days of learning; the goal is 1 or fewer. A new hub learns for 14 days first. The image is not cosign-signed yet |
| **Before 1.0** | An independent external security review |
| **Planned** | Model integrity checks, more model runtimes, the analyst, a TrueNAS app and a Synology package |

[Production readiness](docs/PRODUCTION-READINESS.md) lists every release gate with its evidence, including the ones that are open. The [roadmap](docs/ROADMAP.md) has the order of work.

## License

Apache-2.0, Soteria Solutions LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Names and marks: [TRADEMARK.md](TRADEMARK.md). Photophore is an independent open-source project offered by [Phrourios Security](https://phrourios.com).
