<p align="center">
  <img src="docs/brand/hero-animated.svg" alt="Photophore: signals finding the light" width="760">
</p>

<h1 align="center">Photophore</h1>

<p align="center">
  <strong>Self-hosted defense for the networks that run local AI.</strong>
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
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#proof">Proof</a> ·
  <a href="#security">Security</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#related-repositories">Related repositories</a> ·
  <a href="#development">Development</a>
</p>

Photophore is a self-hosted operations console for the networks that run local AI. It finds AI services that answer without authentication and records who touches the decoys. It shows what changed since the last scan. The hub runs on one small Linux box, binds loopback, stores data in SQLite, and keeps every outbound call in a ledger. Sensors hold their own key and push signed events one way.

| Hub idle memory | Seeded exposures found | Disk target | Telemetry |
|---|---|---|---|
| **41 MB** | **6 of 6** | **4 GB** | **none** |

Measured on 2026-12-12 in a 1-core, 512 MB LXC. Disk is a target, not a measurement. See [docs/STORAGE.md](docs/STORAGE.md) for the storage model.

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
| [Docker Compose](deploy/docker/README.md) | Hub and ingest in two containers | Published image `0.3.0` |
| [Installer](docs/QUICKSTART.md) | Hub, ingest and launchers in a venv | User install |
| [Proxmox LXC](deploy/community-scripts/README.md) | Hub and ingest in one container | Local test pair; not in the catalog |

For a manual install, follow [docs/QUICKSTART.md](docs/QUICKSTART.md). The hub and ingest app bind loopback by default. To reach the hub from another device, use `tailscale serve` or an SSH tunnel. Never bind it to a public address.

Sensors install on the hosts that own the signal: the [scanner](sensors/scanner/README.md), [decoy](sensors/honeypot/README.md), [host check](sensors/host/README.md), [AI activity](sensors/ai-activity/README.md), [Prometheus bridge](sensors/prometheus/README.md) and [Wazuh bridge](sensors/wazuh/README.md).

## What it does

| Pillar | What it covers | Status |
|---|---|---|
| **Exposure** | Scoped scans, AI fingerprints, auth state, model and MCP tool lists, version changes, host checks | Built |
| **Deception** | Decoy LLM APIs, canaries, decoy keys, MCP tool-call logging, enforced egress rules | Built |
| **Evidence** | Signed events, findings with evidence, scan ledger, egress ledger, tamper-evident audit log, SARIF export | Built |
| **Privacy** | Scorecard, Sanitize, Drop, Opt-out and Watch for the people in the house | Built |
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

- `scripts/smoke.py` starts the real hub and ingest, six seeded AI services with authentication off, pushes signed events and checks the findings page. It passes 6 of 6.
- A Debian 13 LXC installed from `scripts/install-appliance.sh` serves the setup page with HTTP 200, listens on one LAN address for ingest, and uses 41 MB for the hub. Dated note 2026-12-16: the installers now generate a local CA and start the hub and ingest with TLS 1.3; a scratch TLS hub and ingest passed login, 20 page checks and signed ingest.
- The decoy runs behind nftables: internet blocked, hub reachable, decoy still answering.
- The full suite collects 1548 tests (2026-12-17). CI runs Python 3.12 and 3.13, pip-audit on the lock, Ruff bandit rules and gitleaks over the full history.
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

Photophore is pre-1.0. Release `0.3.0` is tagged (2026-12-14): fleet step 1 (node identity, join tokens and the Fleet page), the standalone stack in `deploy/standalone/`, `scripts/migrate.py export|import` and ExploitGraph 0.3.0 in the image. Release candidate `0.4.0rc1` is tagged (2026-12-15) for the 7-day soak and includes Phase A (live feed, cases, MCP profiles, alert channels, web exposure checks, Strix import and fleet code nodes), learning mode, hypervisors, TOTP, recovery codes and scoped API tokens. The public release remains `0.3.0` until the soak passes. The hub, ingest app, scanner, decoy, host sensor, findings, alerts, privacy modules, the Prometheus and Wazuh bridges, the read-only MCP server and SARIF export are built. The analyst, the TrueNAS app and the Synology package are planned. The Proxmox helper is a local test pair; it is not in the community-scripts catalog. The Phase 0 engineering gates are closed (TLS default, upgrade and restore tests, hermetic CI, signed-release tooling); the 7-day soak and external review remain before v1.0 ([docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md), [docs/ROADMAP.md](docs/ROADMAP.md#maturity-stage-2026-12-16)). Microsoft is validating our organization identity for Azure Artifact Signing. Apple Developer Program enrolment is next. Windows and macOS agents will ship signed only. APIs and the schema may change before 1.0.

## License

Apache-2.0, Soteria Solutions LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Names and marks: [TRADEMARK.md](TRADEMARK.md). Photophore is an independent open-source project offered by [Phrourios Security](https://phrourios.com).
