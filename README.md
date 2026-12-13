# Photophore

**Safe local operations.**

![Photophore: signals finding the light](docs/brand/hero-animated.svg)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab.svg)](pyproject.toml)
[![Status](https://img.shields.io/badge/status-pre--release-3ce0cf.svg)](CHANGELOG.md)
[![Telemetry](https://img.shields.io/badge/telemetry-none-3ce0cf.svg)](#security)
[![Docs](https://img.shields.io/badge/docs-site-3ce0cf.svg)](https://docs.photophore.dev)

Photophore is a self-hosted defense platform for the networks that run local
AI. It finds what is exposed, records who touches the decoys, and shows what
changed since yesterday. One instance per household or team, on hardware you
control. Nothing leaves the hub unless you can see it in a ledger; sensors only
push signed events to it.

## Objective

Give a home or a small team the exposure and deception visibility of a
security operations center, on hardware they already own, with no log lake
and no cloud. Every module works on its own. Integrations such as
ExploitGraph and Repograph add context; they are never required.

| Hub idle memory | Seeded exposures found | Disk budget | Telemetry |
|---|---|---|---|
| **41 MB** | **6 of 6** | **4 GB** target | **none** |

Measured on 2026-12-12 in a 1-core, 512 MB LXC. Disk is a target, not a
measurement. See [docs/STORAGE.md](docs/STORAGE.md) for the storage model.

## What it does

- **Network.** Nightly scoped scans with AI service checks, drift between
  runs, a host check for ports, processes, Docker and UFW, and version to
  advisory matching. No packet capture and no mirror port.
- **Monitors.** Read-only bridges for Prometheus target health and Wazuh
  alerts. Each runs as its own `ext` sensor and keeps one open finding per
  condition.
- **Deception.** Built: decoy LLM API, canaries, decoy keys, MCP tool-call
  logging, and enforced egress rules. Anything that touches it is an event.
- **Alerts.** A local inbox for every new medium or high finding. An
  optional https webhook sends a copy; every send is ledgered.
- **Privacy.** Scorecard, Sanitize, Drop, Opt-out and Watch for the people
  in the house, with every hub outbound call in a ledger.
- **Analyst.** Planned: local model digests over findings, advisory only.

![How Photophore fits together](docs/brand/architecture.svg)

The hub binds loopback and stores everything in SQLite. Sensors run on their
own hosts and push HMAC-signed events one way. A sensor holds no hub
credentials and no user data.

## Install

- **Proxmox VE helper script (beta planned this month).** The pair creates a
  Debian 13 LXC with the hub and ingest. It is not in the community-scripts
  catalog yet, so the one-command path is not public until the beta opens.
  The scripts are in
  [deploy/community-scripts/README.md](deploy/community-scripts/README.md).
- **Docker Hub image.** `docker pull docker.io/ttindall/photophore:0.1.0`,
  then use [deploy/docker/compose.published.yaml](deploy/docker/compose.published.yaml).
  Host networking, the loopback bind, backup and rollback are in
  [deploy/docker/README.md](deploy/docker/README.md).
- **Docker Compose from source.** Hub and ingest with host networking, health
  checks and a data volume. See [compose.yaml](compose.yaml).
- **Debian and Raspberry Pi 5.** `scripts/install.sh` for a user install, or
  the appliance path in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
- **Manual.** [docs/QUICKSTART.md](docs/QUICKSTART.md), about 15 minutes.

Sensors install on the hosts that own the signal: the
[scanner](sensors/scanner/README.md), [decoy](sensors/honeypot/README.md),
[host check](sensors/host/README.md), [Prometheus
bridge](sensors/prometheus/README.md) and [Wazuh
bridge](sensors/wazuh/README.md).

## Proof, not promises

- `scripts/smoke.py` starts the real hub and ingest, six seeded AI services
  with auth off, pushes signed events, and checks the findings page. It
  passes 6 of 6.
- A real LXC installed from `scripts/install-appliance.sh`: hub setup page
  200, ingest on one LAN address only, 41 MB hub memory.
- The decoy runs behind nftables: internet blocked, hub reachable, decoy
  still answering.
- The full suite is 976 tests (2026-12-12, after 0.2.0). Breaking the scope deny list or the event
  signature check makes tests fail.

## Only scan networks you own or may assess

The scanner sensor sends probes to every address in its scope. Put only
networks you own, or have written permission to assess, in that scope. A scan
of someone else's network can be illegal where you live. The scanner refuses
targets outside its scope file, but the scope file is your responsibility.

## Security

- Report privately through [SECURITY.md](SECURITY.md). Contact:
  [contact@phrourios.com](mailto:contact@phrourios.com).
- Signed events with a replay window, per-sensor keys, source allow lists,
  and event kinds limited by sensor kind.
- The decoy holds no capabilities, and its egress rule allows only the hub.
- Attacker text lives only in capped `raw_*` fields, escaped on every page.
- No telemetry, no analytics, no third-party CDN or font.

## Docs

The [documentation site](https://docs.photophore.dev), the [docs index](docs/INDEX.md),
[agent and swarm defense](docs/AGENT-SWARM.md),
[why not Security Onion](docs/WHY.md), the [roadmap](docs/ROADMAP.md), the
[deployment plan](docs/DEPLOYMENT.md) and the
[integration SDK](sdk/README.md).

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
```

Node 24 runs the browser crypto tests. CI runs Python 3.12 and 3.13.

## License

Apache-2.0, Soteria Solutions LLC. See [LICENSE](LICENSE) and
[NOTICE](NOTICE). Names and marks: [TRADEMARK.md](TRADEMARK.md). Photophore
is an independent open-source project offered by
[Phrourios Security](https://phrourios.com).
