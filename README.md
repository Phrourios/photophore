<p align="center">
  <a href="https://photophore.dev"><img src="docs/brand/hero.svg" alt="Photophore: security monitoring for self-hosted AI" width="100%"></a>
</p>

<h1 align="center">Who else can use your local AI?</h1>

<p align="center">
  <strong>Security monitoring for self-hosted AI.</strong><br>
  Photophore finds AI services that answer without a login, records what changes on your network, and keeps the evidence on hardware you own.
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
  <a href="#check-your-network-in-a-minute"><b>Quick check</b></a> ·
  <a href="#install">Install</a> ·
  <a href="#what-you-get">What you get</a> ·
  <a href="#built-to-extend">Extend it</a> ·
  <a href="https://docs.photophore.dev">Documentation</a> ·
  <a href="https://github.com/Phrourios/photophore/discussions">Discussions</a>
</p>

## Check your network in a minute

You need Python 3.9 or newer on Linux, macOS or Windows, and nothing else:

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

<img src="docs/brand/check.svg" alt="The quick check in a terminal. It finds an Ollama server that answers without a login and gives the fix." width="100%">

[`check.py`](scripts/check.py) is one file, so you can read it first. It asks before it starts, sends read-only requests to private addresses, and sends the result nowhere. Read [what it checks and what it misses](docs/CHECK.md), or go straight to [closing what it found](docs/SECURE-AI.md).

## What you get

Install the hub when you want to know the moment something changes.

<img src="docs/brand/screenshots/overview.webp" alt="The Photophore overview: open findings by severity, AI services and which one needs no login, decoy activity, and a 14-day event chart" width="100%">

| | |
|---|---|
| **Find open services** | Scan for model servers, chat interfaces and MCP servers, and see which ones ask for a login |
| **Know what changed** | Hear about a new host, a new port, a changed model or a new MCP tool |
| **See who used a model** | Match each model load to the process, container or address that asked for it. It works with llama-swap and collects no prompts |
| **Set a trap** | Run a decoy model server. Nobody has a reason to call it, so each call deserves a look |
| **Work the problem** | Keep notes, evidence and a timeline in one case, then export it |
| **Look after people** | Check passwords against breaches, strip image metadata and send encrypted files |

| | |
|---|---|
| [![One finding: what to do, the advisories it covers and the evidence](docs/brand/screenshots/finding.webp)](docs/brand/screenshots/finding.webp)<br>**One finding.** The fix comes first, then the advisories it covers and the signed events behind it. | [![AI activity: model changes and callers](docs/brand/screenshots/ai-activity.webp)](docs/brand/screenshots/ai-activity.webp)<br>**AI activity.** Which process called which local model, and what each load displaced. |

The screenshots show a fictional network. Open the same one on your machine. The demo scans nothing and deletes its data when you stop it:

```sh
git clone https://github.com/Phrourios/photophore.git && cd photophore
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.lock.txt
.venv/bin/python scripts/demo.py
```

See the other pages in the [console tour](docs/GALLERY.md).

## Install

The hub needs a Linux machine with 2 cores, 1 GB of RAM and 8 GB of disk. A Raspberry Pi 5 is enough.

```sh
git clone https://github.com/Phrourios/photophore.git && cd photophore
docker compose -f deploy/docker/compose.published.yaml up -d
docker compose -f deploy/docker/compose.published.yaml logs hub    # shows your one-time setup token
```

Open `http://127.0.0.1:8420/setup`, paste the token and create your account. Then add the scanner with the [Quickstart](docs/QUICKSTART.md), which takes about 15 minutes from start to first finding.

| Install path | Good for |
|---|---|
| [Docker Compose](deploy/docker/README.md) | The shortest path. Linux with Docker Engine; Docker Desktop does not support the host networking it needs |
| [Installer](docs/QUICKSTART.md) | Debian, Ubuntu, Fedora or a Raspberry Pi, without Docker or root |
| [Proxmox LXC](deploy/community-scripts/README.md) | A container of its own. You run the scripts from this repository; they are not in the community catalog |

The hub listens on `127.0.0.1`. To open it from another device, use `tailscale serve` or an SSH tunnel.

## How it works

![How Photophore fits together](docs/brand/architecture.svg)

- **Sensors** watch one thing each: the [network](sensors/scanner/README.md), a [host](sensors/host/README.md), a [decoy](sensors/honeypot/README.md), [model use](sensors/ai-activity/README.md), [Prometheus](sensors/prometheus/README.md) or [Wazuh](sensors/wazuh/README.md). Each one signs its events and sends them one way.
- **The hub** stores them in SQLite, groups them into findings and gives you the console. It opens no connection to a sensor.

Photophore observes and alerts. It captures no packets, blocks no traffic and exploits no targets.

## Built to extend

Start with one sensor on one machine and add the next when you need it. The hub works with none of these installed:

| Connect | How |
|---|---|
| **Your own sensor** | The [SDK](sdk/README.md) signs and sends events from a script in any environment that runs Python |
| **An AI assistant** | A read-only [MCP server](docs/MCP.md) with profiles that limit how much it can see. Setup for the [Pi agent](contrib/pi/README.md) is included |
| **Other security tools** | [SARIF](docs/SARIF.md) for scanners and CI, Timesketch for timelines, and [alert channels](docs/ALERTS.md) for chat, email and webhooks |
| **[ExploitGraph](https://github.com/Phrourios/ExploitGraph)** | Checks the versions on your network against published advisories. The Docker image includes it |
| **[PhrourRepograph](https://github.com/Phrourios/phrour-repograph)** | Maps your code and infrastructure, so you can see which project a finding touches |
| **Git server workflows** | Reads GitHub and Forgejo with a read-only token. See the [git server integration](docs/integrations/git-server.md) |
| **AI automations** | Lists host jobs, timers, running containers and git workflows, and says which can call a model, with an owner, review date and CSV report. See [Automations](docs/AUTOMATIONS.md) |

## Tested, with the gaps listed

- The full suite collects 2267 tests (2026-12-28). CI runs it on Python 3.12 and 3.13 with no network, and also checks dependencies and scans the full history for secrets.
- `0.4.0rc1` ran for 7 days on a test network and found 6 of 6 planted exposures each day, in 130 to 143 MB for hub and ingest. `0.4.1` has later changes and has not had that run.
- On a real network it raised 3.2 alerts per day, measured after 3 days of learning. The goal is 1 or fewer. A new hub learns for 14 days before it sends most alerts.
- GitHub Actions builds the image from the public tag and signs it. [Verify a release](docs/VERIFY.md) yourself.
- Nobody outside the project has reviewed its security yet. Version 1.0 waits for that review.

[Production readiness](docs/PRODUCTION-READINESS.md) has the evidence for each item, and the [roadmap](docs/ROADMAP.md) has the order of work.

## Security

- Report privately through [SECURITY.md](SECURITY.md) or [security@phrourios.com](mailto:security@phrourios.com). Do not open a public issue.
- Signed events with a replay window, per-sensor keys, source allow lists, and event kinds limited by sensor kind.
- Secrets at rest under a key-encryption key. Encrypted backups use a recipient key the hub cannot read.
- The decoy holds no capabilities, and its egress rule allows only the hub.
- Attacker text lives in capped `raw_*` fields, escaped on every page.
- No telemetry, no analytics, no third-party CDN or font. Every hub outbound call appears in the egress ledger.

**Scope:** Only scan networks you own or may assess. The scanner sends probes to every address in its scope. Put only networks you own, or have written permission to assess, in that scope. The scanner refuses targets outside its scope file, but the scope file is your responsibility.

## Get involved

- **Ask or share:** open a [discussion](https://github.com/Phrourios/photophore/discussions). Show us what your check found, or which service it missed.
- **Report a bug or a missed service:** open an [issue](https://github.com/Phrourios/photophore/issues/new/choose).
- **Send a change:** read [CONTRIBUTING.md](CONTRIBUTING.md). You need Python 3.12 or newer:

  ```sh
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
  .venv/bin/python -m pytest -q
  ```

Photophore is pre-1.0. APIs and the schema can change between minor releases, and the [changelog](CHANGELOG.md) lists each change. For help, see [SUPPORT.md](SUPPORT.md).

## License

Apache-2.0, Soteria Solutions LLC. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Names and marks: [TRADEMARK.md](TRADEMARK.md). Photophore is an independent open-source project offered by [Phrourios Security](https://phrourios.com).
