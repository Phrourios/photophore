# Photophore

**Safe local operations.**

![Photophore: safe local operations](docs/brand/hero.svg)

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab.svg)](pyproject.toml)
[![Status](https://img.shields.io/badge/status-pre--release-3ce0cf.svg)](CHANGELOG.md)
[![Telemetry](https://img.shields.io/badge/telemetry-none-3ce0cf.svg)](#privacy-invariants)

Local AI widened the edge you defend. A model server listens on a port you
did not plan to open. An agent holds a key you forgot it had. A tool acts on
your behalf, quietly, and a small slip becomes a risk you never see.

Photophore is that watch. It is a self-hosted platform for the networks that
run local AI: it finds what is exposed, records who touches the decoys, and
shows what changed since yesterday. One instance per household or team, on
hardware you control. Nothing leaves the machine unless you can see it in a
ledger.

Built for local teams, local users, and the homelab that runs the models.
Every module works without any integration. ExploitGraph and Repograph add
reachability and graph context when you run them; they are never required.

## Why, and why not Security Onion

The short answer: Security Onion is built for a mirrored port, 24 GB of RAM
and an analyst. Photophore is built for the home and small team that have
none of those, and for the AI layer no packet tool sees. Read
[docs/WHY.md](docs/WHY.md) for the honest comparison, including when to
choose Security Onion instead.

## Why

A full SIEM stack answers almost everything and costs 16 to 24 GB of RAM, a
mirrored switch port and days of tuning. Most homes and small teams have
none of those. Photophore starts from the other end: the smallest set of
signals that catches what actually goes wrong when people run AI locally.

- **Exposure:** an AI server on a LAN interface with no authentication.
- **Blind change:** a port, model or bind address that moved since yesterday.
- **Deception:** anything that touches a service nobody should use.
- **Agent risk:** tools and credentials that act without a person watching.

## What it does

| Pillar | Question | Today |
|---|---|---|
| Privacy | What leaks about you? | Scorecard, Sanitize, Drop, Opt-out, Watch |
| Network | What is exposed, and what changed? | Scanner with AI service checks, drift events, findings |
| Deception | Who touches what nobody should touch? | Built: decoy LLM API, canaries, decoy keys, MCP tool-call logging |
| Analyst | What do the events mean? | Planned: local model digests, advisory only |

![How Photophore fits together](docs/brand/architecture.svg)

The hub binds loopback and stores everything in SQLite. Sensors run on their
own hosts and push HMAC-signed events one way. A sensor holds no hub
credentials and no user data. The hub is the only place a person signs in.

## Quickstart

Install the hub in about 15 minutes. A single box works; a Pi 5 or an N100
is enough for the exposure layer.

- Hub: `docker compose up -d`, or the venv path in
  [docs/QUICKSTART.md](docs/QUICKSTART.md).
- Ingest: `scripts/run_ingest.py` on one LAN address, reachable by sensors only.
- Scanner: [sensors/scanner](sensors/scanner/README.md), nightly, scope file enforced in code.
- Decoy: [sensors/honeypot](sensors/honeypot/README.md), LAN only, replies capped.
- Host check: [sensors/host](sensors/host/README.md), optional, reads processes, Docker and UFW.

Every outbound call is listed in the ledger. The scanner writes a scan
ledger entry for every probe it sends.

## Documentation

Read the built site at [site/index.html](site/index.html) or start at
[docs/INDEX.md](docs/INDEX.md) for every guide, design note and sensor README.

## Only scan networks you own or may assess

The scanner sensor sends probes to every address in its scope. Put only
networks you own, or have written permission to assess, in that scope. A scan
of someone else's network can be illegal where you live. The scanner refuses
targets outside its scope file, but the scope file is your responsibility.

## Privacy invariants

1. The hub binds `127.0.0.1`. Remote access is a tailnet proxy or your own reverse proxy.
2. Sensors push. The hub never connects to a sensor.
3. Per-user data stays per user. Network and deception data belongs to the site, and only admins read it.
4. Every outbound request goes through one module and lands in the ledger before it leaves.
5. No telemetry, no analytics, no third-party CDN or font.
6. Sensitive work runs in the browser: sanitizing, breach checks, drop encryption.
7. Local inference is the default; a cloud model is an opt-in the ledger records.
8. Deception captures stay local, with a 30-day default retention. Export is a per-item action with a warning. Encryption at rest for captures is planned.

The threat model and the one place these rules bend (attacker text inside a
decoy) are in [docs/PLATFORM.md](docs/PLATFORM.md).

## Security

- Report a vulnerability privately: see [SECURITY.md](SECURITY.md).
- Official contact: [contact@malcap.org](mailto:contact@malcap.org).
- Every sensor event is signed with HMAC-SHA256, has a five-minute replay
  window and a one-time nonce. Sensor keys are per sensor and shown once.
- Every auth failure on the ingest app returns the same 401. The admin sees
  the reason on the Sensors page.
- The scanner runs as a non-root user with `CAP_NET_RAW` only. The decoy
  holds no capabilities, and the example unit and nftables file block new
  outbound connections. Load the nftables file to enforce the block.
- Attacker text is stored only in `raw_*` fields, capped, escaped on every
  page, and never used as a metric label.

## Status

Pre-release, working toward 0.1.0. See [CHANGELOG.md](CHANGELOG.md), the
public [docs/ROADMAP.md](docs/ROADMAP.md), and the detailed plan in
[docs/BLUEPRINT.md](docs/BLUEPRINT.md).

| Phase | Scope | State |
|---|---|---|
| v0.1 | Exposure truth: findings, AI checks, host checks, decoy logging | In progress |
| v0.2 | Sigma to SQL over Parquet and DuckDB, case workflow | Planned |
| v0.3 | osquery pack, model and MCP inventories | Planned |
| v1.0 | Signed single binary, x86-64 and ARM64 | Planned |

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
```

Node 24 runs the browser crypto tests. CI runs both on Python 3.12 and 3.13.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Photophore is maintained by [Phrourios Security](https://phrourios.com).
