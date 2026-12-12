# Photophore

**Safe local operations.**

Local AI widened the edge you defend. A server now listens on a port you
did not plan to open. An agent holds a key you forgot it had. A tool acts on
your behalf, quietly, and a small slip becomes a risk you never see. Most
home and small-team setups have no one watching for that moment.

Photophore is that watch, 24/7, even when you do not know to look. It is a
self-hosted platform for local networks that run AI: it finds what is
exposed, records who touches the decoys, and shows what changed since
yesterday. One instance per household or team, on hardware you control.
Nothing leaves the machine unless you can see it in a ledger.

Built for the people filling the gap: local teams, local users, and the
homelab that runs the models.

Photophore is maintained by [Phrourios Security](https://phrourios.com).
Official contact: [contact@malcap.org](mailto:contact@malcap.org).

Status: pre-release, working toward 0.1.0. See [CHANGELOG.md](CHANGELOG.md).

## Only scan networks you own or may assess

The scanner sensor sends probes to every address in its scope. Put only
networks you own, or have written permission to assess, in that scope. A
scan of someone else's network can be illegal where you live. The scanner
refuses targets outside its scope file, but the scope file is your
responsibility.

## Pillars

| Pillar | Question | Status |
|---|---|---|
| Privacy | What leaks about you? | Built: Scorecard, Sanitize, Drop, Optout, Watch |
| Network | What is exposed in your home, and what changed? | Built: scanner sensor with AI service checks and drift events |
| Deception | Who touches what nobody should touch? | Built: decoy LLM API, canaries, decoy keys, MCP tool-call logging |
| Analyst | What do the events mean? | Planned: local model digests over sensor events |

The privacy modules:

- Scorecard: password breaches, browser fingerprint surface, email exposure
  and domain posture, in one audit with a fix list.
- Sanitize: strip photo metadata and redact documents in the browser. Files
  never upload.
- Drop: end-to-end encrypted file links. The server stores ciphertext only.
- Optout: track opt-out requests to people-search brokers, with generated
  letters.
- Watch: alerts when your email or domain shows up somewhere new.

The scanner sensor finds hosts and open ports, flags AI services (Ollama,
llama.cpp, LM Studio, vLLM, Open WebUI, ComfyUI and others) that answer
without authentication, and reports what changed since the last run. See
[sensors/scanner/README.md](sensors/scanner/README.md).

## Architecture

```
Hub app (127.0.0.1:8420)
  UI, accounts, ledgers, events, scan ledger
        |  shared SQLite database
Ingest app (127.0.0.1:8421 by default, or one LAN address)
  POST /ingest/v1/events, GET /metrics, nothing else
        ^  HMAC-signed events, one way
        |
  +-----+--------+
  scanner     honeypot (in progress)
```

- The hub holds user data and binds loopback only.
- Sensors push signed events to the ingest app. The hub never connects to a
  sensor.
- Each sensor has its own key and an allow list of source addresses. A
  sensor holds no hub credentials and no user data.

The full design is in [docs/PLATFORM.md](docs/PLATFORM.md) (platform) and
[docs/DESIGN.md](docs/DESIGN.md) (privacy modules and invariants).

## Privacy rules

- Every outbound call the server makes goes through one module and is
  written to a ledger you can read in the UI.
- Sanitizing, password breach checks and drop encryption run in the
  browser.
- No telemetry, no analytics, no third-party CDNs or fonts.
- The hub binds 127.0.0.1. Reach it from other devices through a private
  overlay such as `tailscale serve`, never a public bind or a public
  reverse proxy.

## Quick start (hub)

Requirements: Python 3.12 or newer. Node.js is only needed to run the
browser crypto tests.

```sh
git clone <repository-url> photophore
cd photophore
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
scripts/run.sh          # serves on 127.0.0.1:8420
```

Open `http://127.0.0.1:8420` and finish the one-time setup page to create
the admin account. Until you do, anyone who can reach the page can claim
it, so do this first.

With a container engine instead (Linux, Podman or Docker):

```sh
podman compose up -d hub          # or: docker compose up -d hub
```

`compose.yaml` runs the hub on 127.0.0.1:8420 as a non-root user, with data
in the `photophore-data` volume. The ingest app is only needed once you have
a sensor; see [docs/DEPLOY.md](docs/DEPLOY.md) and the comments in
`compose.yaml`.

## Development

```sh
.venv/bin/python -m pytest -q
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as
described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
