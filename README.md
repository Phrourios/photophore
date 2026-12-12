# Photophore

Self-hosted home network defense and privacy. One instance per household,
running on your own machine, reached only through your tailnet.

The platform side (network sensors, honeypot, local AI safety) is being
built: see [docs/PLATFORM.md](docs/PLATFORM.md). The hub, its ingest app and
the scanner sensor ([sensors/scanner](sensors/scanner/README.md)) exist; the
honeypot is next.

The privacy modules answer five questions about you:

- **Scorecard** — how visible are you? Password breaches, fingerprint
  surface, email exposure, domain posture, in one audit with a fix list.
- **Sanitize** — what are you about to leak? Strip photo metadata and redact
  documents in the browser. Files never upload.
- **Drop** — how do you share without being watched? End-to-end encrypted
  file links. The server stores ciphertext only.
- **Optout** — how do you get your data back? Track opt-out requests to
  people-search brokers, with generated letters.
- **Watch** — is your exposure growing? Alerts when your email or domain
  shows up somewhere new.

## Privacy invariants

- Your data stays in the instance. Every outbound server call goes through
  one ledgered egress module; the ledger is in the UI.
- Client-side wherever possible: sanitization, password hashing and breach
  lookup, and drop encryption keys never touch the server.
- No telemetry, no analytics, no third-party CDNs or fonts. All assets are
  self-hosted.
- The server binds loopback only. Access is through `tailscale serve`.

Full design, threat model and module contracts: [docs/DESIGN.md](docs/DESIGN.md).

## Quick start

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
scripts/run.sh          # serves on 127.0.0.1:8420
```

Open `http://127.0.0.1:8420`, finish the one-time setup page, and create the
admin account. For tailnet access:

```sh
tailscale serve --bg 8420 tcp
```

## Development

```sh
.venv/bin/python -m pytest tests/ -q
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).