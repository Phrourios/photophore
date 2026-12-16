# Photophore platform design

Status: approved 2026-12-12. Roadmap steps 2 to 5 are built: hub, ingest
app, scanner, honeypot and the two integrations. `DESIGN.md` stays the contract for the privacy modules; this note
adds the network, deception and local AI parts and the rules they follow.

## Decisions (2026-12-12)

- Photophore becomes the platform, an independent open-source project offered by
  Phrourios Security. It is not part of MalCap.
- Primary user: a prosumer or homelabber. Raw detail is visible; a simple
  view comes later.
- Shape: one Photophore hub plus separate sensors. Sensors push events one way.
- Code: this repo, sensors under `sensors/`. Each sensor ships as its own
  container.
- Sensor auth: a per-sensor key, HMAC-signed events.
- Honeypot replies: canned at first. A capped model comes with the public
  honeypot.
- Visibility: private until v0.1 (platform note, scanner and honeypot
  working).
- Ingest: a separate ingest-only listener, not the tailnet (was O1).
- Sites: one site per instance; the schema keeps `site_id` (was O2).
- License: Apache-2.0 (was O3). Operator decision 2026-12-12: Photophore stays
  Apache-2.0 as an independent open-source project.
- Metrics: Prometheus scrapes the hub only (was O4).

## Pillars

| Pillar | Question | Parts |
|---|---|---|
| Privacy | What leaks about you? | Scorecard, Sanitize, Drop, Optout, Watch (exist) |
| Network | What is exposed in your home, and what changed? | Scanner, drift, DNS baseline |
| Deception | Who touches what nobody should touch? | Honeypot, decoy keys, agent tripwires |
| Local AI safety | Are your AI services and models safe to run? | AI service audit, model provenance, quant safety screen |

The local model works as the analyst across all four. It reads sanitized
events and returns a fixed verdict.

## Architecture

```
Photophore hub app (127.0.0.1, tailnet via tailscale serve)
  UI, auth, ledgers, events, alerts, reports, analyst
        |  shared database
Photophore ingest app (127.0.0.1 by default, or one LAN address)
  POST /ingest/v1/events, POST /ingest/v1/join,
  POST /ingest/v1/artifact, GET /metrics
        ^  signed events, one way (sensor -> ingest)
        |
  +-----+-----------+--------------+---------------+
  scanner        honeypot       dns-watch        ai-audit
  (own CT)       (own CT,       (reads Pi-hole   (part of the
                 LAN bind)       logs)            scanner at v0.1)
```

Trust boundaries:

- The hub holds user data (drops, watchlists, secrets). It keeps invariants
  1 to 6 of `DESIGN.md`.
- A sensor holds its own config, its signing key and a local outbox. It
  holds no hub credentials and no user data.
- The honeypot is the least trusted part. It reads attacker input by design.
  A compromised honeypot can send false events with its key and nothing more.
  The hub can revoke that key.
- The hub never connects to a sensor to pull data or run commands. Config
  reaches a sensor by its own deploy, not through the hub.

## Invariant changes

Invariant 4 (per-user isolation) stays for personal data. Network,
deception and AI-audit data belongs to the household, not to one user:

- New platform tables carry `site_id` instead of `user_id`.
- Only admin accounts can read them. A non-admin user sees nothing from the
  platform pillars.

The platform has one site per instance. Every platform row has
`site_id = 1` today, so a later multi-site version needs no table rewrite.
A homelab has one home; an MSP that needs many sites runs one instance per
site until multi-site is designed.

Invariant 5 (loopback bind) stays for the hub app. The ingest app is the
one documented exception, described below. Sensors are separate processes
with their own rules. The honeypot's LAN bind does not change the hub's
bind.

## Ingest app

Sensors reach the hub through a second, small app. It shares the database
with the hub but shares no routes, sessions or templates.

- Default bind is 127.0.0.1, which covers sensors on the same box (one
  compose file). For sensors on other hosts the operator sets
  `PHOTOPHORE_INGEST_BIND` to one LAN address. It never binds 0.0.0.0, and it
  is never published to the internet.
- Routes: `POST /ingest/v1/events`, `POST /ingest/v1/join`,
  `POST /ingest/v1/artifact` and `GET /metrics`. Every other path
  returns 404.
- `POST /ingest/v1/events` requires a valid sensor signature (see the event
  contract) and a source address on that sensor's allow list. Body cap 1 MiB,
  at most 500 events per batch, a rate limit per sensor.
- `GET /metrics` requires a bearer token set at install. Prometheus sends
  it with `authorization` in its scrape config.
- It writes only to `events`, `scan_ledger`, `sensors.last_seen` and the
  fleet tables (`fleet_nodes`, `fleet_join_tokens`, `fleet_artifacts`),
  through one module. A tree test fails if the ingest app imports any other
  table module, router or auth code.
- It never calls out and never connects to a sensor.

Dated note 2026-12-14 (fleet, additive): a third route,
`POST /ingest/v1/join`, trades a one-time join token for a node key. The new
node is pending and its batches get 403 until an admin approves it. Nodes
are sensors of kind `node`, may send only `node.heartbeat` and
`sensor.health`, and write `fleet_nodes` and `fleet_join_tokens` through the
same module. No existing kind, key or route changed. See [FLEET.md](FLEET.md).

Dated note 2026-12-14 (fleet step 2, additive): a fourth route,
`POST /ingest/v1/artifact`, takes a declared inventory or a reach document
from an approved code node. It runs the same signed gate as
`/ingest/v1/events` (one shared function) and writes `fleet_artifacts`
through the same module. See [FLEET.md](FLEET.md#code-node-step-2).

Why not the tailnet: the honeypot would join the tailnet, which puts the
least trusted container next to every tailnet service, and the product
would need Tailscale on every sensor. A user wants sensors that work on a
plain LAN and a honeypot that is cut off from the rest.

## Sensor rules

- S1. Scope file. A sensor acts only on targets in its `scanner.toml` `[scope]`. A
  target outside the file is refused, in code, before any packet leaves.
- S2. Deny list. `scanner.toml` `[scope]` has a `deny` list that wins over every
  include. The default config ships with an empty deny list; each site adds
  its own.
- S3. Scan ledger. Every probe run is logged (target, ports, check,
  start, end, result count) and pushed to the hub, the same way `egress.py`
  logs outbound calls. The ledger is shown in the UI.
- S4. One way. A sensor only sends. It exposes no API to the hub and no
  metrics port; its health reaches Prometheus through the hub.
- S5. Least privilege. Runs as a non-root user. The scanner gets
  `cap_net_raw` and nothing else; the honeypot gets no extra capabilities.
- S6. Outbox. Events wait in a local SQLite outbox until the hub accepts
  them, so a hub restart loses nothing.

## Event contract

One JSON object per event, sent in batches:

```json
{
  "v": 1,
  "sensor_id": "scanner-1",
  "event_id": "uuid4",
  "ts": "2026-12-12T15:04:05Z",
  "kind": "scan.diff",
  "severity": "info|low|medium|high",
  "target": "192.168.1.20:9090",
  "summary": "short text written by the sensor, not by the attacker",
  "data": {}
}
```

- `kind` values at v0.1: `scan.run`, `scan.host`, `scan.diff`,
  `ai.exposure`, `pot.hit`, `pot.session`, `pot.canary`, `sensor.health`.
- Attacker-controlled text only goes in `data`, in fields named `raw_*`.
  `summary` never contains it.
- Signing: `X-Photophore-Sensor`, `X-Photophore-Ts`, `X-Photophore-Nonce`,
  `X-Photophore-Sig` = HMAC-SHA256(key, ts + "\n" + nonce + "\n" + body).
  The hub refuses a timestamp older than 300 seconds or a reused nonce.
- The hub cannot store the key hashed, because HMAC needs the key itself.
  Keys sit in `sensor_keys` in the instance database, like `user_secrets`,
  and this is documented. Since 0.2.0 both tables store wrapped values
  under the KEK (`app/keystore.py`); a copied database holds no readable
  secret.

## Scanner sensor (v0.1)

- Discovery and service detection with nmap, parsed from XML.
- `checks/*.toml`: one file per service fingerprint. Each check names the
  probe (HTTP path, expected fields), what it records and the severity.
- AI service checks at v0.1: llama-swap, llama.cpp server, Ollama,
  LM Studio server, vLLM, Open WebUI, ComfyUI. Each one records bind
  address, auth required or not, version, known CVEs from a local table,
  and the served model list.
- Snapshots in the sensor's SQLite after each run. The diff raises events
  for: new host, host gone, new port, closed port, auth lost, version
  change, new model, removed model.
- Runs on a schedule (systemd timer) and on demand from the CLI.

## Honeypot sensor (v0.1)

- One FastAPI app that copies Ollama `/api/*`, the OpenAI-style `/v1/*`
  (models, chat completions, responses) and LM Studio's server endpoints.
- Enumeration and scans get canned answers from templates. Prompts get a
  canned reply at v0.1.
- Each session gets a unique canary string in its replies. A `pot.canary`
  event links the string to the session.
- Decoy keys: fake `OPENAI_API_KEY` and base URL pairs that point at the
  honeypot. A request with a decoy key raises a `high` event with the
  source address.

Honeypot rules:

- H1. Never run, eval, fetch or store anything an attacker sends, except as
  logged text in `raw_*` fields with a length cap.
- H2. Model pulls are faked. The pot records the name and any digest it is
  given. It never downloads or hosts a model.
- H3. No outbound connections, except the event push to the hub.
- H4. Rate limit per source address, and a cap on stored bytes per session.
- H5. When a model backend comes (public pot), it gets a hard token cap per
  reply, per session and per day.

## Analyst

- Runs in the hub. Calls a model through the OpenAI SDK with a configurable
  base URL (llama-swap by default). One analyst job at a time.
- Input sanitizer: attacker text is quoted, length-capped and marked as
  data. The prompt says the quoted text is untrusted.
- Output: a fixed JSON verdict (`severity`, `category`, `one_line`,
  `confidence`). Anything outside the schema is dropped.
- Never blocks, deletes or changes anything on its own. It writes digests
  and suggestions; a person acts.
- Analyst calls to a remote model go through `egress.py` and the ledger.

## Roadmap

1. This note, reviewed and approved. Done 2026-12-12.
2. Hub: `sensors`, `sensor_keys`, `events`, `scan_ledger` tables; ingest
   endpoint; events and ledger pages (admin only); tests. Done 2026-12-12:
   `app/platform_store.py`, `app/signing.py`, `app/ingest.py`,
   `app/routers/platform.py`, `scripts/run_ingest.py`,
   `tests/test_ingest.py`, `tests/test_platform_pages.py`.
3. Scanner sensor with the AI service checks. Done 2026-12-12:
   `sensors/scanner/` (stdlib plus nmap), `tests/test_scanner.py`. Runs in a
   small LXC container, nightly at 03:17 local time.
   Config moved from YAML to TOML so the sensor needs only the standard
   library. Scope gained `no_probe`: ports found by SYN scan only, with no
   version detection or HTTP, for services a full connection could wake.
4. Honeypot sensor with canned replies and decoy keys. Done 2026-12-12:
   `sensors/honeypot/`, `tests/test_honeypot.py`. Live on its own LAN address (LAN only);
   the scanner flags it on ports 11434, 1234 and 8000, which was the closing
   test. The unit is hardened and holds no capabilities.
5. Integrations: PhrourRepograph (observed inventory import, read-only store)
   and ExploitGraph (reachability from observed versions). Done 2026-12-12,
   plus the Integrations page. The bridge contracts are
   `docs/integrations/repograph.md` and
   `docs/integrations/exploitgraph.md`. The ExploitGraph sync now accepts an
   optional PhrourRepograph reach document and stores the code evidence
   level on each `vuln.match` (2026-12-12).
6. Product plan from the December 2026 research: `BLUEPRINT.md`. The next
   phase, v0.1, is the exposure truth: a Findings page, process and Docker
   checks, version to CVE, decoy tool-call logging, curated defaults.
   Alerting is built: a local inbox for new medium and high findings, plus an
   optional operator webhook through the egress ledger. Later: analyst
   digests, DNS baseline sensor, agent tripwires, model provenance, the quant
   safety screen, the public honeypot on a VPS.
   Dated note 2026-12-16: findings, alerts, cases, the live feed, MCP
   profiles, learning mode, hypervisors and web exposure checks landed in
   v0.4.0rc1. This list stays as history. The current phase order and
   maturity scope guard are in [ROADMAP.md](ROADMAP.md).

## Metrics

Prometheus scrapes one target: the ingest app's `GET /metrics`. A user
adds one scrape job, not one per sensor, and sensors keep no open port.

- Per sensor: `photophore_sensor_last_seen_seconds`, `photophore_sensor_up`
  (seen within two run intervals), events accepted and rejected.
- Per pillar: open findings by severity, honeypot hits and sessions, scan
  ledger runs.
- Labels never carry attacker text. Source addresses of honeypot hits stay
  in the events table, not in metric labels.

## License

Apache-2.0: an explicit patent grant and an open-source project offered by
Phrourios Security. Copyright line: Soteria Solutions LLC and Photophore
contributors, as in `NOTICE`. The relicense from MIT was clean: every commit up
to 2026-12-12 has one author. Operator decision 2026-12-12: Photophore remains
Apache-2.0 and independent of the all-rights-reserved core ruling.

## Open questions

- None open. New questions go here.

## Name

The project was called NoEyes until 2026-12-12. That name clashed with
NoEyesVPN, Ymsniper/NoEyes (a 147-star E2E chat tool), noeyes.org and
NoEyes.Detector. Photophore was checked the same day across GitHub, PyPI,
npm, domains and web search: the only product using it is an iOS synth app.
A trademark search (USPTO, EUIPO) is still needed before launch. A
photophore is the light organ deep-sea fish use to see in the dark and to
lure prey.
