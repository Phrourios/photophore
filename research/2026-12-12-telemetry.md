# Photophore telemetry: native sensors for network, web protection and stats

Status: research and design note, not committed. Date: 2026-12-12. Author: telemetry architect (subagent).
Repository read only: `/home/tcrypt/Work/phrourios/security/Photophore`, no file changed.
Prototype: `/tmp/photophore-research/prototype-telemetry/` (17 offline tests pass, see section 13).

Labels used below: **(fact)** measured or read from a source this session; **(estimate)** a reasoned
number, not measured; **(opinion)** a design judgement. Every external claim carries a URL and an
access date of 2026-12-12 in section 14.

## 0. Constraints applied

Operator, 2026-12-12 14:24:

- Do not turn Photophore into a SIEM. Ingest metadata and rollups, never raw packets.
- Preserve the hub, signed events, existing tests, and the no-packet-capture, no-TLS-interception rule.
- No cloud telemetry. No real credentials or real network scans in this work.

Operator update, 2026-12-12 14:36 (overrides the earlier "external connector" bias):

- First-class Photophore sensors are the default.
- The core ecosystem must be self-contained and must not depend on a third-party security platform.
- UniFi, OPNsense, web-protection and stats ship as native Photophore sensors or adapters in this repo.
- Third-party tools are optional enrichment only.

This note therefore designs three native, out-of-process sensors plus one small in-hub read path. It
does not depend on Security Onion, Suricata as a platform, a SIEM, a cloud account, or a mirror port.

## 1. What the platform already gives us (fact)

Read from the repo this session:

- The hub binds `127.0.0.1`, stores everything in SQLite, and reaches the outside only through
  `app/egress.py`, which ledgers every call (`docs/DESIGN.md`, `docs/PLATFORM.md`).
- Sensors push one way. `app/ingest.py` accepts one signed batch at `POST /ingest/v1/events`, with
  HMAC-SHA256, a timestamp window, a nonce table, a source allow list, a 1 MiB body cap, at most 500
  events, and a per-sensor rate limit.
- The event envelope has exactly nine top-level keys: `v, sensor_id, event_id, ts, kind, severity,
  target, summary, data` (`app/platform_store.py`). Unknown top-level keys are rejected.
- Event kinds are gated per sensor kind by `KINDS_BY_SENSOR` (`scanner`, `honeypot`, `host`, `dns`,
  `ai-audit`, `ext`, `other`). A stolen key cannot write another sensor's kinds.
- The scanner already runs scoped nmap (SYN discovery, light `-sV`), parses XML, and runs declarative
  TOML checks in `sensors/scanner/checks/ai.toml` through `checks.py`. Probes are read-only GETs.
- The SDK (`sdk/photophore_sdk`) signs batches and keeps an outbox, so a hub restart loses nothing.
- Storage is disciplined: events default to 180 days, retention is clamped, prune runs hourly, and
  `docs/STORAGE.md` already budgets DNS and flow rollups at 90 days, 100 to 400 MB, top-N per device.

Implication (opinion): telemetry must arrive as *rollups* from first-party out-of-process sensors.
The only hub change needed is additive: new kind names in two tuples plus a pure aggregation/read
path with tests. The ingest, signing, nonce, source allow list and outbox stay as they are.

## 2. Research findings

### 2.1 UniFi Network

Facts (all accessed 2026-12-12):

- UniFi has four APIs (community guide checked against the OpenAPI specs, Network API v11.0.97):
  - **Network API** (also called Integration API): runs on the console, auth `X-API-KEY` with a
    *local* key, base `https://{console}/proxy/network/integration/v1/`, official and versioned.
  - **Site Manager API**: cloud, `https://api.ui.com/v1/`, key from `unifi.ui.com`, read-only fleet
    data (hosts, sites, devices, ISP metrics, SD-WAN).
  - **Cloud Connector**: cloud, forwards a request to a console's local API.
  - **Classic API**: cookie + CSRF, undocumented, and the only place for some data (DPI, events,
    alarms, system log). It is what the web UI uses and can change in any release.
- Official API help confirms the split: Site Manager for aggregated cloud insight, local
  "Network > Integrations" for per-site detail and control.
- System logs export to a SIEM/syslog server as **CEF** under Integration > System Logging / SIEM,
  with categories Monitoring, Internet, Power, Security, System. Alarm Manager can also send
  **webhooks** (GET and POST), push and email.
- **Traffic Flows** (Network 9.1+, UniFi OS 4.2.8+) show completed sessions: source/destination and
  ports, blocked/allowed, risk, policies applied, bytes, duration. Retention is per gateway model,
  from 10,000 flows (UDM/UDR) up to 1,000,000 or more (UDM Pro Max, EFG). Blocked-only logging is
  the default on small gateways; allowed+blocked needs a Pro-class gateway with storage.
- Flow export methods: CSV from the UI, and **NetFlow (IPFIX)** under Settings > CyberSecure >
  Traffic Logging. SIEM export of traffic logs is marked "future".
- Site Manager rate limits: 429 with `Retry-After`; Cloud Connector 100 requests/minute/console.
  Device shapes (`reportedState`, `statistics`, `meta`) change between versions; read them defensively.

Design consequence (opinion): default to the **local Network API with a read-only local key**. Add
an optional IPFIX listener and an optional syslog/CEF listener for gateways whose API does not expose
flows or threats. Keep the Site Manager cloud API off by default, because "no cloud" is a rule.

### 2.2 OPNsense

Facts (accessed 2026-12-12):

- API shape: `https://opnsense.local/api/<module>/<controller>/<command>/[params]`, `GET` reads,
  `POST` writes, JSON bodies, HTTP basic auth with key + secret. Effective Privileges and ACLs decide
  what a key may touch, so a **read-only user** is possible.
- NetFlow: Reporting > NetFlow is a kernel `ng_netflow` exporter (very low overhead). Versions 5
  (IPv4) and 9 (IPv4 + IPv6). You pick interfaces, an "Egress only" filter to avoid double counting,
  "Capture local" for the on-box Insight analyzer, and destinations as `ip:port`.
- Insight analyzer detail levels: last 2 hours at 30 s, 8 hours at 5 min, 1 week at 1 hour, 1 month
  at 24 h, 1 year at 24 h. Top usage per interface (IPs and ports), CSV export.
- Flow API: `/api/diagnostics/netflow/{status,is_enabled,getconfig}` and
  `/api/diagnostics/networkinsight/{top,timeserie,export,get_metadata,get_interfaces}`. This gives
  aggregates and metadata without running our own collector.
- Unbound DNS reporting (OPNsense 23.1+): Reporting > Unbound DNS keeps a **7-day rolling window**
  with total, resolved, blocked and blocklist size; per-client and query graphs; top passed and
  blocked domains; a details feed with client, domain, record type, action (pass/block/drop), source,
  rcode, resolve time, TTL and the blocklist name. Log Queries/Replies exist but slow the resolver.
- Suricata/IDS: logs under Services > Intrusion Detection > Log File, and the core IDS API exists.
  Alerts carry signature, action, src, dest, category.
- Syslog: configurable remote destinations and a syslog settings API. Firewall log is also readable
  at `/api/diagnostics/firewall/log`.

Read-only adapter can collect (opinion): interface and system health, NetFlow/IPFIX records by
listening on UDP (metadata, not packets), Unbound rollups via the reporting export, and Suricata
alerts via syslog or the IDS API. It never needs a POST or a write privilege.

### 2.3 Web protection without TLS interception

Facts (accessed 2026-12-12):

- **Pi-hole v6** folded the web UI and REST API into `pihole-FTL`. Auth is `POST /api/auth` returning
  a session id sent as `X-FTL-SID`; app passwords skip 2FA. Read endpoints: `/api/stats/summary`,
  `/api/history`, `/api/stats/top_domains?blocked=true`, `/api/stats/top_clients`,
  `/api/stats/upstreams`, `/api/queries?length=&client_ip=&domain=`. All DNS-level.
- **AdGuard Home** exposes a REST API under `/control/*` (status, stats, querylog, filtering) with a
  published OpenAPI spec. DNS-level.
- **OPNsense Unbound** gives per-client, per-domain pass/block/drop and the blocklist name, which is
  the first-party path because OPNsense is already a native sensor.
- A proxy (Squid on OPNsense) logs URLs, but HTTPS URLs need TLS interception to see paths. That
  breaks the no-TLS-interception rule (opinion: exclude proxy URL logs from the default product;
  DNS metadata is enough for categories, top blocked and volume).

Design consequence: web protection is a **conflict between the rule and the data**. We can show
blocked/allowed categories, top blocked domains, and per-client counts from DNS metadata. We cannot
and must not show full URLs or HTTPS contents. State this in the UI, not only in docs.

### 2.4 NMAP and custom scanner tools

Facts (accessed and measured 2026-12-12):

- Nmap 7.992 is installed on this host, with 620 NSE scripts under `/usr/share/nmap/scripts` (measured
  with `nmap --version` and `ls | wc -l`).
- NSE scripts are Lua 5.4, selected with `-sC` or `--script`, and their results land in normal and
  XML output. Categories include discovery, safe, version, vuln, and intrusive/exploit.
- The repo already parses nmap XML and runs declarative TOML checks. That is the right base.

Design (opinion): keep nmap in the scanner sensor. Custom checks become **declarative check packs**,
not code:
- A pack is TOML or JSON with a fixed schema: `id, name, version, author, source_url, source_date,
  license, sha256, requires: {nmap, nse_scripts}, scope: {ports, services}, probes: [read-only GET
  with JSON-path assertions], findings: [{code, severity, summary}]`.
- The sensor validates the pack, refuses unknown keys, and executes only the fixed probe grammar the
  current `checks.py` already supports (status, header, content-type, JSON keys/equals). No eval, no
  shell, no Lua authored by the user.
- NSE is allowed only as a **named, hash-pinned, reviewed** script run by the sensor. The scan ledger
  records script name and sha256.
- "Advanced custom tools from the local master hub" run as separate `ext` connectors or first-party
  sensors in a tie-in repository. The hub lists them and their health, but never imports or executes
  their code. This is the existing SDK model, not a new runtime.

### 2.5 Storage and privacy baseline

Facts (from the repo):

- One event is about 317 bytes of payload; 239 live events sit in 108 KB (README and `docs/STORAGE.md`).
- Events default to 180 days; retention is clamped 1 to 3650 days; prune runs hourly.
- `docs/STORAGE.md` already plans DNS and flow rollups at 90 days, top-N per device per hour + one
  "other" bucket, 100 to 400 MB for 90 days (estimate in that doc).
- Raw packets, every DNS query, every flow, raw prompts and bodies are explicitly not stored by
  default.

This note keeps those numbers and adds rollup kinds. It does not add a log lake.

## 3. Native sensor architecture

```
                 (all out-of-process, first-party, signed push)
  +-------------+   +--------------+   +---------------+
  | unifi       |   | opnsense     |   | dnswatch      |
  | sensor      |   | sensor       |   | sensor        |
  | local API   |   | API + IPFIX  |   | Unbound /     |
  | + optional  |   | + syslog     |   | Pi-hole /     |
  | IPFIX/syslog|   |              |   | AdGuard       |
  +------+------+   +------+-------+   +-------+-------+
         |                 |                   |
         +-------- signed rollup events -------+
                           |
                 POST /ingest/v1/events  (existing, unchanged)
                           |
                 Photophore hub (127.0.0.1, tailnet)
                   + pure rollup aggregator (reads DB only)
                   + dashboard pages (admin only)
```

Why out-of-process, first-party (opinion):
- The hub keeps invariants 1 to 6 of `DESIGN.md`. Device credentials live in the sensor's own file,
  not in the hub. A revoked sensor key stops it.
- A compromised sensor can send false events with its own key and nothing more. The hub can revoke.
- No third-party code runs in the hub. The "native" part is that Photophore owns the sensor code,
  the schema, the parser and the tests. It does not depend on a third-party security platform.
- It matches the existing rule "prefer an external connector or sensor over new code in the hub".

Why not in-process: an in-hub poller would need device credentials in the hub, would add outbound
calls to the ledger, and would run third-party-shaped parsing next to user data. Reject it.

The only in-hub addition is a **pure aggregator/reader** that folds stored rollups into views. It
makes no network calls, imports only the DB module, and has its own tests. This mirrors
`findings.derive()` today.

### Sensor kinds (additive to `platform_store.py`)

| Sensor kind | Runs | Credential (sensor-owned) | Emits |
|---|---|---|---|
| `unifi` | own container/LXC or host service | local read-only API key; optional IPFIX/syslog | `net.device`, `net.client`, `net.health`, `net.alert`, `net.flow.rollup`, `ai.egress`, `sensor.health` |
| `opnsense` | own container/LXC or host service | read-only API key+secret; optional syslog | `net.device`, `net.health`, `net.alert`, `net.flow.rollup`, `net.dns.rollup`, `web.category.rollup`, `ai.egress`, `sensor.health` |
| `dnswatch` | own container/LXC | local DNS-filter app password/token | `net.dns.rollup`, `web.category.rollup`, `sensor.health` |

Adding these needs three additive edits, each reviewed and tested: `SENSOR_KINDS`,
`KINDS_BY_SENSOR`, and `EVENT_KINDS` in `app/platform_store.py`, plus matching constants in
`sdk/photophore_sdk/contract.py`. The existing kinds and gate logic do not change. A parity test
like the current one keeps both sides equal.

## 4. Telemetry event schema

The envelope is frozen. Do not add top-level keys. All new fields live inside `data`.

```json
{
  "v": 1,
  "sensor_id": "opnsense-fw",
  "event_id": "0b6f...uuid",
  "ts": "2026-12-12T15:09:59Z",
  "kind": "net.flow.rollup",
  "severity": "info",
  "target": "192.168.1.20",
  "summary": "top destination",
  "data": {
    "schema": "photophore.net.flow.rollup/1",
    "window": {"start": "2026-12-12T15:05:00Z", "end": "2026-12-12T15:10:00Z", "seconds": 300},
    "dim": {"client": "192.168.1.20", "dest": "api.openai.com", "bucket": "top"},
    "count": 2,
    "bytes_in": 13000,
    "bytes_out": 2000,
    "ports": [443],
    "first_seen": "2026-12-12T15:06:40Z",
    "last_seen": "2026-12-12T15:07:20Z",
    "provenance": {"source": "unifi-network-api", "method": "flow", "version": "v11.0.97"}
  }
}
```

### Kinds and their `data.dim`

| Kind | Primary `target` | `dim` | Counters |
|---|---|---|---|
| `net.flow.rollup` | client | client, dest, bucket | count, bytes_in, bytes_out, ports, first/last |
| `net.dns.rollup` | domain | client, domain, blocked, blocklist, bucket | count, first/last |
| `web.category.rollup` | client | client, category, action | count |
| `net.health` | `wan` or device | scope | count, latency, loss, uptime |
| `net.device` | device name | state, model, firmware, mac | none (change-driven) |
| `net.client` | client IP | hostname (raw_), vendor, ap, signal | none (change-driven) |
| `net.alert` | src or sensor | action, signature, category, src, dest | none |
| `ai.egress` | client | dest, bucket | count, bytes_in, bytes_out, first/last |

`net.client` and `net.device` are emitted only on change or first seen, never on every poll. Rollups
are emitted once per window per dimension key. `summary` is written by the sensor and never contains
untrusted text. Any DHCP hostname, SSID or alert string that a device controls goes in `raw_*`
(capped at 4096) and is escaped on every page.

### Additive change rules

1. `v` stays `1` for additive changes. A breaking change gets a new number and a migration note.
2. A new `kind` is additive. It needs an entry in `EVENT_KINDS`, `KINDS_BY_SENSOR`, the role table,
   docs and a test. Old readers ignore it.
3. A new optional `data.*` field is additive. Readers must ignore unknown fields. Never reuse a
   field name with a different meaning.
4. A new required field, a type change, or a semantic change bumps the `schema` id suffix (`/1` to
   `/2`). If the meaning of the event changes, define a new kind instead.
5. Never reuse a kind name or change severity semantics. `info` means a rollup or health sample;
   `low/medium/high` come from the source device or a check.
6. Caps are fixed: target 256, summary 512, `data` 64 KiB, `raw_*` 4 KiB, batch 500, body 1 MiB.
7. Deprecation: mark the kind or field, keep reading it for at least one hub minor range, remove only
   after a stated version. Record the removal in the changelog.

Cardinality: top-N per (client, hour) plus one `other` bucket per client, N = 20 default. Categories
come from a fixed enum (ads, tracking, social, adult, gambling, malware, ai, other). A noisy client
cannot create unbounded rows.

## 5. Adapters

| Adapter | Placement | Transport | Auth | What it reads | Why |
|---|---|---|---|---|---|
| `sensors/unifi` | out-of-process, first-party | local HTTPS | local read-only API key | devices, clients, DPI/top dest, ISP health, threats; optional IPFIX v9 + syslog CEF | native, no cloud, least privilege |
| `sensors/opnsense` | out-of-process, first-party | local HTTPS + UDP | read-only key+secret; syslog | system/interface health, NetFlow v9 or Insight aggregates, Unbound report, Suricata alerts | native, metadata only |
| `sensors/dnswatch` | out-of-process, first-party | local HTTPS | app password/token | DNS query rollups and blocklist hits | native web protection stats |

Both `unifi` and `opnsense` are prototyped (section 13). `dnswatch` is designed, not prototyped.

In-process (integration) use is limited to the pure aggregator. No adapter runs in the hub.

Default paths (opinion):
- UniFi: local Network API first. IPFIX and syslog are opt-in for gateways that expose flows or
  threats only there. Site Manager cloud is off by default and called "optional enrichment".
- OPNsense: read-only API for health and Unbound, plus UDP IPFIX v9 listener. Syslog is opt-in.
- dnswatch: OPNsense Unbound is the first-party default. Pi-hole v6 and AdGuard Home are optional
  source profiles, because some homes already run them. They are read as data, not depended on.

## 6. Dashboard: six questions

Admin only, same as the platform pages today. Labels never carry attacker text. Source addresses
stay in tables, not metric labels.

| Question | Data source | Logic |
|---|---|---|
| Top clients | `net.flow.rollup` | group by `dim.client`, sum bytes and count over the selected window; sort desc |
| Top destinations | `net.flow.rollup` + `net.dns.rollup` | group by `dim.dest`; join a DNS name when the dest is an IP; show category |
| Blocked or allowed web categories | `web.category.rollup`, `net.dns.rollup` | stack allowed vs blocked per category and per client; top blocked domains |
| Gateway health | `net.health`, `net.device` | WAN latency, loss, uptime, device up/down, firmware age; one strip per device |
| AI-service egress | `ai.egress`, `net.flow.rollup` | dest matches a curated AI endpoint list or a local AI port (11434, 9090, 8000, 1234); show first seen, client, bytes |
| What changed | diff against previous window | new client, new destination, new blocked spike, device down, new AI egress; reuse the `scan.diff` pattern |

The "what changed" view is the product's existing identity, so make it the default tab, not a
buried report.

## 7. Storage and privacy

- **Retention**: events 180 days (existing). Network and DNS rollups 90 days. Alerts 180 days.
  Evidence on demand stays out of scope. Disk guard at 500 MB free stops rollups first, as
  `docs/STORAGE.md` says.
- **Tables**: add `net_rollups(site_id, window_start, kind, dim_key, client, dest, domain, category,
  action, count, bytes_in, bytes_out, first_seen, last_seen, sensor_pk, provenance)` with a unique
  key on `(window_start, kind, dim_key)`. Delete by `window_start` on prune. This keeps the events
  table for discrete events and keeps rollup volume bounded.
- **Estimate**: 10 clients, 1 rollup per (client, dest) per hour, top-N 20, 90 days, about 10 to 40
  destinations per client. Rough upper bound 10 x 20 x 24 x 90 = 432,000 rows; at about 200 bytes a
  row that is under 100 MB. Call it 100 to 400 MB for 90 days (estimate, matches `STORAGE.md`).
- **Never collect**: packet payloads, pcap, TLS or SNI, URLs, paths, query strings, cookies,
  authorization headers, request or response bodies, credentials, raw prompts, full per-query DNS
  logs, full per-flow logs, or device-to-person identity. No cloud telemetry.
- **Privacy controls**: per-device suppression, private-domain list, category-only mode, retention
  setting, export and delete. Domain names are personal data; say so and let the user delete them.
  A "counts only" mode stores category counts with no domain names for users who want that.

## 8. NMAP and custom checks, with provenance

- Keep nmap in the scanner. Fixed flags, `-oX -`, parse XML. No shell, no user-supplied argv.
- Check packs are data. The manifest carries `id, name, version, author, source_url, source_date,
  license, sha256, requires`, a fixed probe grammar, and finding codes. The sensor validates the
  pack with a JSON-schema subset (the SDK manifest already does this) and runs only read-only probes.
- Provenance is stored twice: in the scan ledger row (pack id, version, sha256, nmap version, NSE
  script hashes) and in `data.provenance` on the event.
- NSE scripts are allowed only as named, hash-pinned, reviewed files. The ledger records the name
  and hash. Never load Lua from the hub or from a user path at runtime.
- "Advanced custom tools from the local master hub" are separate `ext` connectors or first-party
  sensors, registered and health-checked by the hub, run as their own user. The hub never imports or
  execs them. This is the existing SDK boundary, not a new one.

## 9. 30-day MVP

Target: 2027-01-11 (30 days from 2026-12-12). Dates are targets for a small team (opinion).

Week 1 (12 to 18 Dec), schema and read path:
- Add the three sensor kinds and eight event kinds to `platform_store.py` and `contract.py`, with a
  parity test. No behaviour change to existing kinds.
- Add the pure rollup aggregator and `net_rollups` table, with offline tests.
- Publish the schema in `docs/` and add `docs/TELEMETRY.md`.

Week 2 (19 to 25 Dec), UniFi sensor:
- Local API poller: devices, clients, DPI/top destinations, ISP health, threats.
- Optional IPFIX v9 listener and syslog CEF parser behind config flags, off by default.
- Recorded-fixture tests; one live read-only smoke on the operator's own lab gear with consent.

Week 3 (26 Dec to 1 Jan), OPNsense sensor:
- Read-only API poller: system/interface health, Unbound report, IDS alerts.
- IPFIX v9 listener and syslog parser. Rollup folding with top-N + other.
- Fixture tests plus one live read-only smoke.

Week 4 (2 to 8 Jan), dnswatch and dashboard:
- dnswatch source profiles: OPNsense Unbound (default), Pi-hole v6, AdGuard Home.
- Dashboard pages for all six questions, admin only, with the changed tab first.
- Docs, privacy page, retention setting.

Exit window (9 to 11 Jan):
- Exit criteria: existing 506 tests still pass; new tests are additive; 7 days of rollups from a
  10-client test stay under 50 MB; all six questions answer; no new hub egress (ledger empty for
  telemetry); no packet capture and no TLS interception; one live read-only smoke per sensor.

What to drop (opinion):
- UniFi Site Manager cloud, Cloud Connector, and any cloud account.
- Suricata rule management, IPS control, and packet capture.
- Squid/proxy URL logs and anything that needs TLS interception.
- Raw flow storage, per-query DNS rows, and full packet or flow retention.
- Multi-site, ML anomaly detection, and the analyst on telemetry in v1.
- Live streaming dashboards; 5-minute and 1-hour rollups are enough.

## 10. Risks and open questions

- **UniFi API drift**: the classic API is undocumented and Network 11 moved stats to a new engine.
  Mitigation: use the official Network API first, keep classic calls behind one module, pin versions
  with `GET /v1/info`, and treat 429 as normal. (fact + opinion)
- **Flow volume**: a chatty client can dominate. Mitigation: top-N + other per client per hour.
  Measure real cardinality on a home network before v0.2 (it is unmeasured in the repo today).
- **DNS names are personal**: keep retention short, offer counts-only mode, and never store URLs.
- **Two sensors on one gateway**: if both UniFi and OPNsense see the same flow, counts double.
  Mitigation: one flow source per site, chosen in config, and a `source` tag on every rollup.
- **IPv6**: UniFi NetFlow IPFIX supports it; OPNsense v5 does not, v9 does. Default to v9. Confirm on
  the operator's gear before claiming coverage.
- **Nmap licensing**: nmap is an external dependency, not bundled. Keep it that way (opinion).

## 11. Recommended MVP (short)

Ship three native out-of-process sensors (`unifi`, `opnsense`, `dnswatch`), eight rollup/health kinds
inside the frozen envelope, one pure in-hub aggregator, and a six-question admin dashboard. Default
to local APIs and DNS metadata. No cloud, no packet capture, no TLS interception, no raw flows.

## 12. What not to build

- A SIEM, a log lake, or a packet engine.
- A cloud dependency (Site Manager first, Cloud Connector first).
- A plugin runtime in the hub.
- Arbitrary user code as a "custom check".
- URL or TLS-content visibility.
- Per-query or per-flow raw storage.
- Multi-site, ML anomaly detection, or an analyst on telemetry in the 30-day slice.

## 13. Prototype

Path: `/tmp/photophore-research/prototype-telemetry/`

- `telemetry.py`: frozen envelope, kinds and roles, additive-rule validator, top-N + other folding,
  deterministic output.
- `adapters.py`: UniFi and OPNsense adapters as pure functions over fixtures (no network).
- `fixtures/`: recorded-shape JSON for UniFi snapshot and flows, OPNsense Unbound, categories, alerts.
- `test_offline.py`: 17 tests. Command and result:
  `python3 -m unittest discover -s . -v` -> `Ran 17 tests ... OK`.

What it proves: the envelope matches the hub's nine keys; unknown top-level keys are rejected while
unknown `data` fields are allowed; forbidden fields are rejected at any depth; top-N + other bounds
cardinality; both adapters produce valid events with provenance; output is deterministic and has no
forbidden keys. It does not prove live device compatibility, real cardinality, or dashboard queries.

## 14. Sources (all accessed 2026-12-12)

Official:
- UniFi official API help: https://help.ui.com/hc/en-us/articles/30076656117655-Getting-Started-with-the-Official-UniFi-API
- UniFi developer portal, Site Manager: https://developer.ui.com/site-manager/v1.0.0/gettingstarted
- UniFi developer portal, Network: https://developer.ui.com/network/v11.0.97/gettingstarted
- UniFi System Logs and SIEM (CEF, webhooks): https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration
- UniFi Traffic Flows and NetFlow/IPFIX: https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network
- OPNsense API reference: https://docs.opnsense.org/development/api.html
- OPNsense NetFlow exporter: https://docs.opnsense.org/manual/how-tos/netflow_exporter.html
- OPNsense NetFlow export and Insight: https://docs.opnsense.org/manual/netflow.html
- OPNsense Unbound reporting: https://docs.opnsense.org/manual/reporting_unbound_dns.html
- OPNsense log files: https://docs.opnsense.org/manual/logging_services.html
- OPNsense diagnostics API (netflow, networkinsight, firewall log): https://docs.opnsense.org/development/api/core/diagnostics.html
- OPNsense syslog API: https://docs.opnsense.org/development/api/core/syslog.html
- Pi-hole API: https://docs.pi-hole.net/api/
- AdGuard Home OpenAPI: https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/openapi/openapi.yaml
- AdGuard Home overview: https://adguard-dns.io/kb/adguard-home/overview/
- Nmap Scripting Engine: https://nmap.org/book/nse.html

Community (checked, not official):
- UniFi API best practices, checked against the OpenAPI specs: https://github.com/uchkunr/unifi-best-practices
- Pi-hole 6 API practical guide: https://nopefox.com/guides/pi-hole-6-api/
