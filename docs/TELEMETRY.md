# Telemetry lane

Status: first vertical slice, 2026-12-12. Additive to the frozen event
contract. No packet capture, no TLS interception, no cloud call.

This page is the contract for network, DNS and web telemetry: the event kinds,
the rollup store, privacy limits and the first sensor's config. The design
note is `research/2026-12-12-telemetry.md`; the product plan is
`research/2026-12-12-product-ecosystem-plan.md`.

## What is built

- Eight new event kinds and three new sensor kinds, additive to
  `app/platform_store.py` and mirrored in `sdk/photophore_sdk/contract.py`.
  A parity test keeps both sides equal (`tests/test_telemetry_contract.py`).
- One pure in-hub rollup store and aggregator, `app/rollups.py`, backed by the
  `net_rollups` table. No network calls, no credentials, no new dependency.
- The first-class `unifi` sensor in `sensors/unifi/`. It is out-of-process,
  read-only, config-file driven, with a SQLite outbox and signed push through
  the SDK.

No telemetry page exists yet. The aggregator exposes the queries a page
needs: `totals`, `destinations`, `category_totals`, `health`, `stats`.

## Envelope

The envelope is frozen at nine top-level keys: `v, sensor_id, event_id, ts,
kind, severity, target, summary, data`. Unknown top-level keys are rejected.
Every telemetry field lives inside `data`. A new optional `data` field is
additive; readers ignore unknown fields. A breaking change gets a new schema
id suffix or a new kind.

## Kinds

| Kind | Sensor | Target | Counters and dimensions |
|---|---|---|---|
| `net.flow.rollup` | unifi, opnsense | client | `dim.client`, `dim.dest`, `dim.bucket`; `count`, `bytes_in`, `bytes_out`, `first_seen`, `last_seen` |
| `ai.egress` | unifi, opnsense | client | same shape as a flow rollup, only for a curated AI destination |
| `net.dns.rollup` | opnsense, dnswatch | client | `dim.client`, `dim.domain`, `dim.blocked` or `dim.action`, `dim.bucket`; `count` |
| `web.category.rollup` | opnsense, dnswatch | client | `dim.client`, `dim.category`, `dim.action`; `count` |
| `net.health` | unifi, opnsense | device or `wan` | `dim.scope`; `latency_ms`, `loss_pct`, `uptime_pct` |
| `net.device` | unifi, opnsense | device name | `dim.id`, `dim.state`, `dim.model`, `dim.firmware`, `dim.mac`; change-driven |
| `net.client` | unifi, opnsense | client address | `dim.vendor`, `dim.ap`, `dim.signal`, `dim.type`; `raw_hostname`; change-driven |
| `net.alert` | unifi, opnsense | source | `dim.action`, `dim.signature`, `dim.category`, `dim.dest` |
| `net.portforward` | unifi, opnsense | `wan:<proto>/<wan port>-><lan ip>:<lan port>` | `dim.lan_ip`, `dim.lan_port`, `dim.wan_port`, `dim.proto`, `dim.enabled`, `dim.name`, `dim.state`; state, not a rollup (added 2026-12-15) |

Sensors and the kinds they may send:

| Sensor kind | Kinds |
|---|---|
| `unifi` | `net.flow.rollup`, `ai.egress`, `net.health`, `net.device`, `net.client`, `net.alert`, `sensor.health`, `net.portforward` |
| `opnsense` | `net.flow.rollup`, `ai.egress`, `net.dns.rollup`, `web.category.rollup`, `net.health`, `net.device`, `net.alert`, `sensor.health`, `net.portforward` |
| `dnswatch` | `net.dns.rollup`, `web.category.rollup`, `sensor.health` |

A sensor key for one kind cannot send another kind's events. The gate is
`KINDS_BY_SENSOR` in `app/platform_store.py`, and the ingest app still
applies it.

`net.portforward` is the exposure lane (`EXPOSURE_EVENT_KINDS`), not a rollup kind: it never
enters `net_rollups`. A sensor sends one event per forward on first sight, on change, once every
20 hours while unchanged (so a 1-day event retention cannot drop it), and with `dim.state: gone`
when it disappears. The hub reads the latest event per forward; the ExploitGraph sync turns an
enabled TCP forward into `exposure: internet` for that host and port.

Every rollup carries `data.schema` (`photophore.<kind>/1`), `data.window`
(`seconds`, and `start`/`end` when the sensor knows them) and
`data.provenance` (`source`, `method`). `summary` is fixed sensor text and
never carries device-controlled text.

## Rollup store

`net_rollups` has one row per `(site_id, window_start, kind, dim_key)`. That
is the unique key. Counters and byte totals sum on conflict; `first_seen`
takes the earliest value and `last_seen` the latest.

- Window: the sensor's window, floored to the hour by default. Accepted range
  is 60 to 86400 seconds.
- Cardinality: top-N (default 20) per client per window, the rest summed into
  one `other` bucket. The sensor applies the cap and the hub applies it again.
- `other` rows are never grouped into the per-client totals query; the
  destination query includes them by design.
- Retention: rollup windows older than 90 days are deleted by the hourly
  prune that already runs for events. Constants are in `app/rollups.py`.
- Accepted telemetry events are also stored in the `events` table, so
  `docs/STORAGE.md` event retention still applies to the discrete rows.

## Privacy limits

Never collected: packet payloads, pcap, TLS contents or SNI, URLs, paths,
query strings, cookies, authorization headers, request or response bodies,
credentials, raw prompts, full per-query DNS rows, full per-flow rows, or a
device-to-person identity.

- Domain names are personal data. They are bounded, kept 90 days, and can be
  deleted with the rollup rows.
- A device-controlled hostname, SSID or alert signature goes in `raw_*`
  (capped at 4096 bytes) or a bounded `dim` value, never in `summary`. It must
  be escaped on every page that renders it.
- Credentials stay in the sensor's config file. They are never written to
  SQLite, state files or logs.

## UniFi sensor config

Full example: `sensors/unifi/unifi.example.toml`. Shape:

```toml
[sensor]
name = "unifi-1"
hub_url = "https://192.168.1.10:8421"
ca_file = "/etc/photophore-unifi/hub-ca.pem"   # hub CA from scripts/photophore_ca.py
# allow_plaintext = true   # explicit opt-out; keep https with ca_file
key_file = "/etc/photophore-unifi/key"          # hub sensor key
state_dir = "/var/lib/photophore-unifi"
max_outbox = 20000

[unifi]
base_url = "https://192.168.1.1"                # local console, never api.ui.com
api_key_file = "/etc/photophore-unifi/api-key"  # local read-only Network API key
site = ""                                        # empty means the first site
interval_s = 900
verify_tls = true
top_n = 20
timeout_s = 15.0

[exports]                                        # optional, off when absent
# flows_file = "/var/lib/photophore-unifi/flows.json"
# threats_file = "/var/lib/photophore-unifi/threats.json"
# health_file = "/var/lib/photophore-unifi/health.json"
```

`base_url` must not carry credentials. The key files are read at startup and
stay in the process. The adapter reads sites, devices and clients only.

## Decisions taken in this slice

- 2026-12-12: The live UniFi Network API route reads sites, devices and
  clients. Flows, threats and health come from optional local JSON exports,
  because the stable local API surface for them was not verified against a
  device this session. Inventing an endpoint would be worse than a documented
  gap.
- 2026-12-12: The hub enforces top-N on ingest, in addition to the sensor,
  so a third-party or buggy `unifi` sensor cannot grow the table without
  bound.
- 2026-12-12: The rollup store keeps rows for all eight kinds, but top-N
  applies only to the four client/destination kinds. Inventory and health rows
  are already change-driven or one per window.
- 2026-12-12: No telemetry page in this slice. The queries and tests are
  ready; the admin page is a separate change.
- 2026-12-12: The `other` bucket is excluded from per-client totals so a
  client's volume is not double counted.

## What is not done

- `opnsense` and `dnswatch` sensors. Their kinds and gate entries exist; no
  adapter code does.
- The telemetry admin page and its capability-question views.
- A live read-only check against a console. The tests use recorded-shape
  fixtures only.
- Per-device suppression, counts-only mode and a private-domain list.
- A measured 7-day storage run. The 100 to 400 MB estimate in
  `docs/STORAGE.md` is still an estimate.

## Tests

```
python3 -m pytest -q tests/test_telemetry_contract.py tests/test_rollups.py tests/test_telemetry_unifi.py
```
