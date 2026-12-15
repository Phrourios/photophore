# Photophore UniFi sensor

Read-only gateway telemetry for the Photophore hub. The sensor runs as its own
user, holds the UniFi API key in its own config file, and pushes signed
rollup events to the ingest app. The hub never holds the device key.

Python standard library only, 3.12 or later. It imports the Photophore SDK
for event signing and the kind contract.

## What a pass reads

1. `GET /proxy/network/integration/v1/sites` from the local console.
2. `GET /proxy/network/integration/v1/sites/{site}/devices`.
3. `GET /proxy/network/integration/v1/sites/{site}/clients`.

Auth is the local Network API key in the `X-API-KEY` header. The cloud Site
Manager API (`api.ui.com`) is never used. One change-driven `net.device` or
`net.client` event is sent per new or changed row, and a `state: gone` event
when a row disappears. One `sensor.health` event is sent per pass.

Optional local JSON exports add the remaining kinds. They are off when the
config has no path:

- `exports.flows_file` normalised rows `{client, dest, count, bytes_in,
  bytes_out, first_seen, last_seen}` become `net.flow.rollup` plus
  `ai.egress` for a curated AI endpoint list. Top-N per client, one `other` row.
- `exports.threats_file` rows `{action, signature, category, src, dest}`
  become `net.alert`.
- `exports.health_file` `{device, wan: {latency_ms, loss_pct, uptime_pct}}`
  becomes `net.health`.
- `exports.port_forwards_file` rows `{wan_port, lan_ip, lan_port, proto,
  enabled, name}` become `net.portforward` (added 2026-12-15). The file may
  also hold the classic API's `rest/portforward` answer (`{"data": [...]}`
  with `dst_port`, `fwd`, `fwd_port`, `proto`, `enabled`). Those field names
  follow the classic API as documented by the community; they are not yet
  checked against live gear. A port-range forward is skipped. The hub uses
  the forwards to mark a host and port `exposure: internet` for ExploitGraph.

The live Network API route for flows, threats and health is not used in this
slice. The UI Traffic Flows export and the classic API are not stable enough
to call without a live check on the operator's gear; see `docs/TELEMETRY.md`.

## Run

The sensor imports `photophore_sdk` from `sdk/` in this repository. Copy both
packages side by side, then run from that folder (or set `PYTHONPATH`):

```
install -d -m 0755 /opt/photophore-unifi
cp -a sensors/unifi/photophore_unifi sdk/photophore_sdk /opt/photophore-unifi/
install -d -m 0750 /etc/photophore-unifi /var/lib/photophore-unifi
install -m 0600 sensors/unifi/unifi.example.toml /etc/photophore-unifi/unifi.toml
# put the hub sensor key and the UniFi API key in the two files the config names
cd /opt/photophore-unifi && python3 -m photophore_unifi --config /etc/photophore-unifi/unifi.toml run
```

`run` does one pass and pushes, `loop` repeats every `interval_s`, and `push`
only drains the outbox. The outbox is SQLite in `state_dir`; a hub outage
loses nothing.

## Tests

```
python3 -m pytest -q tests/test_telemetry_unifi.py
```

The tests use `fixtures/` only. No network, no console, no key with real
value.
