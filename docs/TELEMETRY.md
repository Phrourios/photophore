# Network telemetry

Network telemetry gives the hub a summary of your gateway: devices, clients,
port forwards and traffic counts. Use it if you run a UniFi gateway and want to
know what joined the network and which ports it forwards from the internet. The
sensor captures no packets and decrypts no traffic.

Photophore 0.4.0 includes one telemetry sensor, `unifi`. The hub also accepts the
sensor kinds `opnsense` and `dnswatch`, but no sensor for them exists.

## Set up the UniFi sensor

You need Python 3.12 or later, a local read-only Network API key from the
console and a machine that can reach both the console and the hub.

1. On the hub, open **Sensors** and register a sensor of kind `unifi`.
2. Copy the sensor and the SDK side by side.

    ```sh
    install -d -m 0755 /opt/photophore-unifi
    cp -a sensors/unifi/photophore_unifi sdk/photophore_sdk /opt/photophore-unifi/
    install -d -m 0750 /etc/photophore-unifi /var/lib/photophore-unifi
    install -m 0600 sensors/unifi/unifi.example.toml /etc/photophore-unifi/unifi.toml
    ```

3. Put the hub key in `/etc/photophore-unifi/key` and the UniFi API key in
   `/etc/photophore-unifi/api-key`, both mode 600.
4. Edit the config, then run one pass. Use `loop` to repeat it.

    ```sh
    cd /opt/photophore-unifi
    python3 -m photophore_unifi --config /etc/photophore-unifi/unifi.toml run
    ```

## UniFi sensor config

```toml
[sensor]
name = "unifi-1"
hub_url = "https://192.168.1.10:8421"
ca_file = "/etc/photophore-unifi/hub-ca.pem"    # hub CA from scripts/photophore_ca.py
key_file = "/etc/photophore-unifi/key"          # hub sensor key
state_dir = "/var/lib/photophore-unifi"
max_outbox = 20000

[unifi]
base_url = "https://192.168.1.1"                # local console, never api.ui.com
api_key_file = "/etc/photophore-unifi/api-key"  # local read-only Network API key
site = ""                                       # empty means the first site
interval_s = 900
verify_tls = true
top_n = 20
timeout_s = 15.0

[exports]                                       # optional, off when absent
# flows_file = "/var/lib/photophore-unifi/flows.json"
# threats_file = "/var/lib/photophore-unifi/threats.json"
# health_file = "/var/lib/photophore-unifi/health.json"
# port_forwards_file = "/var/lib/photophore-unifi/portforward.json"
```

The sensor reads sites, devices and clients from the console API. Flows,
threats, health and port forwards come from JSON files that you export. The file
formats are in
[sensors/unifi/README.md](https://github.com/Phrourios/photophore/blob/master/sensors/unifi/README.md).

`base_url` must not contain credentials.

## Event kinds

| Kind | Sensor | Target | Counters and dimensions |
|---|---|---|---|
| `net.flow.rollup` | unifi, opnsense | client | `dim.client`, `dim.dest`, `dim.bucket`; `count`, `bytes_in`, `bytes_out`, `first_seen`, `last_seen` |
| `ai.egress` | unifi, opnsense | client | Same shape as a flow rollup, for known AI destinations only |
| `net.dns.rollup` | opnsense, dnswatch | client | `dim.client`, `dim.domain`, `dim.blocked` or `dim.action`, `dim.bucket`; `count` |
| `web.category.rollup` | opnsense, dnswatch | client | `dim.client`, `dim.category`, `dim.action`; `count` |
| `net.health` | unifi, opnsense | device or `wan` | `dim.scope`; `latency_ms`, `loss_pct`, `uptime_pct` |
| `net.device` | unifi, opnsense | device name | `dim.id`, `dim.state`, `dim.model`, `dim.firmware`, `dim.mac`; sent on change |
| `net.client` | unifi | client address | `dim.vendor`, `dim.ap`, `dim.signal`, `dim.type`; `raw_hostname`; sent on change |
| `net.alert` | unifi, opnsense | source | `dim.action`, `dim.signature`, `dim.category`, `dim.dest` |
| `net.portforward` | unifi, opnsense | `wan:<proto>/<wan port>-><lan ip>:<lan port>` | `dim.lan_ip`, `dim.lan_port`, `dim.wan_port`, `dim.proto`, `dim.enabled`, `dim.name`, `dim.state` |

Each of the three sensor kinds can also send `sensor.health`. The hub refuses an
event kind that the table does not list for the sensor.

### Port forwards

A sensor sends one `net.portforward` event when it first sees a forward, when
the forward changes, and every 20 hours while it stays the same. A forward that
disappears gets `dim.state: gone`. The
[ExploitGraph integration](integrations/exploitgraph.md) marks the host and port
behind an enabled TCP forward as `exposure: internet`.

### Event fields

The event has nine top-level keys: `v, sensor_id, event_id, ts, kind, severity,
target, summary, data`. The hub rejects others. Telemetry fields go inside
`data`, and readers ignore the ones they do not know. Each rollup carries:

| Field | Content |
|---|---|
| `data.schema` | `photophore.<kind>/1` |
| `data.window` | `seconds`, plus `start` and `end` when the sensor knows them |
| `data.provenance` | `source` and `method` |

`summary` is fixed sensor text and never carries text from a device.

## Storage

The hub keeps one row per site, window, kind and dimension set. It adds up the
counters and keeps the earliest `first_seen` and the latest `last_seen`.

| Rule | Value |
|---|---|
| Window | 1 hour by default, 60 to 86400 seconds |
| Rows per client per window | Top 20 for flow, DNS, web category and AI egress; the rest go in one `other` row |
| Retention | 90 days |

The sensor and the hub both apply the top 20 limit. Per-client totals leave out
the `other` row. The hub also stores each accepted event in its event log, under
the normal [event retention](STORAGE.md).

## Privacy

Photophore does not collect packet payloads, TLS contents or SNI, URLs, query
strings, cookies, authorization headers, request or response bodies, credentials
or prompts. It keeps no row per DNS query or per flow, and it does not link a
device to a person.

- Domain names are personal data. The hub keeps their rollup rows for 90 days.
- Hostnames, SSIDs and alert signatures come from devices. They go in `raw_*`
  fields (4096 bytes at most) or a bounded `dim` value, never in `summary`.
- Device credentials stay in the sensor's own files. The sensor never writes
  them to its state or logs.

## Limits

- The console has no telemetry page. You can see the events on the Events page.
- The tests use recorded responses. Nobody has tested the UniFi sensor against a
  live console.
- The sensor skips a port forward that covers a range of ports.
- You cannot exclude one device or keep a list of private domains.

## Next steps

- [ExploitGraph integration](integrations/exploitgraph.md)
- [Storage](STORAGE.md)
