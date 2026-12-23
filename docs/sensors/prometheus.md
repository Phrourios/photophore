# Prometheus bridge

The Prometheus bridge turns failed scrape targets and fixed PromQL checks into
Photophore findings. Use it if you already run Prometheus and want its failures
next to your security findings. It keeps one finding per failed target or check
result, and clears it when the condition recovers. It stores no metrics.

## Install

You need Python 3.12 or later, the Photophore SDK and access to the Prometheus
HTTP API.

1. On the hub, open **Sensors** and register a sensor of kind `ext`. Give it the
   name you set in `sensor.name`, such as `prometheus-1`.
2. Follow the install steps in
   [sensors/prometheus/README.md](https://github.com/Phrourios/photophore/blob/master/sensors/prometheus/README.md).
   They cover the files, the config and the systemd unit.
3. Run one poll:

    ```sh
    cd /opt/photophore/sensors/prometheus
    python3 -m photophore_prometheus --config /etc/photophore-prometheus/prometheus.toml run
    ```

The bridge runs as its own user and writes only to `state_dir`, which must have
mode 0700. The hub key and the optional Prometheus token need mode 0600 or
stricter.

## Settings

| Setting | Example value | Meaning |
|---|---|---|
| `sensor.interval_s` | `300` | Seconds between polls |
| `sensor.max_outbox` | `20000` | Events kept while the hub is away |
| `prometheus.base_url` | `http://192.168.1.10:9090` | The Prometheus HTTP API |
| `prometheus.token_file` | none | Bearer token file. Needs `https` unless the host is loopback |
| `prometheus.timeout_s` | `10.0` | Deadline per request, 1 to 60 seconds |
| `prometheus.min_failures` | `3` | `down` polls in a row before a finding |
| `prometheus.stale_after_s` | `3600` | Clear a target this long after it leaves the list |
| `[[check]]` | none | `name`, `query`, `severity`, `title` and `fix` of one PromQL check |

## What one poll reads

- `GET /api/v1/targets`: `labels.job`, `labels.instance` and `health` of each
  active target.
- `GET /api/v1/query?query=<fixed query>`: once for each `[[check]]`. The query
  text comes from your config file, never from a response.

The bridge does not write to Prometheus and opens no port.

## Events

| Kind | Code | When |
|---|---|---|
| `ext.finding` | `prom-target-down` | A target stayed `down` for `min_failures` polls |
| `ext.clear` | `prom-target-down` | That target answers `up` |
| `ext.finding` | `prometheus-unreachable` | Prometheus is unreachable or answers unusable data |
| `ext.clear` | `prometheus-unreachable` | Prometheus answers a valid response |
| `ext.finding` | `prom-check-<name>-<digest>` | A configured query returns a result identity |
| `ext.clear` | `prom-check-<name>-<digest>` | A later complete query no longer returns it |
| `sensor.health` | | Every poll, including a failed poll |

The first successful poll records a baseline and opens no target finding. A
target that was down at install reaches the threshold on later polls. An
`unknown` target does not clear an open finding.

## Security

- The bridge refuses redirects and ignores environment proxies. TLS verification
  stays on.
- It accepts HTTP and HTTPS base URLs of 512 characters at most.
- It strips control and format characters from label text and limits its length.
  Two labels that would then look the same get a digest.
- The hub key and the token never appear in an event, a log line or the state
  file.
- It runs no shell, subprocess or eval.

## Limits

- 5000 active targets per poll. The bridge does not watch targets past that
  number, and it stops clearing stale targets while the list is cut.
- 100 results per check. If a query returns more, the bridge clears nothing for
  that check in that pass.
- 50 `[[check]]` entries and 4096 characters per query.
- 8 MiB per HTTP response and 8 MiB for the state file.
- When the outbox is full, the bridge drops the oldest findings first and keeps
  clears as long as it can.
- The outbox append follows a symlink inside `state_dir`, so do not share that
  folder with another user.

## Next steps

- [Wazuh bridge](wazuh.md)
- [Integration SDK](../SDK.md), to write your own bridge
- [Alert channels](../ALERTS.md)
