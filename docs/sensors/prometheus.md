# Prometheus bridge

The Prometheus bridge turns target health and a small set of fixed PromQL
checks into Photophore `ext` events. It runs on the Prometheus host, reads
the HTTP API, keeps its own state and pushes signed events to the hub. It
opens no listening port.

This bridge is not a metric store. It keeps one finding per failed target or
check identity and clears it when the condition recovers. That is enough for
a small site and avoids a second time-series database.

## What one poll reads

- `GET /api/v1/targets` for active scrape targets. The bridge reads
  `labels.job`, `labels.instance` and `health`.
- `GET /api/v1/query?query=<fixed query>` for each `[[check]]` in the config.
  The query text comes from the config file, never from a response.

An optional bearer token is read from a file and sent as a header. The bridge
does not write to Prometheus.

## Events

| Kind | Code | When |
|---|---|---|
| `ext.finding` | `prom-target-down` | A target stayed `down` for `min_failures` polls |
| `ext.clear` | `prom-target-down` | That target answers `up` |
| `ext.finding` | `prometheus-unreachable` | Prometheus is unreachable or answers unusable data |
| `ext.clear` | `prometheus-unreachable` | Prometheus answers a valid response |
| `ext.finding` | `prom-check-<name>-<digest>` | A configured query returns a result identity |
| `ext.clear` | `prom-check-<name>-<digest>` | A later non-truncated query no longer returns it |
| `sensor.health` | | Every poll, including a failed poll |

An `unknown` target is not `up` and does not clear an open finding. A target
that leaves the target list keeps its state for `stale_after_s`; after that
the bridge clears an open finding and drops the row. When the target list is
capped, stale clearing is deferred.

The first successful poll records a baseline and opens no target finding. A
target already down at install reaches the threshold on later polls.

## Install

The full install, config keys and systemd unit are in
[sensors/prometheus/README.md](https://github.com/Phrourios/photophore/blob/master/sensors/prometheus/README.md).

The bridge needs Python 3.12 or later and the Photophore SDK. It runs as its
own user and writes only its `state_dir`, which must be mode 0700. The hub
key and the optional Prometheus token must be mode 0600 or stricter.

Register a sensor of kind `ext` on the hub before the first push. Use
`prometheus-1` or another name that matches `sensor.name`.

## Limits

- 5000 active targets per poll. Targets past the cap are not watched.
- 100 results per check. When a query returns more, clears for that check
  are skipped for the pass.
- 50 `[[check]]` entries and 4096 characters per query.
- 8 MiB per HTTP response and 8 MiB for the state file.
- 20000 queued events by default. A trim drops the oldest findings first and
  keeps clears as long as the cap allows.
- One total deadline per request, 1 to 60 seconds.

## Security

The bridge treats every Prometheus response as untrusted.

- Redirects are refused. Only HTTP and HTTPS base URLs are accepted, and the
  URL is capped at 512 characters.
- Environment proxies are ignored. TLS verification stays on.
- A bearer token requires HTTPS except on a loopback host.
- Response bodies and state files are opened with no-follow semantics and
  read under a byte cap.
- Label text loses control and format characters, is bounded, and gets a
  digest when sanitizing or truncation would otherwise merge two targets.
- The hub key and the token never appear in an event, a log line or state.
- There is no shell, subprocess or eval.

Known limits: a target list over the cap leaves unseen targets unwatched,
and the SDK outbox append follows a symlink inside `state_dir`, so that
directory must be mode 0700 and must not be shared.

## Tests

The tests use a loopback fake Prometheus and a stub hub. They cover the
failure threshold, recovery, source outage, `unknown`, long-label
collisions, capped target lists, slow and oversized responses, redirects,
secret file modes, symlinked state and outbox trimming. No live Prometheus is
needed.
