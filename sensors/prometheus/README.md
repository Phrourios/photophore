# Photophore Prometheus bridge

Target health and fixed PromQL checks from a Prometheus server into the
Photophore hub. The bridge runs as its own user, reads the Prometheus HTTP
API only, and pushes signed `ext` events through the Photophore SDK. It opens
no listening port.

Python standard library only, 3.12 or later. It imports the SDK for event
signing and the outbox.

## What one poll reads

- `GET /api/v1/targets` returns the active scrape targets. The bridge sorts
  them by `labels.job` and `labels.instance` and reads `health` from each
  entry.
- `GET /api/v1/query?query=<url-encoded PromQL>` returns the result vector for
  one configured check. The query text comes from the config file, never from
  a response.

Auth is an optional bearer token from a file, sent as
`Authorization: Bearer <token>`. The bridge sends nothing else and writes
nothing to Prometheus.

## Findings

- `prom-target-down`, severity high, target `job@instance`: a target answered
  `down` for `min_failures` consecutive polls. One finding per target. An
  `up` poll sends `ext.clear` for it. An `unknown` poll is neither up nor
  down: failure counters and the open finding stay as they are.
- `prometheus-unreachable`, severity high, target the configured
  `base_url`, bounded to 200 characters with a digest when longer: Prometheus
  did not answer, or answered something unusable. One finding per outage; a
  successful read clears it. Target findings stay open during the outage,
  because the bridge cannot see their state.
- `prom-check-<name>-<digest>`, severity from the check table, target the
  bounded `base_url`: one finding per result identity. The identity is a 12-character
  digest of the first eight sorted labels, so a result keeps one finding
  across polls. The finding title and fix are fixed config text. Label values
  never reach the summary.

The first successful poll is a baseline: it records health and opens no
target finding. A sensor health event is sent on every poll, including a poll
that cannot reach Prometheus.

A target that leaves the active list keeps its state for `stale_after_s`.
After that the bridge clears an open finding and drops the row, so a removed
target cannot leave a stale finding in the hub. While the target list is
capped, the bridge defers stale clearing: a target missing only because of
the cap must not lose its open finding.

## Install

```
install -d -m 0700 /etc/photophore-prometheus /var/lib/photophore-prometheus
install -d -m 0755 /opt/photophore/sensors/prometheus
cp -r sensors/prometheus/photophore_prometheus /opt/photophore/sensors/prometheus/
cp -r sdk /opt/photophore/sdk
install -m 0600 sensors/prometheus/prometheus.example.toml /etc/photophore-prometheus/prometheus.toml
```

The copy of `sdk/` keeps the path fallback working without an install. An
editable install of `sdk/` works too.

Register a sensor of kind `ext` on the hub's Sensors page, then write its key
to the path in `sensor.key_file` with mode 0600. Edit the example config from
`/etc/photophore-prometheus/prometheus.toml`.

```
python3 -m photophore_prometheus --config /etc/photophore-prometheus/prometheus.toml run
```

`run` does one poll and pushes the outbox. `loop` repeats every
`sensor.interval_s`. `push` drains the outbox only. Run the module from
`/opt/photophore/sensors/prometheus`.

The service unit is `deploy/photophore-prometheus.service`. It runs as
`photophore-prometheus`, keeps the system read-only, and writes only
`/var/lib/photophore-prometheus`. That path must match `sensor.state_dir`.

Exit codes: `0` success, `1` a new finding or a failed read or write, `2` a
usage error from `argparse`.

## Config

`[sensor]` holds `name`, `hub_url`, `key_file`, `state_dir`, `interval_s`
and `max_outbox`. `[prometheus]` holds `base_url`, optional `token_file`,
`timeout_s`, `min_failures` and `stale_after_s`. Each `[[check]]` table holds
`name`, `query`, `severity`, `title` and `fix`. The example file has the
ranges and defaults.

The hub key stays in its file; the SDK reads it when it signs. The bearer
token is held in memory and excluded from the config repr. Neither value is
written to state, the outbox or a log line.

## Limits

- 5000 active targets per poll, in the order Prometheus returns them. Targets
  past the cap are not watched, and the bridge prints that the list was
  capped and defers stale clearing.
- 100 results per check. When a query returns more, the bridge skips clears
  for that check for the pass, because a result may sit outside the cap.
- 50 `[[check]]` entries, 4096 characters per query.
- 8 MiB per HTTP response and 8 MiB for the state file. A larger answer or
  file is refused or ignored. The source target in an outage or check finding
  is at most 200 characters.
- 20000 queued events by default (`max_outbox`). Above the cap the bridge
  drops the oldest findings first and keeps `ext.clear` events as long as
  the cap allows, so a trim does not leave a resolved finding open. It
  prints how many events went.
- One total deadline per request, 1 to 60 seconds. A pass can take up to
  `timeout_s * (1 + number of checks)`.

## Security

The bridge treats every Prometheus response as untrusted.

- Redirects are refused, so a compromised Prometheus cannot point the bridge
  at another host. Only `http` and `https` base URLs are accepted, the URL
  is limited to 512 characters, and a URL with credentials, a query or a
  fragment is rejected.
- Environment proxies are ignored. A local Prometheus read never goes
  through `HTTP_PROXY` or `HTTPS_PROXY`.
- TLS verification stays on. There is no option to turn it off. A
  `token_file` requires `https`, except for `127.0.0.1`, `::1` and
  `localhost`..
- Response bodies are capped before parsing, and a `Content-Length` above
  the cap is refused before any body is read. Reads run against one
  monotonic deadline, so a server cannot hold a pass open by trickling data.
  Malformed JSON, deep nesting, a non-success status and a non-JSON body
  become one `prometheus-unreachable` finding; they do not raise out of a
  poll.
- Label text loses Unicode `Cc` and `Cf` characters, such as U+202E, and
  lone surrogates, and is bounded to 120 characters per label. A target label is at most 256
  characters, the hub's limit. A label that is longer than the display
  bound, or that changes when sanitized, gets a digest of the full raw labels
  after the readable prefix. Two labels that sanitize alike, or differ only
  at the end, therefore keep distinct targets.
- State files use fixed names inside `state_dir`, are opened with
  `O_NOFOLLOW`, read at most `MAX_STATE_BYTES + 1`, and written through an
  exclusive no-follow temp file. A symlinked, oversized, non-regular or
  malformed state file loads as a clean state, including infinite or huge numbers. The
  process sets umask 077, creates `state_dir` owner-only and removes group
  and world bits from an existing one.
- The hub key and the token are read from regular files that must be mode
  0600 or stricter. Both are opened with `O_NOFOLLOW`, so a symlink is
  refused. The key is capped at 8192 bytes and the token at 4096 bytes
  before parsing. The token is checked for control characters and sent only
  as a request header to the configured base URL.
- No shell, no subprocess, no eval, no code from a response.

Known limits: a hostile Prometheus can stall one request for `timeout_s`, and
a pass with many checks can take that long per check. The outbox cap can drop
an undelivered event when the hub is away for a long time; the count is
printed. The SDK outbox file is append-only and follows a symlink in
`state_dir`, so that directory must not be shared with another user.

## Tests

```
python3 -m pytest -q tests/test_prometheus_bridge.py
```

The tests use a loopback fake Prometheus and a stub hub. They cover config
validation, the failure threshold, recovery, `unknown`, an outage and its
clear, the bearer header, check findings and the cap, malformed and oversized
responses, a redirect, a missing token file, a failed state write, a
restart, long-label collisions, a capped target list, a slow body, a
symlinked state file, secret file modes, sizes and symlinks, the plain-HTTP
token rule, environment proxies, a trim that keeps a clear, sanitized-label
collisions, a long base URL, infinite state numbers and the state directory
mode.
