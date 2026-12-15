# Wazuh bridge

The Wazuh bridge turns Wazuh alerts into Photophore `ext.finding` events. It
runs on the Wazuh manager host as a custom Integrator script. It reads the
alert JSON that Wazuh writes, keeps one open finding per agent and rule, and
pushes signed events to the hub. It opens no port and holds only its own hub
key.

Wazuh has no universal recovery event. A rule match is not a state machine,
so this bridge does not clear a finding just because no new alert arrives.
An operator can clear one agent and rule, or enable a time limit.

## How Wazuh calls it

Wazuh runs the wrapper in `/var/ossec/integrations/` as `root:wazuh`. The
wrapper receives the alert file path as `argv[1]` and ignores the optional
API key and hook URL arguments. It starts the Python module with the bridge
config under `/etc/photophore-wazuh/`.

The script name in `<integration>` must start with `custom-`. The alert file
has the usual `alerts.json` shape: `rule.id`, `rule.level`, `rule.description`,
`rule.groups`, `agent.id`, `agent.name` and `agent.ip`. `full_log` and raw
`data` are never read.

The full install, Wazuh XML block and heartbeat unit are in
[sensors/wazuh/README.md](https://github.com/Phrourios/photophore/blob/master/sensors/wazuh/README.md). The integration
shape comes from the Wazuh manual integration documentation, read on
2026-12-12.

## Events

| Kind | Code | When |
|---|---|---|
| `ext.finding` | `wazuh-<rule.id>` | An alert at or above `min_level`, once per agent and rule |
| `ext.clear` | `wazuh-<rule.id>` | The operator clears it, or `clear_after_h` expires it |
| `sensor.health` | | Every heartbeat |

The target is `agent.name`, then `agent.ip`, then a bounded agent id. The
title is a fixed prefix plus a bounded rule description. The fix text names
the rule and level and does not echo alert text. Severity is high at or above
`high_level`, medium at or above `min_level`, and below that the alert is
dropped.

A repeat alert within `refresh_s` sends nothing. After that the bridge sends
the same finding again to refresh its last-seen time.

## Clearing

- `clear --agent NAME --rule ID` clears one open agent and rule now.
- `clear_after_h` is off by default. When set, the bridge clears a row after
  that many hours without a send. A TTL clear means "not seen recently", not
  "resolved"; a dead agent can make a real finding disappear.

There is no automatic clear on a Wazuh recovery event, because Wazuh does not
provide one for arbitrary rules.

## Limits

- Alerts and stdin are capped at 1 MiB. A larger alert is dropped.
- One finding per agent and rule. An agent name shared by two agent ids
  produces one hub finding.
- The outbox keeps 20000 events by default. A trim drops the oldest findings
  first, so a queued clear survives a hub outage.
- Filters are exact and case-sensitive. Agent filters test `agent.name` and
  `agent.id`; group filters test `rule.groups`; rule filters test `rule.id`.
- Open state is capped at 5000 rows. A save refuses a state file over 1 MiB
  rather than writing a file the next load would quarantine.

## Security

Every alert field is untrusted.

- Only the fixed fields above are read. Strings lose Unicode control, format
  and line-separator characters and are capped before they reach an event.
- Rule ids are reduced to a safe character set before they become a code or
  a state key.
- Input is read with a size cap. Deeply nested JSON, a non-object, invalid
  UTF-8 and an oversized alert are dropped with one short error and a
  documented exit code.
- `full_log` and raw `data` never appear in an event, state or log line.
- State, lock, outbox and alert files are opened with no-follow semantics.
  Symlinks are refused. State and outbox are mode 0600 in a mode 0700
  directory.
- Every command holds one `flock` for its whole transaction, including the
  hub push. Wazuh starts one process per alert and the timer adds another, so
  the SDK outbox has a single writer.
- The hub key is read from a regular file, not a symlink, with mode 0600 or
  stricter, at most 4096 bytes.
- The SDK outbox append still follows a symlink. The 0700 root-owned state
  directory is the control.

## Tests

The tests use fixture alerts and a stub hub. They cover mapping, levels,
filters, dedupe and refresh, TTL on an alert and on a heartbeat, explicit
clear, malformed and oversized input, key modes and symlinks, control and
bidi characters, `full_log` exclusion, outbox caps and clear preservation,
state caps, locking across concurrent alerts and failed writes. No live Wazuh
exists in this lab, so no live integration test was run.
