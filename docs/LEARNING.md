# Learning and production

A new Photophore install starts in learning mode. The hub watches the network
and the local host sensors, stores every event and finding, and raises real
alerts only for a short list of never-normal classes. At the end of the
period the admin reviews the baseline and starts production. In production a
change from that baseline is a trigger.

Learning reduces false positives by treating what was seen during the period
as normal. It cannot tell an attacker who was already present during learning
from normal traffic. The review page exists for that reason: a person checks
the high and medium findings of the period before production starts.

## Mode and duration

- The default learning length is 14 days. The setting accepts 7 to 30 days.
- A new install starts in learning mode. Mode, start, planned end and the
  account that changed it are stored in the `settings` table (keys under
  `learning.`). No schema migration is needed.
- The period starts at the hub's oldest event, so events from before the
  first page load are part of the baseline.
- Every mode change is written to the audit log: `learning.production_started`
  and `learning.relearn_started`. Extending, ending early and changing the
  length write audit rows as well.
- While the site is in learning mode, every admin page carries the banner
  `Learning: day N of 14. Alerts only for never-normal events.` and a link to
  the Learning page.
- When the period ends, the site stays in learning mode with the review page
  ready. It does not switch to production until an admin presses
  `Start production`.

## Upgrades

A hub that upgrades to this version with events older than 24 hours does not
start learning. Learning would quietly stop alerts it sent before the upgrade.
It starts in production instead, with a baseline built from everything it
already holds, and the audit log records `learning.production_started` by
`system (upgrade)`. To learn the network again, use Re-learn in Settings.

A wildcard listener on its own (`0.0.0.0` or `::`) is learnable, not never
normal: many services bind that way on purpose. An AI endpoint or MCP server
without auth that the LAN can reach is never normal, whatever it binds to.

## What it learns

During learning the hub stores every event and finding and shows them on the
normal pages. A finding that matches a learnable class is marked `learned` on
the Findings page. The learnable classes are:

- a host seen on the network (`scan.host`, `scan.diff` host-new)
- a service on a host and port (`scan.host` inventory, `ai.exposure`,
  `scan.diff` port-open and service changes)
- a listener or process on a host sensor (`host.inventory` raw listener and
  process lines)
- a DNS name or flow pair first seen in the telemetry rollups
  (`net.dns.rollup`, `net.flow.rollup`, `ai.egress`)
- a finding on a service at a host and port, or a listener finding
- an integration match that does not change (`vuln.match`, `ext.finding`)

The baseline records these counts:

| Class | What it holds |
|---|---|
| Hosts | Every host seen by a scan |
| Services | `host:port:service` entries and their product and version text |
| Listeners | Listener lines per host sensor |
| Processes | Process lines per host sensor |
| Pairs | First-seen DNS names, flow pairs and AI egress pairs |

## Never-normal classes

The never-normal classes live in one table, `NEVER_NORMAL` in
`app/learning.py`. They alert in learning and in production, through the
configured channels and rate limits. Everything else in learning is recorded
with delivery `learning`: it stays in the local inbox, is shown as
`learning only`, and is never sent to a channel.

| Class | Match | Why it always alerts |
|---|---|---|
| `exposure.internet` | Any event or finding with `exposure: internet` | A service answers from the internet |
| `web.secret-exposed` | `web.exposure` with `git-exposed`, `env-exposed` or `backup-exposed` | A secret, `.env`, `.git` or backup file is readable over HTTP |
| `ai.no-auth` | `ai.exposure` with `no-auth`, `mcp-no-auth` or `flag:features.auth`, or `scan.diff` `auth-lost` | An AI endpoint or MCP server answers without authentication on the LAN |
| `pot.hit` | `pot.hit` | Someone touched a decoy |
| `vuln.validated` | `vuln.validated` | A proof validated a vulnerability on a real target |
| `sensor.key-failure` | A `sensor.health` key failure or tamper event, or a sensor batch refused for a key or source failure | A sensor key failed, or a sensor reported tamper |
| `audit.chain-broken` | The audit log hash chain does not verify | The audit log is no longer intact |

## Review before production

`/learning` is the review page, admin only. It has a basic and an advanced
view, stored in a cookie like the Fleet page.

- Basic shows one status line and the `Start production` button. The button
  is disabled until the period ends or an admin ends learning early.
- Advanced shows the counts per class and the full table of high and medium
  findings seen during learning.
- Each review row has three actions:
  - `Accept as normal` suppresses the finding with a reason. The reason is
    stored and shown on the row.
  - `Keep as a finding` leaves the finding open.
  - `Fix later` keeps the finding open and marks it for later work.
- `Start production` stores the accepted baseline, sets the site to
  production, records the actor, resets the event watermark and writes the
  audit row. The site stays in learning until this action runs.

## Preview production

Before you press **Start production**, ask the hub's own history how noisy
production would be:

```sh
.venv/bin/python scripts/preview_production.py --db data/photophore.db
```

It learns from the first 70% of the event log, runs the rest as production and
prints the alerts per day. `--learn-days 14` sets the split. The database is
opened read-only, the work happens in a temporary copy, and nothing is sent.
Exit code 0 means 1 or fewer alerts per day that are not never-normal, 1 means
more, 2 means there was nothing to replay. The appliance runs it as the
`photophore` user on a plain backup or on `/var/lib/photophore/photophore.db`.

## Production triggers

In production the hub compares new events and findings against the accepted
baseline. These changes create an alert:

- a new host
- a new port or service on a known host
- a new listener or process on a host sensor
- a version or product change on a known service
- a new DNS name or flow pair
- a new finding that was not in the baseline
- a learned finding whose severity changes
- every class in `NEVER_NORMAL`

An item accepted as normal stays suppressed and does not alert again unless
it changes. When a trigger fires, the hub adds the new item to the baseline,
so the next scan of the same host or port stays quiet. Trigger alerts use the
existing alert channels, delivery state and per-channel rate limits.

### What counts as the same listener, process or file

- A listener is protocol, address, port and program. The PID is not part of
  it, so a restart is not a new listener. On a loopback address, a port from
  32768 to 60999 counts as "ephemeral": the program and the address are the
  identity. A listener other hosts can reach always keeps its port.
- A process is user, program and model file. Ports and slots in the arguments
  are ignored. A new model file is a new process.
- A host is its MAC address when the scanner reads one. A known device with a
  new DHCP address is not a new host; a service it did not have before still
  alerts.
- An agent instruction or config file alerts when its content is new, at most
  once per file per day. The same content under several names is one alert.
  Content the hub has seen before does not alert.
- A file that changed at least 5 times on at least 3 days during learning is
  routine: its finding stays on the Findings page, but it does not alert.

**Limits.** A device that copies a known MAC address counts as that device. An
attacker who edits a routine file does not raise an alert, only
a new sighting on its finding. Move a file that agents obey out of a
sync job if it must alert on each change.

## Settings: extend, end early, re-learn

The Learning settings card on `/learning` has these controls:

- `Extend learning` adds days to the current period. The total stays between
  7 and 30 days. The action writes a `learning.extended` audit row.
- `End learning early` sets the planned end to now and opens the review
  table. The site stays in learning mode. The action writes a
  `learning.ended_early` audit row.
- `Go back to learning` (re-learn) is shown in production. It needs the
  confirm checkbox and writes a `learning.relearn_started` audit row. It
  starts a new learning period with the current length, clears the baseline
  and learned marks, and keeps every event and finding.

The learning length setting accepts 7 to 30 days. Changing it writes a
`learning.length_changed` audit row.

## Tests

`tests/test_learning.py` simulates a 14-day period with an injected clock
and fixture events only, with no network. It covers the never-normal table,
learning delivery, the baseline review, production triggers for a new port,
known port, version change, new listener, never-normal class and severity
change, re-learn, and the audit rows.
