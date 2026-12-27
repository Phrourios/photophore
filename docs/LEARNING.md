# Learning and production

Learning mode cuts false alerts on a new hub. For the first 14 days the hub
records what is normal on your network and alerts only on a short list of
[never-normal events](#never-normal-classes). You then review the baseline and
start production, where a change from that baseline raises an alert.

!!! warning "Learning cannot spot an attacker who is already there"
    The hub treats traffic it sees during learning as normal. Check the high
    and medium findings of the period before you start production.

## Start production

1. Wait for the learning period to end. The banner on every admin page shows
   the day. To stop sooner, use **End learning early** on the Learning page.
2. Run the [production preview](#preview-production) to see how many alerts to
   expect.
3. Open `/learning?view=advanced` and choose an action for each finding.
4. Press **Start production**. The site stays in learning until you do.

| Action | Result |
|---|---|
| Accept as normal | Suppresses the finding and stores your reason |
| Keep as a finding | Leaves the finding open |
| Fix later | Leaves the finding open and marks it for later work |

Only an admin can open the Learning page. The basic view has a status line and
the **Start production** button. The advanced view adds the baseline counts and
the review table.

### Preview production

This command replays the hub's own event log and prints the alerts per day that
production would raise:

```sh
.venv/bin/python scripts/preview_production.py --db data/photophore.db
```

It learns from the first 70% of the log and runs the rest as production. Use
`--learn-days 14` to set the split. The script opens the database read-only,
works in a temporary copy and sends nothing. On the appliance, run it as the
`photophore` user on `/var/lib/photophore/photophore.db` or on a plain backup.

| Exit code | Meaning |
|---|---|
| 0 | 1 or fewer alerts per day, without counting never-normal events |
| 1 | More than 1 alert per day |
| 2 | Nothing to replay |

## Settings

The **Learning settings** card on `/learning` has these controls. The hub writes
an audit row each time you use one, or start production.

| Control | Effect | Audit row |
|---|---|---|
| Extend learning | Adds days to the current period, up to 30 in total | `learning.extended` |
| End learning early | Ends the period now and opens the review | `learning.ended_early` |
| Go back to learning | In production, starts a new period of the same length and clears the baseline. Events and findings stay | `learning.relearn_started` |

Starting production writes `learning.production_started`.

## What the hub learns

The hub stores every event and finding during learning and shows them on the
normal pages. It marks a finding it can learn as `learned`. Alerts outside the
never-normal list stay in the local inbox as `learning only`, and the hub sends
them to no channel.

| Class | Baseline content |
|---|---|
| Hosts | Hosts seen by a scan |
| Services | `host:port:service` entries with their product and version text |
| Listeners | Listener lines per host sensor |
| Processes | Process lines per host sensor |
| Pairs | First-seen DNS names, network flows and AI egress |

The hub also learns findings on a service or listener, and integration matches
(`vuln.match`, `ext.finding`). The period starts at the oldest stored event, so
the baseline includes events from before your first login.

## Never-normal classes

These events alert in learning and in production, through your channels and
their rate limits. The list is `NEVER_NORMAL` in `app/learning.py`.

| Class | Trigger | Reason |
|---|---|---|
| `exposure.internet` | An event or finding with `exposure: internet` | A service answers from the internet |
| `web.secret-exposed` | `web.exposure` with `git-exposed`, `env-exposed` or `backup-exposed` | Anyone on the network can read a secret, `.env`, `.git` or backup file |
| `ai.no-auth` | `ai.exposure` with `no-auth`, `mcp-no-auth` or `flag:features.auth`, or `scan.diff` with `auth-lost` | An AI endpoint or MCP server on the LAN answers without a login |
| `pot.hit` | `pot.hit` | Someone touched a decoy |
| `vuln.validated` | `vuln.validated` | A proof confirmed a vulnerability on a real target |
| `sensor.key-failure` | A `sensor.health` key failure or tamper event, or a batch refused for a signature, nonce or source failure | A sensor key failed, or a sensor reported tamper. A batch refused only because its timestamp is outside the window (a clock out of sync, as after sleep) is refused and shown on the sensor, and raises no alert |
| `audit.chain-broken` | The audit log hash chain does not verify | The audit log has changed |
| `findings.paused` | `hub.findings` | New detection rules need a findings rebuild |

The hub can learn a wildcard listener (`0.0.0.0` or `::`), because many services
bind that way on purpose.

## Production triggers

In production, these changes raise an alert:

- a new host, or a new port or service on a known host
- a new listener or process on a host sensor
- a version or product change on a known service
- a new DNS name or flow pair
- a new finding, or a learned finding with a different severity
- a never-normal event

After the alert, the hub adds the new item to the baseline, so the next scan
stays quiet. An item you accepted as normal alerts again only if it changes.

### What counts as the same item

| Item | Identity |
|---|---|
| Listener | Protocol, address, port and program. A restart with a new PID is the same listener. On a loopback address, a port from 32768 to 60999 counts as `ephemeral` |
| Process | User, program and model file. A new model file is a new process |
| Host | The MAC address when the scanner can read one, so a new DHCP address is the same host |
| Agent instruction or config file | File content. New content alerts at most once per file per day |

An agent file that changed at least 5 times on at least 3 days during learning
is routine. Its finding stays on the Findings page and does not alert.

## Upgrades

A hub that already holds events older than 24 hours when it first runs a release
with learning mode starts in production. Its baseline is everything it holds, so
you keep the alerts you had before the upgrade. The audit log shows
`system (upgrade)` as the actor. Use **Go back to learning** to learn the network
again.

## Limits

- The hub treats a device that copies a known MAC address as that device.
- An edit to a routine agent file adds a sighting to its finding and raises no
  alert. If you need an alert on each change, take the file out of the job that
  rewrites it.

## Next steps

- [Send alerts to a channel](ALERTS.md)
- [Group findings into a case](CASES.md)
