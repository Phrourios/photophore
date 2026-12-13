# Photophore Wazuh bridge

Turns Wazuh alerts into Photophore `ext.finding` events. The bridge runs as
its own `ext` sensor on the Wazuh manager host, holds only its own hub key,
and connects out to the hub. It opens no port and accepts no inbound
connection.

Standard library only. It imports the Photophore SDK for event signing, the
outbox and the kind contract. It does not read Wazuh's database or its API;
it reads the alert JSON that Wazuh's Integrator hands to the script.

## How Wazuh calls the script

Source: <https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html>,
section "Custom integration", read on 2026-12-12. The Integrator reference is
<https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/integration.html>.

The tested shape from those docs:

- The script lives in `/var/ossec/integrations/` and its file name equals the
  `<name>` in the block. A custom name must begin with `custom-`.
- Wazuh runs it as `root:wazuh`, mode `0750`, with a shebang line.
- `argv[1]` is the path to a temporary file holding the alert as JSON.
- `argv[2]` is `<api_key>` and `argv[3]` is `<hook_url>` from the block. Both
  arrive empty when the block does not set them, and both are ignored here.
- The alert file has the `alerts.json` record shape: `rule.id`,
  `rule.level`, `rule.description`, `rule.groups`, `agent.id`,
  `agent.name`, `agent.ip`, `full_log`, and more.

No live Wazuh exists in this lab. The shape above comes from the docs, and
`tests/test_wazuh_bridge.py` uses fixture alerts in that shape. The stdin
path is an addition for manual runs and pipelines; Wazuh itself passes a file.

## Install

```
install -d -m 0700 /etc/photophore-wazuh /var/lib/photophore-wazuh
install -m 0600 wazuh.example.toml /etc/photophore-wazuh/wazuh.toml
# paste the hub sensor key into /etc/photophore-wazuh/key, mode 0600
install -d -m 0755 /opt/photophore-wazuh
cp -r photophore_wazuh /opt/photophore-wazuh/
cp -r ../../sdk /opt/photophore-wazuh/sdk
/usr/bin/python3 -m venv /opt/photophore-wazuh/venv
chown -R root:root /opt/photophore-wazuh
install -m 0750 deploy/custom-wazuh-photophore \
    /var/ossec/integrations/custom-wazuh-photophore
chown root:wazuh /var/ossec/integrations/custom-wazuh-photophore
```

`/opt/photophore-wazuh` is root-owned and not writable by the service. The
only writable path is `/var/lib/photophore-wazuh`, named in the unit's
`ReadWritePaths`.

Add this block inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:

```xml
<integration>
  <name>custom-wazuh-photophore</name>
  <level>7</level>
  <group>authentication_failures,authentication_success</group>
  <alert_format>json</alert_format>
</integration>
```

`<level>` and `<group>` are optional Wazuh-side filters. Set `<level>` to the
same value as `min_level` so Wazuh does not write files the bridge will drop.
Do not put the hub key in `<api_key>`: Wazuh would store it in `ossec.conf`
and pass it on a command line. The bridge reads its key from its own file.

Restart the manager: `systemctl restart wazuh-manager`.

## Sensor registration

On the hub, open Sensors and add one with kind `ext` and the name from
`sensor.name` (`wazuh-1` in the example). Copy its key to
`/etc/photophore-wazuh/key`. An `ext` sensor may send `ext.finding`,
`ext.clear` and `sensor.health`; the hub refuses those kinds from other
sensor kinds, so a leaked scanner key cannot forge a Wazuh finding.

## Heartbeat timer

```
install -m 0644 deploy/photophore-wazuh-heartbeat.service /etc/systemd/system/
install -m 0644 deploy/photophore-wazuh-heartbeat.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now photophore-wazuh-heartbeat.timer
```

The timer sends `sensor.health`, applies an enabled `clear_after_h`, and
drains the outbox every five minutes, so a hub outage heals and a TTL clear
runs without waiting for a new alert. The unit sets
`PYTHONPATH=/opt/photophore-wazuh:/opt/photophore-wazuh/sdk`; the Integrator
wrapper sets the same path.

## Commands

```
python3 -m photophore_wazuh --config ... alert [FILE]   # FILE or stdin
python3 -m photophore_wazuh --config ... push           # outbox only
python3 -m photophore_wazuh --config ... heartbeat      # TTL clears, health, push
python3 -m photophore_wazuh --config ... clear --agent NAME --rule ID
```

`clear` resolves one open agent and rule now. It uses the target stored in
state when it finds a row, and otherwise sends the clear to `NAME` with code
`wazuh-<ID>`.

Exit codes: `0` handled (sent, refreshed, filtered or duplicate), `1` hub
push failed or the hub rejected an event, `2` bad input or config, `3` state
file could not be read or written. The bridge never raises on alert content. It
writes one short line to stderr and returns one of these codes.

## Mapping

- Code: `wazuh-<rule.id>`, sanitised to letters, digits and `._:-`, 48
  characters of rule id at most.
- Target: `agent.name`, else `agent.ip`. A manager alert (agent id `000`
  with no name or IP) becomes `wazuh-manager`; any other agent with no name
  or IP becomes `wazuh-agent-<id>`.
- Title: `Wazuh: ` plus `rule.description`, stripped of control characters
  and capped at 160 characters.
- Fix: fixed text naming the rule id and level, so no alert text is echoed
  into it.
- Severity: `high` at or above `high_level` (12), `medium` at or above
  `min_level` (7). There is no low band; below `min_level` the alert is
  dropped. Wazuh-side `<level>` can filter earlier.
- Dedupe: the first alert for an agent and rule sends a finding. A repeat
  within `refresh_s` sends nothing; after that the same finding is sent
  again to refresh `last_seen`.
- `full_log` is never read, stored or sent. Neither is `data` or any other
  raw field.

## Clearing

Wazuh has no universal recovery event. A rule match is not a state machine,
so the bridge does not clear a finding when no alert arrives.

- `clear_after_h` (default `0`, disabled) resolves an open finding after that
  many hours without a send. The expiry runs on every alert and on every
  heartbeat, so it works when no new alert arrives. Risk: a dead or
  disconnected agent stops sending, and its real finding would be cleared
  with no proof that the condition is gone. Leave it at `0` unless you want
  time-boxed findings, and treat a TTL clear as "not seen recently", not
  "resolved".
- `clear --agent NAME --rule ID` clears immediately. It is the only clear
  that follows an operator decision.

## Limits

- Alert JSON and stdin are capped at 1 MiB. Larger alerts are dropped with
  exit 2.
- One finding per agent and rule. Two agents with the same name and different
  ids are still one hub finding, because the hub keys on target and code.
- The outbox keeps at most `max_outbox` events (default 20000). When it is
  full the oldest findings go first, so a queued `ext.clear` survives a hub
  outage; only clears are dropped when nothing else is left.
- Filters match exactly and are case-sensitive. Agent filters test
  `agent.name` and `agent.id`; group filters test `rule.groups`; rule filters
  test `rule.id`.
- The bridge does not read `alerts.json`, the Wazuh API or the indexer, and
  does not need credentials for them.

## Security

Every field in the alert is untrusted, including rule, agent and group text.

- Only seven alert fields are read. Every string is stripped of the Unicode
  `Cc` and `Cf` categories and the line and paragraph separators, then capped.
  A value of the wrong type is ignored, never stringified, so a nested object
  cannot leak into a title or code.
- The rule id is reduced to a safe character set before it becomes part of
  a finding code or a state key.
- Input is read with a size cap and parsed once. Deeply nested JSON raises
  and is dropped. `full_log` and `data` are never copied into an event or a
  log line.
- Errors name the file or path that failed. They never print the hub key,
  the alert body or a rule description.
- State and outbox live in a `0700` directory as `0600` files. Reads and
  writes use `O_NOFOLLOW`, so a symlinked state file, lock, outbox, state
  directory or alert file is refused with exit 2 or 3 and one short line. The
  SDK's outbox is set back to `0600` after each push.
- Every command holds one exclusive `flock` for its whole transaction,
  including the hub push and the outbox trim. Wazuh starts one process per
  alert and the timer adds another, so the SDK outbox has a single writer
  and events cannot be lost or the file torn. The lock is never nested.
- The script gets no secret on its command line. The hub key is read from
  its own file at send time. The file must be regular, not a symlink, mode
  `0600` or stricter, and at most 4096 bytes; the owner-only mode is checked
  on the opened descriptor.
- An SDK failure during push, such as a key file removed after load or a
  sender that answers nonsense, returns exit 1 with one line and no
  traceback.
- A corrupt state file is moved to `wazuh-state.corrupt` and the bridge
  carries on. Open rows are capped at 5000; the oldest are dropped with a
  short log. A save also keeps the file under its 1 MiB read cap by dropping
  the oldest rows, and refuses with exit 3 when even the empty document is
  too large, so the next load cannot quarantine every open finding. A state
  write failure returns exit 3 and sends nothing for that alert.
- Residual risk: the SDK's outbox append follows a symlink. The `0700`
  root-owned state directory is the control that keeps a symlink out of it.

## Tests

```
/home/tcrypt/Work/phrourios/security/Photophore/.venv/bin/python \
    -m pytest -q tests/test_wazuh_bridge.py
```

68 tests pass on 2026-12-12. They cover mapping, levels, filters, dedupe and
refresh, TTL clear on an alert and on a heartbeat, explicit clear, malformed
and oversized input, config errors including an infinite number, key length,
mode, symlink, FIFO and device, control and C1 characters, line separators,
field caps, `full_log` exclusion, key leakage, outbox cap, drain and trim,
clear preservation, file modes, `secure` on a regular file and a symlink, a
failed state write, symlinked state, outbox, state directory and alert file,
a corrupt and an oversized state file, the row cap, the save size cap, a
bad sender answer, locking under four concurrent alerts, and a closed
descriptor when `flock` fails. Fixtures only; no network.
