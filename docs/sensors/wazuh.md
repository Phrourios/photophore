# Wazuh bridge

The Wazuh bridge turns Wazuh alerts into Photophore findings. Use it if you
already run Wazuh and want its alerts in the same console as your AI findings.
It runs on the Wazuh manager as a custom Integrator script and keeps one open
finding per agent and rule.

!!! note

    The tests use alerts in the format that Wazuh documents. Nobody has tested
    the bridge against a live Wazuh manager.

## Install

1. On the hub, open **Sensors** and register a sensor of kind `ext`. Give it the
   name you set in `sensor.name`, such as `wazuh-1`.
2. Follow the install steps in
   [sensors/wazuh/README.md](https://github.com/Phrourios/photophore/blob/master/sensors/wazuh/README.md).
   They cover the files, the `<integration>` block for `ossec.conf` and the
   heartbeat timer.
3. Restart the manager:

    ```sh
    systemctl restart wazuh-manager
    ```

Wazuh runs the wrapper in `/var/ossec/integrations/` as `root:wazuh` and passes
the alert file path as `argv[1]`. The script name in `<integration>` must start
with `custom-`. The wrapper ignores the optional API key and hook URL, so do not
put the hub key there.

## Settings

| Setting in `[wazuh]` | Example value | Meaning |
|---|---|---|
| `min_level` | `7` | Drop alerts below this level |
| `high_level` | `12` | High at or above this level, medium below it |
| `refresh_s` | `3600` | Send a repeat alert again after this many seconds |
| `clear_after_h` | `0` | Clear a finding after this many hours without a send. `0` turns it off |
| `include_groups`, `exclude_groups` | `[]`, `["sca", "syscheck"]` | Filter on `rule.groups` |
| `include_agents`, `exclude_agents` | `[]` | Filter on `agent.name` and `agent.id` |
| `include_rules` | `[]` | Filter on `rule.id` |

Filters match the exact text and are case-sensitive.

## Events

| Kind | Code | When |
|---|---|---|
| `ext.finding` | `wazuh-<rule.id>` | An alert at or above `min_level`, once per agent and rule |
| `ext.clear` | `wazuh-<rule.id>` | You clear it, or `clear_after_h` expires it |
| `sensor.health` | | Every heartbeat |

The target is `agent.name`, then `agent.ip`, then the agent id. The title is a
fixed prefix plus the rule description. The fix text names the rule and level.

## Clear a finding

Wazuh has no recovery event that covers all rules, so a finding stays open until
you clear it. To clear one agent and rule:

```sh
python3 -m photophore_wazuh --config /etc/photophore-wazuh/wazuh.toml clear --agent NAME --rule ID
```

You can also set `clear_after_h`, which clears a finding that the bridge has not
sent for that long. This does not prove that the problem is gone: a dead agent
also stops sending.

## Security

- The bridge reads `rule.id`, `rule.level`, `rule.description`, `rule.groups`,
  `agent.id`, `agent.name` and `agent.ip`. It never reads `full_log` or `data`.
- It strips control, format and line-separator characters from text and limits
  its length.
- It refuses symlinks for the state, lock, alert and key files. State and outbox
  have mode 0600 in a mode 0700 folder.
- Each command holds one `flock`, including the hub push, so two alerts cannot
  write the outbox at once.
- The hub key file needs mode 0600 or stricter and holds 4096 bytes at most.
- The bridge opens no port.

## Limits

- Alerts can be 1 MiB at most. The bridge drops a larger one, and malformed
  JSON, with a short error and exit code `2`.
- Two agents with the same name share one finding per rule.
- The outbox keeps 20000 events by default. When it is full, the bridge drops
  the oldest findings first, so a queued clear survives a hub outage.
- The bridge tracks 5000 open findings and 1 MiB of state at most.
- The SDK's outbox append follows a symlink. Keep the state folder owned by root
  with mode 0700.

## Next steps

- [Prometheus bridge](prometheus.md)
- [Cases](../CASES.md)
- [Alert channels](../ALERTS.md)
