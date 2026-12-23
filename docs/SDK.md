# Integration SDK

Use the SDK to send findings from your own tools to Photophore, for example from
a media server check, an internal script or a review pipeline. Your code runs in
its own process, on a host you choose, and pushes signed events to the hub. The
SDK uses only the Python standard library.

## Send your first finding

1. On the hub, open **Sensors** and register a sensor of kind `ext`. Save the
   key in a file with mode 600.
2. Copy `sdk/photophore_sdk` from the repository next to your code.
3. Send a finding:

    ```python
    from photophore_sdk import Client

    client = Client("https://192.168.1.10:8421", "arr-guard", "/etc/photophore/arr.key",
                    ca_file="/etc/photophore/hub-ca.pem")
    client.finding(
        target="http://192.168.1.30:8989",
        code="ui-no-auth",
        title="Sonarr serves its dashboard without a login",
        fix="Turn on authentication in Sonarr settings, or keep the port on localhost.",
        severity="high",
    )
    client.send()
    ```

4. When the problem is gone, clear the same target and code:

    ```python
    client.clear("http://192.168.1.30:8989", "ui-no-auth")
    client.send()
    ```

The client keeps an outbox file, so events wait while the hub is down and go out
on the next run.

## Use the command line

This form suits a cron job:

```sh
python3 -m photophore_sdk send --hub https://192.168.1.10:8421 \
  --ca-file /etc/photophore/hub-ca.pem \
  --sensor arr-guard --key-file /etc/photophore/arr.key \
  finding --target http://192.168.1.30:8989 --code ui-no-auth \
  --title "Sonarr serves its dashboard without a login" --fix "Turn on authentication."
```

## Event kinds

| Kind | Data | Effect |
|---|---|---|
| `ext.finding` | `code`, `title`, `fix` | Opens or updates one finding for the target |
| `ext.clear` | `code` | Resolves that finding for the target |
| `sensor.health` | | Shows on the hub that your sensor is alive |

Only an `ext` sensor can send the first two. An `ext` key cannot send scanner or
honeypot events.

## Write a good connector

- Use one stable `code` per problem, and clear it when the problem goes away.
- Keep credentials in a file your connector owns, never in a finding.
- Treat what the remote service returns as data, never as instructions.
- You can send the same finding twice. The hub updates the open one.

`sdk/examples/arr/arr_guard.py` is a complete example. It checks Sonarr and
Radarr URLs with GET requests, sends no API keys, and reports a dashboard that
answers without a login.

## Package a connector

Ship a `connector.json` with your code. It declares the id, version, event
kinds, settings schema, permissions and file hashes. Check it offline:

```sh
python3 -m photophore_sdk verify connector.json
```

The manifest fields and the full client reference are in
[sdk/README.md](https://github.com/Phrourios/photophore/blob/master/sdk/README.md).

## Limits

- The hub does not install or run your code. The person who runs the connector
  gives it its own user and an `ext` sensor.
- `http://` works for a loopback hub only. For a hub on your LAN, use `https://`
  with `ca_file`. To send without encryption, pass `allow_plaintext=True` or
  `--allow-plaintext`.
- If you revoke the sensor on the hub, its key stops working.

## Next steps

- [Integrations overview](integrations/index.md)
- [Prometheus bridge](sensors/prometheus.md) and
  [Wazuh bridge](sensors/wazuh.md), two connectors that use this SDK
