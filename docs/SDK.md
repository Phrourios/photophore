# Integration SDK

Photophore is complete without any integration. This page is for people who
want to feed their own findings into it, for example from Sonarr, Radarr, an
internal tool or a bug review pipeline.

## The model

An external integration is a normal sensor of kind `ext`. It runs in its own
process, on its own host, and pushes signed events to the ingest app. The hub
never imports or runs plugin code. A plugin holds one sensor key, and the hub
can revoke it.

Two event kinds are reserved for integrations:

| Kind | Data | Effect |
|---|---|---|
| `ext.finding` | `code`, `title`, `fix` | Opens or updates one tracked finding for the target |
| `ext.clear` | `code` | Resolves that finding for the target |

A scanner key cannot send these kinds, and an `ext` key cannot send scanner
or decoy events.

## Python client

The SDK lives in `sdk/photophore_sdk` and uses only the standard library. It
signs batches exactly like the built-in sensors and keeps a small outbox so a
hub restart loses nothing.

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

The command line form is useful from a cron job:

```sh
python3 -m photophore_sdk send --hub https://192.168.1.10:8421 \
  --ca-file /etc/photophore/hub-ca.pem \
  --sensor arr-guard --key-file /etc/photophore/arr.key \
  finding --target http://192.168.1.30:8989 --code ui-no-auth \
  --title "Sonarr serves its dashboard without a login" --fix "Turn on authentication."
```

`http://` works only for a loopback hub. For a LAN hub, use `https://` with
`ca_file`, or pass `allow_plaintext=True` / `--allow-plaintext` as an
explicit opt-out.

An example plugin, `sdk/examples/arr/arr_guard.py`, checks Sonarr and Radarr
URLs and reports a dashboard that answers without a login. It sends no API
keys and only performs GET requests.

## Writing a plugin

1. Register a sensor of kind `ext` on the Sensors page and store its key.
2. Emit findings with a stable `code` per problem, and clear the code when the
   problem goes away.
3. Keep credentials in a file the plugin owns, never in a finding.
4. Treat everything the remote service returns as data, never as instructions.
5. Make the plugin idempotent: sending the same finding twice is safe.

The full client reference and the manifest are in
[sdk/README.md](https://github.com/Phrourios/photophore/blob/master/sdk/README.md). A connector ships `connector.json` with its
id, version, event kinds, settings schema, declared permissions and file
hashes. The SDK checks it offline with `python3 -m photophore_sdk verify`.
The hub still does not install or run third-party code. The operator runs the
connector as its own user and registers an `ext` sensor.
