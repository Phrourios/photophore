# Photophore integration SDK

Build an external plugin that reports findings to a Photophore hub.
The SDK uses only the Python standard library, so a plugin has no dependencies.

## Contract

A plugin runs as a sensor of kind `ext`. Its sensor row has a key, like a
scanner or a honeypot. It signs each batch with HMAC-SHA256 over
`ts + "\n" + nonce + "\n" + body`, and sends it to `/ingest/v1/events` with
the `X-Photophore-*` headers. `photophore_sdk.signing` copies that scheme.

An `ext` sensor may send three kinds:

- `ext.finding`: data `{code, title, fix}`. The hub makes a tracked finding
  with kind `ext`, using `title` and `fix` as written.
- `ext.clear`: data `{code}`. The hub resolves the open finding with that
  code and target.
- `sensor.health`: a heartbeat, so the hub shows the plugin is alive.

Only `ext` sensors may send `ext.finding` and `ext.clear`. The other sensor
kinds are refused by the ingest app, so a leaked scanner key cannot forge a
plugin finding.

## Client

```python
from photophore_sdk import Client

client = Client("http://192.168.1.10:8421", "arr-guard", "/etc/photophore/arr-guard.key")
client.finding("http://192.168.1.20:8989", "ui-no-auth", "Sonarr UI has no sign-in", "Turn on authentication.")
client.clear("http://192.168.1.20:8989", "ui-no-auth")
client.health()
client.send()
```

`send()` keeps a small outbox file next to the key file. A hub outage loses
nothing: events wait and go out on the next run. The CLI queues one event and
pushes the outbox: `python3 -m photophore_sdk send --hub URL --sensor NAME
--key-file PATH finding --target T --code C --title X --fix Y`.

## Manifest idea

An installable plugin should ship a manifest next to its code:

- `name` and `version`: stable id and semantic version.
- `settings_schema`: JSON Schema for the config the plugin reads.
- `emitted_kinds`: the event kinds it sends, such as `["ext.finding", "ext.clear"]`.

The hub can then validate a plugin before it runs and show its settings.

## Warning

Plugins run outside the hub process, in their own user account. The hub
checks every event they send, but it cannot sandbox them. Install a plugin
only from a source you trust, give it the least access it needs, and keep its
key file readable only by that account.

See `sdk/examples/arr/arr_guard.py` for a full plugin and `tests/test_sdk.py`
for the tested contract.
