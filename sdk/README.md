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

client = Client("https://192.168.1.10:8421", "arr-guard", "/etc/photophore/arr-guard.key",
                ca_file="/etc/photophore/hub-ca.pem")
client.finding("http://192.168.1.20:8989", "ui-no-auth", "Sonarr UI has no sign-in", "Turn on authentication.")
client.clear("http://192.168.1.20:8989", "ui-no-auth")
client.health()
client.send()
```

A LAN hub URL uses `https://` with `ca_file`. Plain `http://` works only for a
loopback hub unless `allow_plaintext=True` or `--allow-plaintext` is set as
an explicit opt-out.

`send()` keeps a small outbox file next to the key file. A hub outage loses
nothing: events wait and go out on the next run. The CLI queues one event and
pushes the outbox: `python3 -m photophore_sdk send --hub URL --ca-file PATH
--sensor NAME --key-file PATH finding --target T --code C --title X --fix Y`.

## Manifest

Each connector ships `connector.json` next to its code. The SDK validates
it offline, before the connector runs. The hub does not install third-party
code; the operator installs the connector on its own host and registers an
`ext` sensor.

The required fields are:

- `manifest_version`: `1` for this contract.
- `id`: 3 to 32 characters of a-z, 0-9 and -, starting with a letter or digit.
- `name`: a display name of at most 80 characters.
- `version`: a semantic version such as `0.2.0`.
- `api`: `ingest.v1` for an out-of-process connector.
- `execution`: `out-of-process`.
- `sensor_kind`: `ext`.
- `events`: a subset of `ext.finding`, `ext.clear` and `sensor.health`.
- `requires_hub`: a range such as `>=0.1.0 <0.4.0`.

Optional fields are `description`, `license`, `homepage`, `entry`,
`settings_schema`, `permissions`, `files`, `first_party` and `deprecated`.
`entry` is required for an out-of-process connector. `files` declares a
relative path, a SHA-256 digest and a size for each shipped file.

```sh
python3 -m photophore_sdk verify connector.json --json
```

Exit code `0` means the manifest is valid and every declared file matches.
`1` means a non-conformance. `2` means the file could not be read or parsed.

`permissions` declares what the connector expects to read, write and reach.
It is shown to the operator. It is not a sandbox, because the hub does not
run the connector. Use a separate user, no capabilities and an egress rule
that allows only the hub.

The full example is `sdk/examples/arr/connector.json`. The next slice adds a
conformance kit that runs the signing vectors and a loopback ingest check.

## Warning

Plugins run outside the hub process, in their own user account. The hub
checks every event they send, but it cannot sandbox them. Install a plugin
only from a source you trust, give it the least access it needs, and keep its
key file readable only by that account.

See `sdk/examples/arr/arr_guard.py` for a full plugin and `tests/test_sdk.py`
for the tested contract.
