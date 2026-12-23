# Photophore and PhrourRepograph

This integration compares what your code and infrastructure files declare with
what the scanner finds. It shows you open ports that no file declares and hosts
that your inventory does not list. Use it if you index your repositories with
PhrourRepograph.

The two tools exchange files. Neither imports the other's code, and an import or
a sync opens no network connection.

## Set up

You need PhrourRepograph 0.4.0 or later, which has the `declared` command, and at
least one finished Photophore scan.

1. Point the hub at the Repograph store folder. The default is
   `~/.local/share/phrour-repograph/store`.

    ```sh
    PHOTOPHORE_REPOGRAPH_STORE_DIR=/srv/repograph/store
    ```

2. Write the declared inventory. `phrour-repograph up` does this for you and
   keeps the file current. Without `up`, run:

    ```sh
    phrour-repograph --db STORE declared --out STORE_DIR/declared-inventory.json
    ```

3. On the hub, open **Connectors** and press **Sync now** on the PhrourRepograph
   card.
4. To load the scanner's view into Repograph, import the file that the sync
   wrote:

    ```sh
    phrour-repograph --db DB import-observed data/integrations/observed-inventory.json
    ```

If Repograph runs on another machine, a [code node](../FLEET.md#code-node-step-2)
can push its declared inventory to the hub.

## Events

The hub writes these under the sensor `integ-repograph`:

| Kind | Severity | When |
|---|---|---|
| `asset.unlisted` | low | The scanner found an open port that no file declares. Target `ADDRESS:PORT`, data `source: declared`, once per port until it closes |
| `asset.unlisted` | low | The scanner found a host that Repograph's ping map does not list |
| `asset.down` | low | A ping map target stopped answering since the last sync |
| `asset.down` | info | It answers again |
| `vuln.match` | medium | A new `vulnerability` node in the graph. Only without a declared inventory |

## How port matching works

| Rule | Detail |
|---|---|
| Match | An open TCP port matches a binding when `host_port` is the same and the binding `address` is the host's address or a wildcard (`0.0.0.0`, `::`, empty) |
| Not seen | The sync summary and the `asset_drift` MCP tool list a binding that no scanned host answers on. It raises no event |
| Loopback | A binding on `127.0.0.0/8` or `::1` matches only that address, and the hub never lists it as not seen |
| No bindings | If the file holds no host bindings, port matching is off and the summary says so |
| Refused file | The hub refuses a file over 16 MiB, a file that is not JSON, another `schema`, or a major `schema_version` other than `1`. It gives the reason and falls back to `graph.db` |

## What the hub reads from Repograph

| File | Used for |
|---|---|
| `declared-inventory.json` | Counts and declared bindings. When it exists, the hub does not open `graph.db` |
| `graph.db` | Fallback without the declared inventory: node and edge counts, and `vulnerability` nodes. Read only |
| `observations.db` | The newest ping map run, when present. A target is up when any port is `open` or `closed`. Read only |

### The host list for asset drift

Asset drift compares the hosts that the scanner saw with a list of the hosts
that should exist. The hub takes the list from `observations.db` in its own
store folder. If Repograph runs on another machine, that machine sends the list:
`deploy/code-node/code-node-sync.sh` pushes it at each run when the store
folder has an `observations.db`.

Any tool can send the same document with
`python3 -m photophore_sdk node push --kind host-list --name office hosts.json`:

```json
{
  "schema": "photophore.host-list",
  "schema_version": "1.0",
  "observed_at": "2026-12-23T20:04:13Z",
  "hosts": [{"address": "192.168.1.10", "name": "nas", "up": true}]
}
```

The hub does not use a list that is more than 24 hours old. Without a current
list, asset drift is not active, and the Integrations page gives the next step.

### Declared inventory

The schema is `phrour-repograph.declared-inventory` 1.0.

| Field | Content |
|---|---|
| `schema`, `schema_version`, `generator` | The schema name, `1.0`, the engine version and the ontology version |
| `store.content_sha256` | The store fingerprint, with `method` naming how Repograph computes it |
| `coverage.iac_read`, `coverage.iac_not_read` | Formats it read (Dockerfile, Compose, Kubernetes, Terraform, CloudFormation) and did not read (Ansible, Proxmox or QEMU, systemd, firewall or router config) |
| `counts` | Store-wide counts, such as `repositories`, `nodes`, `dependencies` and `declared_bindings`. Imported scanner nodes count too |
| `repos[]` | One entry per repository, with `services`, `ports`, `images`, `bindings` and `hosts` |
| `limits` | What a reader must not conclude from the file |

Each entry names the file and line that declare it, with `provenance` and
`confidence`. The line points at the block that holds the declaration, such as
the Compose service key. The output has no clock and a fixed order, so a hash of
the file tells you if it changed.

## What the hub writes for Repograph

Each sync writes `data/integrations/observed-inventory.json`. The same hub state
gives the same bytes.

```json
{
  "schema": "photophore.observed-inventory",
  "schema_version": "1.0",
  "generator": {"name": "photophore", "version": "0.4.0"},
  "site": "home",
  "observed_at": "2026-12-12T16:32:59Z",
  "provenance": "observed",
  "hosts": [
    {
      "address": "192.168.1.20",
      "mac": "bc:24:11:00:00:01",
      "vendor": "Proxmox Server Solutions GmbH",
      "ports": [
        {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
         "version": "9.6p1", "ai_service": false},
        {"port": 9090, "protocol": "tcp", "service": "http", "product": "llama-swap",
         "version": "v257", "ai_service": true}
      ]
    }
  ]
}
```

| Field | Rule |
|---|---|
| `observed_at` | Time of the latest discovery run in UTC, or null when no scan has run |
| `address` | IPv4 text |
| `mac`, `vendor` | Can be empty |
| `product`, `version` | Text from a remote host, 120 characters at most. Treat it as data, never as markup, a path or a command |
| `ai_service` | True when a Photophore AI check named the service. `product` is then the check name, such as `ollama` |
| `exposure` | Optional in the schema on a host or port: `internet`, `internal` or `unknown`. Photophore 0.4.0 does not write it |

Repograph reads any `schema_version` with major part `1` and ignores fields it
does not know.

### How Repograph stores the import

| Inventory | Node key | Kind | Edge and confidence |
|---|---|---|---|
| Host | `host:observed:<address>` | `host` | |
| Port | `port:observed:<address>:<port>/tcp` | `port` | `host --exposes--> port`, 1.0 |
| AI service or named product | `service:observed:<address>:<port>` | `service` | `port --runs--> service`, 0.8, because a banner can be wrong |

Each edge has `provenance = "observed"`. A new import replaces all
`*:observed:*` nodes, so a host that left the network leaves the graph.

## Limits

- A Compose binding does not say which machine runs it. A wildcard binding in
  the local declared inventory covers that port on all scanned hosts.
- Container-only ports, such as Kubernetes ports or Dockerfile `EXPOSE`, do not
  count as declared.
- One Repograph store holds one site. `import-observed` refuses a file from
  another `site`, because the import deletes the stored hosts and their history.
  `--replace-site` accepts the change.
- While the store holds imported hosts, `phrour-repograph up` does not run its
  own `observe` probes. To turn them back on, import an inventory with an empty
  `hosts` list.

## Next steps

- [ExploitGraph integration](exploitgraph.md)
- [Fleet](../FLEET.md), to run Repograph on another machine
- [MCP server](../MCP.md), for the `asset_drift` tool
