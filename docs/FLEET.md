# Fleet

The Fleet page shows every machine and integration that reports to your hub, and
lets you add a node without copying keys by hand. Use a code node when you want
the hub to compare what your teams declare in code with what the sensors see on
the network.

## Members

| Group | Examples | How it joins |
|---|---|---|
| Sensor | Scanner, honeypot, host sensor, UniFi, Wazuh bridge | An admin registers it on the Sensors page and copies its key |
| Node | A developer machine with PhrourRepograph | It redeems a one-time token, and an admin approves it |
| Integration | The PhrourRepograph and ExploitGraph bridges | It runs inside the hub and needs no key |

The basic view shows health and what needs your attention. The advanced view has
the full member table, the artifacts and the join tokens.

## Join a node

### 1. Make a join token

On the Fleet page, choose the role (`code`, `review`, `sensor` or `relay`), an
optional team, the addresses the node can join from, and an expiry of 1 to 168
hours. The page shows the token once.

### 2. Join from the node

Install the SDK from a Photophore checkout:

```sh
pip install ./sdk
```

Then join, with the hub's CA file:

```sh
PHOTOPHORE_JOIN_TOKEN=ppj_... python3 -m photophore_sdk node join \
    --hub https://hub.lan:8421 --name dev-alice --ca-file ca.crt.pem
```

To keep the token out of the environment, use `--token-file`. The command writes
`node.json` and `node.key` to `~/.config/photophore-node/`, both mode 0600.

### 3. Approve the node

Approve the node on the Fleet page. Until then the hub refuses its data with 403.

### 4. Send heartbeats

Run this from a timer every 5 minutes. A [code node](#code-node-step-2) timer does
it for you.

```sh
python3 -m photophore_sdk node heartbeat
```

A heartbeat carries the host name, the platform, the SDK version, and the
versions of `phrour-repograph` and `exploit-graph` if they are on `PATH`. It
carries no file contents and no paths.

### Remove a node

Reject or revoke the node on the Fleet page. The hub deletes its key and stops
using its documents at once. You can revoke an unused token in the advanced view.

<a id="code-node-step-2"></a>

## Code node

A code node is a developer or build machine with PhrourRepograph 0.4.0 or later.
It pushes three kinds of document. Your source code stays on the machine.

| Kind | Made by | Name |
|---|---|---|
| `declared-inventory` | `phrour-repograph declared --out FILE` | The node name, one per node |
| `reach` | `phrour-repograph reach --repo R --out FILE` | The repo, one per repo |
| `host-list` | `python3 -m photophore_sdk.hostlist observations.db FILE` | The node |

### Push on a timer

1. Copy `deploy/code-node/` to `~/photophore-code-node/`.
2. Copy `code-node.env.example` to `code-node.env` in that folder and edit it.
3. Install `photophore-code-node.service` and `photophore-code-node.timer` as
   user units. `deploy/code-node/README.md` has the commands.

Every 15 minutes the script pushes the declared inventory and one `reach` document
per repo, then sends a heartbeat. It exits 0 when every step worked, 1 when one
failed and 2 on a setup error.

| Setting | Meaning |
|---|---|
| `PHOTOPHORE_NODE_REPOS` | Repos to send, separated by spaces, or `all` |
| `PHOTOPHORE_DROP_PATHS=1` | Replaces each file path with a short SHA-256 tag before the push. The same path gives the same tag |

### Push by hand

```sh
python3 -m photophore_sdk node push --kind declared-inventory --name dev-alice declared.json
python3 -m photophore_sdk node push --kind reach reach.json
```

Add `--drop-paths` to hide file paths.

### What the hub does with them

- **Port drift.** The PhrourRepograph integration compares the declared ports of
  all approved nodes with the ports the sensors see, and reports the difference
  per team.
- **Team boundaries.** A wildcard binding (`0.0.0.0` or `::`) covers only the
  hosts that the same team declares by address. One team's compose file cannot
  claim another team's server. The run summary counts a wildcard with no such
  host as `unplaced_wildcard`.
- **Code evidence.** ExploitGraph uses the file in
  `PHOTOPHORE_EXPLOITGRAPH_REACH_PATH` if you set one, or else the newest `reach`
  document. It reads one document per run; the run
  summary lists the others under `reach_source.not_used`.

The hub keeps the newest document per node, kind and name.

## Security rules

- A token works once, before its expiry, from an address you allowed. A failed
  join does not use it up. The hub stores only its SHA-256.
- A node can send only from the address it joined from.
- The hub writes each token, approval and revocation to the audit log, without
  the token value.

## Ingest routes

The SDK calls these routes for you. Use them to write your own client.

`POST /ingest/v1/join` takes `{"token", "name", "hostname"}`, at most 4 KiB.

| Status | Meaning |
|---|---|
| 201 | `{"sensor", "key", "status": "pending", "role", "team", "heartbeat_s"}` |
| 401 | The token is unknown, used, revoked or expired, or the address is not allowed. The answer does not say which |
| 409 | The token is good but the name is taken or invalid |
| 400, 413, 429 | Bad body, body too large, rate limited |

`POST /ingest/v1/artifact` takes a body signed like a sensor batch:

```json
{"v": 1, "kind": "reach", "name": "payments-api",
 "sha256": "<hex of content>", "content": "<the document's JSON text>"}
```

| Status | Meaning |
|---|---|
| 201 | Stored or replaced: `{"kind", "name", "sha256", "size", "changed": true}` |
| 200 | The hub already holds this content: `"changed": false` |
| 401 | Unknown sensor, wrong source, bad signature or reused nonce |
| 403 | The node is not approved, or the key does not belong to a node |
| 422 | Refused, with the reason: role, name, size, hash, schema or count |
| 400, 413, 429 | Not JSON, body too large, rate limited |

Each document must carry its schema (`phrour-repograph.declared-inventory` or
`phrour-repograph.reach`, major version 1). The `repo` in a reach document must
equal its name.

## Limits

| Item | Limit |
|---|---|
| Artifacts per node | 64 |
| Artifact size | 8 MiB |
| Artifact pushes per node | A burst of 70, then one every 10 seconds |
| Heartbeat text | Host name 64 characters, 20 versions of 64 characters |

- With more than about 60 repos, some pushes get `429 rate limited`. Set
  `PHOTOPHORE_NODE_REPOS` to the repos you need.
- Only `code` nodes can push documents. The other roles can join and send
  heartbeats.
- You cannot rotate a node key from the node. Revoke the node and join it again
  under a new name.

## Next steps

- [PhrourRepograph integration](integrations/repograph.md)
- [ExploitGraph integration](integrations/exploitgraph.md)
- [TLS for sensors and nodes](DEPLOY.md#tls-between-sensors-and-the-hub-required-for-remote-sensors)
