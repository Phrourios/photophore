# Fleet

Status 2026-12-14: fleet steps 1 (node identity) and 2 (code node) are
built and tested. Code nodes and review nodes can join, wait for approval
and send heartbeats. An approved code node pushes its declared inventory and
reach documents, and the hub joins them with what the sensors see, per team.
Review-node assessments are the next step. The design is
`research/2026-12-14-fleet-architecture.md`.

## What a fleet is

Photophore is the hub. Every machine that reports to it is a member:

| Group | Examples | How it joins |
|---|---|---|
| Sensor | scanner, decoy, host sensor, UniFi, Wazuh bridge | An admin registers it on the Sensors page and copies its key |
| Node | a developer machine with PhrourRepograph (code), a security workstation with ExploitGraph (review) | The node redeems a one-time join token; an admin approves it |
| Integration | the in-hub Repograph and ExploitGraph bridges | Runs inside the hub; no key |

The Fleet page lists all three, with a basic view (health and what needs a
person) and an advanced view (the full member table and the join tokens).
The choice is kept in a cookie for that browser.

## Join a node

1. On the Fleet page, make a join token: pick the role (`code`, `review`,
   `sensor` or `relay`), an optional team, the addresses the node may join
   from, and an expiry (1 to 168 hours). The page shows the token once. The
   hub keeps only its SHA-256.
2. On the node, with the SDK (`sdk/`) installed:

   ```sh
   PHOTOPHORE_JOIN_TOKEN=ppj_... python3 -m photophore_sdk node join \
       --hub https://hub.lan:8421 --name dev-alice --ca-file ca.crt.pem
   ```

   The token can also come from `--token-file`. The command writes
   `~/.config/photophore-node/node.json` and `node.key`, both mode 0600.
3. The node shows as pending. It may try to send, and the hub refuses each
   batch with 403 and the reason "node is waiting for approval", which the
   admin sees on the Fleet page.
4. Approve it on the Fleet page. From then on it may send `node.heartbeat`
   and `sensor.health`, from the one address it joined from.
5. Send heartbeats from a timer, every 5 minutes:

   ```sh
   python3 -m photophore_sdk node heartbeat
   ```

   A heartbeat carries the host name, the platform, the SDK version and the
   versions of `phrour-repograph` and `exploit-graph` when they are on PATH.
   Nothing else: no file contents, no paths.

Reject a pending node or revoke an approved one on the Fleet page; its key is
deleted at once. Revoke an unused token in the advanced view.

## Rules the hub keeps

- A token works once, before its expiry, from an address inside its sources.
  A failed join does not use the token. Joins are rate limited per address.
- The node's allow list is the exact address it joined from (a /32 or
  /128). The Sensors page cannot make a `node` sensor.
- A node may send only `node.heartbeat` and `sensor.health`, and only while
  approved. Heartbeat text is clipped (host 64 characters, 20 versions of at
  most 64 characters) and escaped on the page.
- Every token, approval and revocation goes into the audit log. The token
  value never does.

## Ingest route

`POST /ingest/v1/join`, JSON body `{"token", "name", "hostname"}`, at most
4 KiB. Answers:

| Status | Meaning |
|---|---|
| 201 | `{"sensor", "key", "status": "pending", "role", "team", "heartbeat_s"}` |
| 401 | Token unknown, used, revoked, expired, or the address is outside its sources (one answer for all) |
| 409 | The token is good but the name is taken or invalid; pick another name |
| 400, 413, 429 | Bad body, body too large, rate limited |

## Code node (step 2)

A code node is a developer or build machine with PhrourRepograph 0.4.0 or
later (the first release with `declared`). It pushes
two kinds of derived document. Source code never leaves the machine.

| Kind | From | Name |
|---|---|---|
| `declared-inventory` | `phrour-repograph declared --out FILE` | the node name (one per node) |
| `reach` | `phrour-repograph reach --repo R --out FILE` | the repo (one per repo) |

By hand:

```sh
python3 -m photophore_sdk node push --kind declared-inventory --name dev-alice declared.json
python3 -m photophore_sdk node push --kind reach reach.json
```

On a timer: copy `deploy/code-node/` to `~/photophore-code-node/`, copy
`code-node.env.example` to `code-node.env` and edit it, then install
`photophore-code-node.service` and `.timer` as user units. Every 15 minutes
the script runs `declared`, a `reach` for each repo in
`PHOTOPHORE_NODE_REPOS` (or `all`), pushes each one, then sends a heartbeat.
It exits 0 when every step worked, 1 when one failed, 2 on a setup error.

The hub accepts a burst of 70 artifact pushes per node, then one every 10
seconds. One sync pushes one inventory plus one `reach` document per repo, so
a node with more than about 60 repos gets `429 rate limited` on some pushes.
Set `PHOTOPHORE_NODE_REPOS` to the repos that matter instead of `all`. Runs of
the sync a few minutes apart use the same budget; the 15-minute timer refills
it.

`--drop-paths` (or `PHOTOPHORE_DROP_PATHS=1`) replaces every value under a
`path` or `file` key with `h:` and 16 hex digits of its SHA-256, before the
push. The same path gives the same tag, so counts and drift still work.

### What the hub does with them

- It keeps the newest document per node, kind and name, in
  `fleet_artifacts` (so `migrate.py` and backups carry it). The same content
  again only refreshes the time. A node holds at most 64 artifacts.
- The Repograph integration adds every approved node's declared inventory
  to the local one, tags each binding with the node and team, and reports
  port drift over the union. Its run summary lists the inventories and, per
  team, the observed `address:port` pairs that team declares.
- No cross-team join without a shared host. A wildcard binding (`0.0.0.0`,
  `::`) from a code node covers only the hosts its own team declares by
  address. A team with no such host has its wildcard bindings counted as
  `unplaced_wildcard` and never matched. One team's compose file cannot
  claim another team's server.
- The ExploitGraph integration uses `reach_path` when it is set and the file
  exists. Otherwise it uses the newest pushed reach document, written to
  `fleet-reach.json` in its output folder. ExploitGraph reads one reach
  document per run, so the run summary says which one and how many it left
  out (`reach_source.not_used`).
- Revoking a node stops its artifacts from being used at once. The rows
  stay for the record.
- The Fleet page shows an artifact count per member (basic view) and the
  artifact table with size, hash and time (advanced view).

`POST /ingest/v1/artifact`, signed exactly like a batch (same headers, key,
nonce, source and approval checks), body at most 8 MiB plus 4 KiB:

```json
{"v": 1, "kind": "reach", "name": "payments-api",
 "sha256": "<hex of content>", "content": "<the document's JSON text>"}
```

| Status | Meaning |
|---|---|
| 201 | Stored or replaced: `{"kind", "name", "sha256", "size", "changed": true}` |
| 200 | The hub already held this content: `"changed": false` |
| 401 | Unknown sensor, wrong source, bad signature or reused nonce |
| 403 | The node is not approved, or the key is not a fleet node's |
| 422 | Refused, with the reason: role, name, size, hash, schema, count cap |
| 400, 413, 429 | Not JSON, body too large, rate limited |

A code node may push `declared-inventory` and `reach`. Other roles may push
nothing yet. Each kind must carry its schema (`phrour-repograph.declared-inventory`
or `phrour-repograph.reach`, major version 1), and a reach document's `repo`
must equal its name.

## Not built yet

- Review nodes: the assessment push-back and the graphs the SOC shares.
- The standalone stack still uses `node-sync.sh` (Docker exec) for its own
  local Repograph. It can move to the code-node script once the local node
  joins its own hub.
- Signed policy pull, key rotation from the node side, relays.
- Hybrid Ed25519 and ML-DSA keys, so the hub holds public keys only.
