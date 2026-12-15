# Fleet

Status 2026-12-14: fleet step 1 (node identity) is built and tested. Code
nodes and review nodes can join, wait for approval and send heartbeats.
Artifact push (declared inventories, reach documents, assessments) is the
next step. The design is `research/2026-12-14-fleet-architecture.md`.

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

## Not built yet

- Artifact push: `node.artifact` for declared inventories and reach
  documents, so a code node on another machine replaces `node-sync.sh`.
- Signed policy pull, key rotation from the node side, relays.
- Hybrid Ed25519 and ML-DSA keys, so the hub holds public keys only.
