# Fleet architecture: hub, nodes and deployment roles

Date: 2026-12-14. Status: proposal for review. Nothing in this note is
built. It extends what the code already has: signed sensor batches on the
ingest app (HMAC, nonce, timestamp, per-sensor source allow list, TLS 1.3),
the `ext` sensor contract, and the file contracts in `docs/integrations/`.

Update 2026-12-14 (later the same day): step 1 (node identity) shipped in
release 0.3.0, tag `v0.3.0`, commit `ca517c4`. Step 2 (code node) is on
`master` and unreleased, built as `POST /ingest/v1/artifact`,
`photophore_sdk node push` and `deploy/code-node/`, not as
`phrour-repograph node`. Steps 3 to 6 are not built. The built behavior is
documented in `docs/FLEET.md`. The status line above is the state when this
note was written; this update is the current state.

## Operator direction and decisions

The operator asked on 2026-12-14 for Photophore to work as the hub of a
modular fleet, the way Security Onion offers standalone, manager and sensor
roles:

- Photophore deploys as a Proxmox LXC or a Docker image on a LAN host and
  is the SOC hub.
- PhrourRepograph runs on each developer machine, one graph per codebase,
  and reports to the hub over the LAN.
- The security team uses ExploitGraph to review the code teams' work; the
  SOC can use it too.
- A standalone stack (all three on one device) is the fast start, and it
  must migrate to an LXC or Docker hub later with little effort.
- The hub needs a fleet view and a SOC web UI with a basic and an advanced
  view.
- Later domain packs, for example a game-studio graph.

Decisions taken in the same session:

1. A design note and a dated roadmap entry come first, as a pull request.
   No fleet code before review.
2. Audience: both, tiered. Standalone stays the home and small-site path;
   hub plus nodes is the team and organisation path.
3. Order: fleet work starts after Phase 0 (production foundations) exits.
   The migration command reuses the backup and restore drill that Phase 0
   still owes.

## 1. The model

Photophore is the hub, the place where the three truths are collected,
joined and acted on. The other products are nodes. A node runs where its
data lives and pushes signed results to the hub.

| Product | Truth it owns | Where it runs in a fleet |
|---|---|---|
| Photophore | Observed: what runs and is exposed | Hub (LXC or Docker on the LAN), plus sensors |
| PhrourRepograph | Declared: what the code and infrastructure say | Each developer or build machine, one graph per codebase |
| ExploitGraph | Assessed: which weaknesses hurt, through which path | At the hub for the SOC, and on review machines for the security team |

The rule from the three-truths review stays: a node never opens the hub
database, and the hub never imports node code. Only signed files and events
cross.

## 2. Roles

| Role | Runs | Installs as | User |
|---|---|---|---|
| Standalone | Hub, ingest, scanner, ExploitGraph and Repograph on one box | Docker Compose profile or one LXC | Home, evaluation, one developer |
| Hub | Hub UI, ingest, fleet registry, central ExploitGraph assess, node policy | Proxmox LXC or Docker on a LAN host | SOC |
| Code node | Repograph agent only: indexes local repositories, pushes the declared inventory, reach documents and change events | Python package on a workstation or CI runner | Development teams |
| Review node | ExploitGraph plus read-only copies of code graphs the SOC shares; pushes assessments and VEX | Python package on a workstation | Security team |
| Sensor node | Scanner, host sensor, decoy, UniFi, Wazuh and Prometheus bridges (these exist today) | Native systemd units | SOC |
| Relay (later) | Store and forward for a second site or a segmented VLAN | Small LXC | Multi-site organisations |
| Offline import (later) | Accepts a signed bundle from removable media | Same as hub | Air-gapped teams |

Standalone is not a separate product. It is the hub with its local
Repograph and ExploitGraph enrolled as nodes of itself. Promotion to a LAN
hub moves the hub; the local nodes keep their identity and re-point to the
new address.

## 3. Node to hub transport

The fleet reuses the ingest gate. It does not add a second listener.

1. Enroll. The SOC creates a one-time join token on the Fleet page, bound to
   a role, a team and an expiry. On the node:
   `phrourios join https://hub.lan:8421 --token <token>`. The node creates
   its key, pins the hub TLS key, and appears as pending until the SOC
   approves it. Approval adds the node's source address to its allow list.
2. Push. Each push is the signed batch the ingest app checks today. New
   event kinds: `node.heartbeat` (versions, pack versions, last index time)
   and `node.artifact` (a content-addressed upload of a declared inventory,
   a reach document, change events or an assessment), each with a size cap.
3. Pull. A node may pull only signed policy (what to index, the schedule,
   pack versions) and, for a review node, the graphs the SOC shared with it.
   The hub never sends code or commands to a node.
4. Revoke and rotate per node from the Fleet page. The roadmap's Phase 2
   signing work (hybrid Ed25519 and ML-DSA-65, so the hub holds public keys
   only) applies here first, because a fleet multiplies the keys at rest.

Privacy line for code nodes: source code never leaves the device. Derived
facts leave: services, ports, images, dependency names and versions, the
file and line of each declaration, and reach chains. File paths can be
sensitive, so a node policy can hash or drop them before the push.

## 4. What the hub does with many graphs

- It stores one declared inventory per node and repository, tagged with the
  team.
- It runs ExploitGraph centrally over the union of observed products from
  the sensors, declared dependencies from the code nodes and reach documents.
- It joins per team. Example: the payments repository declares port 8443,
  the scanner sees 8443 open on 192.168.1.40, ExploitGraph rates a reachable
  high finding, and the decoy on the same subnet was touched. That is the
  three-truths exposure path from the roadmap, across a fleet.
- Review nodes push assessments back as signed artifacts. The tamper-evident
  audit log records who decided what.

## 5. Deployment variants

| Variant | Hub | Nodes |
|---|---|---|
| A. Standalone | One box | Local, enrolled to itself |
| B. LAN hub | LXC or Docker | Code, review and sensor nodes on the LAN |
| C. Split SOC | Hub plus a separate ExploitGraph assess worker | As B |
| D. Multi-site | Hub plus one relay per site | As B, behind the relay |
| E. Air-gapped | Hub with offline data packs | Bundles on media |

## 6. Migration

One command pair, the same on every target:

```sh
photophore migrate export --out hub-20270115.ppbundle
photophore migrate import hub-20270115.ppbundle
```

The bundle is encrypted and holds the database, the KEK-wrapped keys, the
TLS key pair and the drop blobs. Nodes reach the hub by a DNS name and pin
its TLS key, which moves inside the bundle, so no node re-enrolls. The
Phase 0 backup and restore drill becomes the migration test: a migration is
supported on a target only after an export, import and node reconnect pass
there.

## 7. Fleet and SOC web UI

Two views of the same data, one switch, remembered per user.

Basic view, the default for a small team: a fleet health strip (nodes up,
stale, pending), the five next actions ranked by exposure path, and recent
changes in plain words.

Advanced view, for a SOC analyst:

- Fleet: role, team, version, last heartbeat, pack versions, key age and
  drift; approve, revoke and rotate.
- Graphs: per node and repository, each with its coverage block (what was
  not read).
- Exposure paths: port to package to function, with decoy contact and
  detection coverage.
- Event stream with filters and saved queries, and one timeline across the
  three history files.
- Assessments: who triaged, VEX status and SSVC outcome.

The new pages use the `hallmark` design skill; the existing pages
(dashboard, events, findings, integrations, sensors) get an `unslop-ui`
pass, so the hub has one design system.

## 8. Domain packs

A game-studio graph starts as packs, not as a new product: a Repograph
ontology pack (Unreal, Unity and Godot project files, netcode and RPC
endpoints, anti-cheat SDK integration points) and an ExploitGraph data pack
(engine and middleware advisories, server-authority mistakes, save and
asset tamper paths). It gets its own name when it has users.

Scope limit: the packs are defensive and cover the studio's own code. A
catalogue of DRM bypasses runs into anti-circumvention law (US DMCA section
1201) and is out of scope. Bugs in how a studio integrates its own
protection are in scope.

## 9. Conflicts with the current plan

- `docs/ROADMAP.md` lists full SOC parity under "Not doing" and targets one
  small box. The tiered decision keeps that target for standalone; the hub
  role adds fleet management and joins, not PCAP, Strelka or sensor grids.
- PhrourRepograph is proprietary; Photophore and ExploitGraph are
  Apache-2.0. A standalone bundle with all three needs the written grant the
  roadmap already names for the appliance.
- The published image does not contain ExploitGraph today, so a Docker hub
  runs the ExploitGraph integration in `inputs-only` mode until the image or
  a hub-side assess worker includes it.

## 10. Build order

Step 0 can run now. Steps 1 to 6 start after Phase 0 exits.

0. Current deploy: an image that includes ExploitGraph, a new release, and
   the trio loop inside the container.
1. Node identity: join tokens, approval, heartbeat and a basic Fleet page.
2. Code node: `phrour-repograph node` pushes the declared inventory and
   reach; the hub stores them per node and repository.
3. The migrate command and the install variants: Compose profiles
   (standalone, hub) and the local LXC helper.
4. SOC UI: the basic and advanced switch, the advanced fleet and
   exposure-path views.
5. Review node and the assessment push-back.
6. Relay, offline bundles and domain packs.

Each step needs a test that proves it: for step 1, an unapproved node's
batch is rejected and an approved one is accepted; for step 2, two code
nodes with different repositories produce two declared inventories at the
hub and no cross-team join without a shared host.
