# Storage design: protect without a log lake

Status: proposal, 2026-12-12. Security Onion budgets 200 GB of local disk,
and 75 GB of logs is normal there. Photophore must not. This note sets the
storage model: what we keep, what we throw away, and how protection grows
without the disk growing with it.

## The rule

Store decisions and novelty, not traffic. Every byte we keep must answer a
question later: what changed, who touched the decoy, is this advisory
reachable, what did the model see. A packet that matched nothing is not
evidence.

Measured today: one event costs about 317 bytes of payload, and the live
database holds 239 events in 108 KB. The hub, findings, sensors and decoy
together fit far under 100 MB for a busy home month.

## Budget

| Item | Default | Fits in |
|---|---|---|
| Hub database (findings, events, snapshots, ledger) | 180 days, capped at 2 GB by retention | 100 to 300 MB for a year at 1,000 events a day |
| DNS and flow rollups (v0.2) | 90 days, hourly rows, top-N per device | 100 to 400 MB |
| Decoy captures | 30 days, fields only, capped | 10 to 50 MB |
| Evidence on demand (temporary) | 15 minutes, 200 MB, auto-deleted | 0 by default |
| Packet capture | off by default | user's own budget |

The installer target is 4 GB of disk for hub plus sensors, with a warning at
75 percent. No path may fill the disk: retention runs, the outbox is capped,
and a full disk must degrade to "stop writing", never corrupt the database.

## What is stored

- **Findings.** One row per condition, with first and last seen, severity,
  state and evidence links. Tiny, and the most valuable table.
- **State snapshots.** The latest scan and host inventory, plus diffs. We
  keep what changed, not every observation of the same state.
- **Decoy sessions.** Counters, canary, route map, tool names. Request bodies
  are capped and only kept where they classify an attempt.
- **Aggregates.** Counts per hour, not one row per query or packet.
- **The ledgers.** Every probe and every outbound call, with reason.

## What is not stored by default

- Raw packets. Packet capture is an optional Suricata pack for users who
  have a mirror port and a budget.
- Every DNS query. v0.2 writes hourly rollups per (device, domain) with
  counts, first seen and last seen. Top-N per device per hour, plus one
  "other" bucket, so a noisy device cannot flood the table.
- Every flow. The same rollup rule: per hour, per pair, counts and bytes.
- Raw prompts, request bodies, credentials or tokens. Attacker text lives
  only in capped `raw_*` fields.

## Progressive protection levels

Each level adds protection and has a stated storage cost. A user can stop at
any level.

| Level | Adds | Storage |
|---|---|---|
| 1. Exposure | AI and host service checks, findings, drift | Under 100 MB a year |
| 2. Rollups | DNS and flow aggregates, first-seen pairs, volume baselines | 100 to 400 MB for 90 days |
| 3. Deception | Decoy sessions, canaries, decoy keys | 10 to 50 MB for 30 days |
| 4. Agent watch | Process to network view, tool-call audit, model inventory | Under 100 MB |
| 5. Evidence | Temporary capture for one finding, then delete | Bounded by the user |

This is the answer to "how do we protect a network without 75 GB of logs":
levels 1 to 4 never store traffic. They store state, change and identity.
When a person needs evidence, level 5 collects it for a named finding, for a
short window, with a hard cap, and removes it after.

## Mechanisms

1. **Delta storage.** A nightly scan writes one `scan.run` and one event per
   change. A quiet night costs one row per host at most.
2. **Watermarks.** Findings fold each event once (already built), so repeat
   work does not grow the database.
3. **Hourly rollups.** One row per (hour, device, domain) or (hour, pair),
   with counters. Top-N plus "other" caps cardinality per device.
4. **Counters, not tables.** First-seen and rare-pair checks can use a
   bounded set with aging instead of a full history.
5. **Retention by class.** Events 180 days, rollups 90, decoy data 30,
   evidence minutes. The hub already prunes events hourly.
6. **Compression.** Parquet with dictionary encoding for rollups, which the
   v0.2 plan already uses for the evidence plane.
7. **Disk guard.** A free-space check before writes. Under 500 MB free, the
   hub stops rollups, keeps findings, and raises one finding about the disk.

## Open questions

- Rollup cardinality on a real home network: how many domains per device per
  hour in practice?
- SD card write wear on a Pi: SQLite WAL settings, `noatime`, and whether
  rollups should be written once per hour in one batch.
- DuckDB file growth under 90 days of rollups, to be measured, not assumed.
- Whether decoy request bodies should ever be kept beyond the fields that
  classify an attempt. The current answer is no.
