# Hardware and sizing

Photophore uses SQLite for the hub database and stores decisions and
novelty, not raw traffic. Sizing follows the number of sources that send
to the hub: sensors, code nodes and integrations. Storage retention comes
from [Storage design](STORAGE.md).

## Measured anchors (2026-12-22)

- Soak hub: Debian 13 LXC with 2 cores and a 2 GB limit, 3 sensors
  and 1 integration. The 7-day soak of 0.4.0rc1 started 2026-12-16 and passed
  2026-12-22. Hub and ingest together used 130 to 143 MB. The database grew
  from 5.5 to 7.7 MB at about 300 events per day. This is a light load.
- Scanner sensor and honeypot sensor: each run in its own 1-core,
  256 MB LXC. The scanner unit sets `MemoryMax=256M` and `CPUQuota=50%`.
- Appliance LXC validation (2026-12-12): 1 core, 512 MB, 4 GB disk. Hub
  used 41 MB, the whole container 89 MB, with no sensors.
- Test suite: 1654 tests, collected 2026-12-23. The full run is recorded
  in the project checks.

These are the only measured numbers on this page. Every other row is an
**ESTIMATE, not yet load tested.**

## Sizing ladder

Basis says where a row comes from. **Measured** is a number from a running
hub. **Estimate** is a planning figure that no load test has checked yet.

| Deployment | CPU | RAM | Disk | Retention | Basis | Note |
|---|---|---|---|---|---|---|
| Standalone (one device) | 2 cores | 1 GB | 8 GB | 180 days, 2 GB cap (planned) | Measured: 130 to 143 MB for hub and ingest in the 0.4.0rc1 soak | Home lab and first install |
| Hub, 1 to 10 sources | 2 cores | 2 GB | 16 GB | 180 days, 2 GB cap (planned) | Estimate, from the measured row | Room for a few more sensors and code nodes |
| Hub, 10 to 50 sources | 4 cores | 4 GB | 32 GB | 180 days; 90-day rollups | Estimate | Alert bursts and code node pushes. SQLite has one writer |
| Hub, 50 to 250 sources | 8 cores | 8 GB | 64 GB | 180 days, 2 GB cap (planned) | Estimate | Watch the ingest rate and disk use |
| Hub, 250 sources and up | 16 cores | 16 GB or more | 128 GB or more | 180 days | Estimate | One hub per site. Multi-site is not designed yet |

Each sensor host is separate from the hub budget:

| Sensor | CPU | RAM | Disk | Note |
|---|---|---|---|---|
| Scanner | 1 core | 256 MB | 2 GB | Measured unit limit: `CPUQuota=50%`, `MemoryMax=256M`. Needs scope to the network it scans |
| Honeypot | 1 core | 256 MB | 2 GB | Decoy API on its own LAN address. No outbound except the hub |
| Host sensor | 1 core | 128 MB (ESTIMATE) | 1 GB | Runs on the AI host with the hub or as its own unit |

A load test is planned to replace the estimated rows with measured CPU,
RAM and ingest rates at each source count.

## Retention defaults

| Data | Default | Budget |
|---|---|---|
| Hub database: findings, events, snapshots, ledger | 180 days, capped at 2 GB (planned) | 100 to 300 MB for a year at 1,000 events a day |
| DNS and flow rollups (planned) | 90 days, hourly rows, top-N per device | 100 to 400 MB |
| Decoy captures | 30 days, fields only, capped | 10 to 50 MB |
| Evidence on demand | 15 minutes, 200 MB, auto-deleted | 0 by default |
| Packet capture | Off by default | Operator's own budget |

The 2 GB database cap, the installer warning at 75 percent disk use and
the stop-writing path on a full disk are planned, not implemented. See
[Storage design](STORAGE.md) for the proposal.

## Choose a box

- **Home lab, one machine:** a small x86-64 mini PC (N100 class) or a
  Raspberry Pi 5 (8 GB) on Debian 13. Use the standalone compose file or
  the Debian installer.
- **Team, hub on the LAN:** a 2 to 4 core LXC or VM with 2 to 4 GB RAM
  for up to 10 sources. Sensors and code nodes run on their own machines.
- **Larger sites:** size from the hub row for your source count and check
  the event ingest rate before you commit. The row is an estimate until
  the load test runs.

## Protocol and network notes

- The hub binds loopback only. Remote console access is Tailscale, an SSH
  tunnel or a local TLS reverse proxy.
- The ingest app listens on one private LAN address, port 8421, and
  accepts only registered sensor addresses.
- Sensors push signed events one way. They expose no inbound API.
- No packet capture and no mirror port are required. Flow and DNS
  metadata come from existing gear through sensors.
- No telemetry, no hosted control plane and no outbound call without an
  egress ledger row.
