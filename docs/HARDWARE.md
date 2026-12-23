# Hardware and sizing

Photophore runs on a small box. For a home lab, 2 cores, 1 GB of RAM and 8 GB of
disk hold the hub and the ingest app. Size a larger hub by the number of sources
that report to it: sensors, code nodes and integrations.

## Choose a box

| Site | Box |
|---|---|
| Home lab, one machine | A small x86-64 mini PC (N100 class) or a Raspberry Pi 5 (8 GB) with Debian 13 |
| Team, up to 10 sources | An LXC or VM with 2 to 4 cores and 2 to 4 GB of RAM. Sensors and code nodes run on their own machines |
| Larger site | The row for your source count below. Test your event rate first, because the row is an estimate |

## Sizing ladder

**Measured** rows come from a running hub. **Estimate** rows are planning figures;
no load test has checked them yet.

| Deployment | CPU | RAM | Disk | Basis |
|---|---|---|---|---|
| Standalone (one device) | 2 cores | 1 GB | 8 GB | Measured: 130 to 143 MB of RAM for hub and ingest |
| Hub, 1 to 10 sources | 2 cores | 2 GB | 16 GB | Estimate, from the measured row |
| Hub, 10 to 50 sources | 4 cores | 4 GB | 32 GB | Estimate |
| Hub, 50 to 250 sources | 8 cores | 8 GB | 64 GB | Estimate |
| Hub, 250 sources and up | 16 cores | 16 GB or more | 128 GB or more | Estimate. SQLite allows one writer, so watch the ingest rate |

Add these for each sensor:

| Sensor | CPU | RAM | Disk | Basis |
|---|---|---|---|---|
| Scanner | 1 core | 256 MB | 2 GB | Limits in the shipped unit: `CPUQuota=50%`, `MemoryMax=256M` |
| Honeypot | 1 core | 256 MB | 2 GB | Size of the test container |
| Host sensor | 1 core | 128 MB | 1 GB | Estimate |

## What we measured

| Setup | Result |
|---|---|
| Debian 13 LXC with 2 cores and a 2 GB limit, 3 sensors, 1 integration, about 300 events per day. A 7-day soak of 0.4.0rc1, started 2026-12-16 | Hub and ingest used 130 to 143 MB of RAM. The database grew from 5.5 to 7.7 MB |
| Appliance LXC with 1 core, 512 MB of RAM and 4 GB of disk, no sensors | The hub used 41 MB, the whole container 89 MB |

This is a light load. The automated suite has 1663 tests; none of them is a load
test.

## Disk use

| Data | Kept for | Estimated size |
|---|---|---|
| Events, findings and ledgers | Events 180 days by default | 100 to 300 MB for a year at 1,000 events a day |
| DNS and flow rollups | 90 days | 100 to 400 MB |

You can change the event retention; see [Storage and backups](STORAGE.md).

## Limits

- The hub does not limit its database size or check free disk space. A 2 GB
  database cap, an installer warning at 75 percent disk use and a safe stop on a
  full disk are planned.
- One hub serves one site.

## Next steps

- [Quickstart](QUICKSTART.md)
- [Deployment models](DEPLOYMENT-MODELS.md)
