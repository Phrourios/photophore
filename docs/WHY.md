# Why not Security Onion?

Photophore monitors self-hosted AI on small networks. Security Onion monitors
packets and logs, and for many networks it is the better tool. This page helps
you choose.

## The short answer

| Your situation | Choose |
|---|---|
| You have a mirrored switch port, 32 GB of RAM, a spare 200 GB disk and someone who can work an analyst console | Security Onion |
| You run AI at home or in a small team, have no mirror port, and want to know what is exposed and who touches it | Photophore |
| You have the first and also run AI services | Both |

The two run side by side. Security Onion watches packets. Photophore watches the
AI services and the decoys, and needs no packets.

## What Security Onion does better

This table compares Security Onion 3.5 with Photophore 0.4.0.

| Area | Security Onion | Photophore |
|---|---|---|
| Full packet capture | Yes, with Suricata PCAP | No |
| Signature detection | Suricata with mature rule feeds and a rule manager | No. It checks for exposure |
| Analyst workflow | Alerts, Hunt, Cases, PCAP pivot, CyberChef, ATT&CK | Findings with evidence links, cases and a timeline |
| Protocol metadata | Zeek, with file extraction and Strelka analysis | Hourly flow counts from a UniFi export. No file extraction |
| Scale | Small enterprise, sensors and a manager | Home and small team |
| Support | Vendor behind the product | Community, Apache-2.0 |

If your work depends on the first four rows, use Security Onion.

## Where Security Onion does not fit

- **Memory.** A standalone install needs 4 cores, 24 GB of RAM and 200 GB of
  local disk. The docs suggest 32 GB for light traffic. The eval install uses
  8 GB and is temporary by design.
- **Hardware.** It runs on x86-64 only, so you cannot install it on a Raspberry
  Pi 5.
- **Mirror port.** Packet tools need one, and a stock ISP router does not have
  one.
- **License.** It ships under the Elastic License 2.0. Onion AI is a Pro
  feature.
- **Learning curve.** Reviews put setup at 15 to 25 hours and tuning at days.
- **Upgrades.** The 2.4 series reached end of life on 2026-10-01. The 3.x series
  runs on Oracle Linux 9.

These limits come from its scope as an enterprise sensor platform.

## What Photophore does instead

- **Exposure.** It finds AI services that answer without a login, listeners on
  all interfaces, Docker ports that bypass the host firewall, and versions with
  known advisories.
- **Decoys.** A decoy LLM API records sessions and MCP tool calls. Canary strings
  and decoy keys help you trace a leak.
- **Privacy tools.** It includes breach checks, document and photo sanitizing,
  encrypted drops, opt-out tracking and watch lists.
- **Small footprint.** The hub uses SQLite, and sensors run on their own hosts.
  Hub and ingest used 130 to 143 MB of memory in a 7-day test with 3 sensors.
- **Local control.** The hub records each outbound call in a ledger. It sends no
  telemetry and has no vendor console.
- **Integrations.** [ExploitGraph](integrations/exploitgraph.md) matches service
  versions to advisories. [PhrourRepograph](integrations/repograph.md) adds your
  code and infrastructure files.

## Limits

- Photophore does not replace Security Onion. It has no packet store, signature
  engine or log search.
- The memory figure comes from a pre-release build under a light load of about
  300 events per day. We have not measured Photophore on a Raspberry Pi 5.
- [Production readiness](PRODUCTION-READINESS.md) lists the release checks that
  are still open.

## Next steps

- [Quick check](CHECK.md), to look at your network without an install
- [Quickstart](QUICKSTART.md)
- [Hardware and sizing](HARDWARE.md)
