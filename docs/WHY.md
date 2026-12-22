# Why not Security Onion?

Photophore is security monitoring for self-hosted AI. Security Onion is a
packet and log monitoring platform, and for many networks it is the better
tool. This page says where it wins, where it does not fit a home or a small
team, and what Photophore does instead.

## The short answer

- If you have a mirrored switch port, 32 GB of RAM, a spare 200 GB disk and
  someone who can work an analyst console, use Security Onion. It is built
  for that.
- If you run AI on a home network or a small team network, have no mirror
  port, and want to know what is exposed and who is touching it, use
  Photophore. It is built for that.
- They run side by side. Photophore never needs packets, and Security Onion
  never sees AI process state. Each covers what the other cannot.

## The scope decision, 2026-12-12

An internal production-path review of this repository settled the question
this page answers. Photophore is not a general replacement for Security
Onion. It is the light small-site appliance below the Security Onion floor:
one small box, under 2 GB with the packs on where that is practical, and
no mirror port required. Above that floor, Security Onion is the better
tool, and this page says why.

The review is internal to the project. The scope choice is ours. We make no
new claim here about Security Onion and no claim that Photophore is ready
for production; the Phase 0 gates are listed in
[PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

## What Security Onion does better

| Area | Security Onion 3.5 (2026-12-08) | Photophore |
|---|---|---|
| Full packet capture | Yes, with Stenographer replaced by Suricata PCAP in 3.0 | No. Packets are an optional Suricata pack, planned |
| Signature detection | Suricata with mature rule feeds and a rule manager | Not a signature engine. Exposure checks and later Sigma rules |
| Analyst workflow | Alerts, Hunt, Cases, PCAP pivot, CyberChef, ATT&CK | Findings with evidence links; cases and timeline |
| Protocol metadata | Zeek, with file extraction and Strelka analysis | Flow and DNS metadata planned; no file extraction |
| Scale | Small enterprise, sensors and a manager | Home and small team |
| Support | Vendor behind the product | Community, Apache-2.0 |

If those first four rows carry your work, Security Onion is the right answer.

Dated note 2026-12-16: the case workflow and timeline landed in
v0.4.0rc1. The Pi 5 measurement is still to be run.

## Where Security Onion does not fit

These are documented limits, not opinions.

- **Memory.** A standalone install needs 4 cores, 24 GB RAM and 200 GB local
  disk; the docs suggest 32 GB for even light traffic. The eval install uses
  8 GB and is temporary by design.
- **Hardware.** x86-64 only. There is no ARM build, so a Raspberry Pi 5
  cannot run it.
- **A mirror port.** Every packet-based tool needs one. A stock ISP router
  does not offer one, and most homes cannot add one.
- **Licence and AI.** The product ships under the Elastic License 2.0.
  Onion AI is a Pro feature, and 3.5.0 changed custom AI skill names.
- **Learning curve.** Reviews put setup at 15 to 25 hours and tuning at
  days, with noisy default rules.
- **Version churn.** The 2.4 series reached end of life on 2026-10-01, and
  3.x runs on Oracle Linux 9.

None of that is a flaw in Security Onion. It is a scope statement: it is an
enterprise sensor platform, and it is priced in RAM and time.

## What Photophore does instead

Photophore starts from the layer the big platforms do not cover: the local
AI stack on a small network, and the people and agents using it.

- **Exposure first.** It finds AI services that answer without
  authentication, binds on every interface, Docker ports that bypass the
  host firewall, and versions with known advisories. No packet capture.
- **Deception built in.** A decoy LLM API records sessions, canaries trace
  leaks, decoy keys point back to the source, and MCP tool calls are logged.
- **Privacy modules.** Breach checks, document and photo
  sanitizing, encrypted drops, opt-out tracking and watch lists. These are
  not part of Security Onion.
- **Local and light.** One hub process, SQLite, sensors on their own hosts.
  Hub and ingest used 130 to 143 MB in the 7-day soak of 0.4.0rc1, with 3
  sensors. Install under 15 minutes is a target, and the Pi 5 measurement is
  still to be run.
- **A ledger, not a cloud.** Every outbound call is recorded. There is no
  telemetry and no vendor console.
- **Integrations, not a bundle.** ExploitGraph turns observed versions into
  reachable advisories. PhrourRepograph takes the observed inventory into a
  code and infrastructure graph.

## The overlap, stated plainly

Photophore does not bundle Elasticsearch, Kafka, a Fleet server, or a packet
engine. It will call Suricata for users who want signatures, and it does not
reimplement a PCAP store. The design rule is: build what carries the trust
model (signed events, findings, deception, privacy), integrate what already
works (Suricata, ExploitGraph, osquery), and refuse what sets a 24 GB
floor.

## When to choose Security Onion

Choose Security Onion if you need full packet capture, mature signature
detection, a formal case process, or enterprise support. Choose Photophore
if you run AI at home or in a small team, lack a mirror port, and want to
know what is exposed before someone finds it.

Running both is a good answer: Security Onion watches packets, Photophore
watches the AI layer and the decoys, and neither asks the other to change.
