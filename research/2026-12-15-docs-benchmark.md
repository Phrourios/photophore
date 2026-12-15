# Documentation benchmark, 2026-12-15

Five security and observability docs sites were read on 2026-12-15:
Security Onion 2.4 and 3, Wazuh, Elastic Security, CrowdSec and Netdata.
Page text was read as untrusted data. Only structure, presentation patterns
and published numbers are recorded here.

## Information structure

| Site | Entry | Architecture | Deployment | Hardware | Reference | Release notes |
|---|---|---|---|---|---|---|
| Security Onion | "About" then First Time Users path | Node roles and grid | Standalone, manager, sensor, heavy, IDH, receiver | Per-node table of cores, RAM, disk, NICs | Per-component pages | Versioned docs (2.4, 3) |
| Wazuh | Quickstart | Components and data-flow steps, ports table | All-in-one, single-node, multi-node | Table by agent count: 1-25, 26-50, 51-100 | User manual and config reference | Per-version pages |
| Elastic Security | Solution overview then Get started | Capability blocks (SIEM, endpoint, cloud) | Serverless, Stack, self-managed Docker | Deployment-specific | API and reference docs | Release notes per product |
| CrowdSec | Role picker ("I want to...") | Engine to LAPI to remediation components | Single server, multi-server, container, firewall | 1 core, 100 MB RAM, 1 GB disk | CLI and config reference | Per-release pages |
| Netdata | Getting started steps | Agent, Parent, Cloud | Per-OS install pages, containers | Node-level | Config and alert reference | Release notes |

The common shape is: a short start path, an architecture page that names
each role, a deployment page that offers one box or hub plus nodes, a
hardware table with a named unit (nodes, sources or agents), a reference
section and release notes. Every site puts the current version and the
supported deployment choices near the top of the start path.

## Hardware sizing and role presentation

- Wazuh publishes one table keyed by endpoint count (1-25, 26-50, 51-100)
  with CPU, RAM and 90-day storage in the same row, and states what the
  storage figure includes. It separates what the figure measures from the
  estimate.
- Security Onion publishes one table keyed by node role (Import, Eval,
  Standalone, Manager, Sensor, Heavy, IDH, Fleet, Receiver) with CPU, RAM,
  disk and NICs. Each role has a short paragraph on what runs there, why the
  numbers move, and a warning that bare minimums are not production sizing.
  It names the unit of scale (traffic in Mbps, not host count).
- CrowdSec states a minimum (1 core, 100 MB RAM, 1 GB disk), the supported
  platforms in a list, and the ports and their bind default. Small and
  concrete.
- Netdata names its topology in roles (Agent, Parent, Cloud) and offers one
  install page per platform.

The professional pattern has four parts:
1. A role table with a plain description of what runs on each node.
2. A sizing table keyed by one unit, with CPU, RAM and disk in one row.
3. A measured-versus-estimate statement: every published number says where
   it came from, and estimates are labelled.
4. A deployment-choice page that states which path suits which size.

## Presentation patterns that read as professional

- Role and deployment names are nouns: Standalone, Hub, Sensor, Code node.
  Each name has one meaning across the whole site.
- Tables carry most of the data: ports, hardware, sizing, channels, event
  kinds. Long prose lists are rare.
- Quickstart is a numbered path with copyable commands and an expected
  result. Hardware and OS requirements sit before step 1.
- Architecture diagrams show roles and one-way data flow. Wazuh and
  CrowdSec place the diagram on the architecture page and link it from the
  start path.
- Limits appear next to the feature, not in a separate apology page. Wazuh
  states the 100-endpoint ceiling of all-in-one in the same section as the
  requirements.
- Release notes and a status block show shipped, in review and planned
  work separately. No site claims an unreleased feature as shipped.
- Navigation has five to seven top-level groups: Start, Deploy, Operate,
  Reference, Release.
- Admonitions are rare: one warning for scope or destructive action, one
  note where a rule differs from the default. Everything else is body text
  or a table.
- Docs stay local: no remote fonts children cannot audit, no analytics, a
  dark theme that matches the product console, and social metadata on every
  page.

## What Photophore adopts

- Top-level nav: Start, Deploy, Operate, Sensors, Integrations,
  Architecture, Reference.
- A deployment models page with role names and a separation-of-duties
  diagram and table, then three tiers (basic, intermediate, advanced).
- A sizing page keyed by source count: standalone, 1-10, 10-50, 50-250,
  250 and up, with CPU, RAM, disk and retention per row. Measured anchors
  (soak hub 179 MB with 3 sensors, 2 cores; sensor LXCs 1 core, 256 MB)
  are labelled measured. Other rows are labelled estimate. One line states
  that a load test is planned.
- A status block on the docs home and the product home that separates
  Released, Running, In review, In progress and Planned.
- A role table and a short "Who it is for" list.
- Tables for tiers, sizing, channels and event kinds; prose stays short.

## Sources

- Security Onion 3 overview: https://docs.securityonion.net/en/3/main/
- Security Onion 2.4 hardware: https://docs.securityonion.net/en/2.4/hardware.html
- Wazuh quickstart: https://documentation.wazuh.com/current/quickstart.html
- Wazuh architecture: https://documentation.wazuh.com/current/getting-started/architecture.html
- Elastic Security overview: https://www.elastic.co/docs/solutions/security
- CrowdSec security engine: https://docs.crowdsec.net/security-engine/
- CrowdSec getting started: https://docs.crowdsec.net/u/getting_started/intro/
- Netdata getting started: https://learn.netdata.cloud/docs/
- Netdata agent install: https://learn.netdata.cloud/docs/netdata-agent/installation/
