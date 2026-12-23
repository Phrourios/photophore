# Integrations

Photophore is complete without any integration. Repograph and ExploitGraph are
optional, and neither one needs the other. Each has its own settings, its own
files and its own keyless sensor row.

## Three tools, three jobs

| Tool | Its own job | Without the others |
|---|---|---|
| Photophore | Finds exposed AI services, agent configuration drift and MCP tool drift on the network | Full scanner, host sensor, decoy and console |
| PhrourRepograph | Builds a code and infrastructure graph, maps changes to tests and records observations | Full code graph and reach document |
| ExploitGraph | Answers, per advisory, whether a vulnerable package is installed or reachable | Full assess run from an SBOM, OSV file and optional services file |

## What each pair turns on

Every pair turns on one named feature. The integrations page shows the same
four entries above the per-tool cards. A feature is active only on evidence:
the file it needs exists and the run that writes it succeeded. Configuration
alone never turns a feature on.

| Pair | Feature | Evidence that turns it on | Number shown |
|---|---|---|---|
| Photophore + Repograph | Observed inventory and asset drift | A successful Repograph sync wrote `observed-inventory.json`; the same sync raises `asset.down` and `asset.unlisted` events | Observed hosts exported |
| Photophore + ExploitGraph | Network advisory matching | A successful ExploitGraph sync wrote `assess.json` and the SEF record; matches arrive as `vuln.match` events | Advisories matched |
| Repograph + ExploitGraph | Code evidence on advisories | The run read the reach document (`--repograph reach.json`) and at least 1 finding carries a `code_evidence` level other than `not-covered` | Findings checked against code |
| All three | Evidence chain | A `vuln.match` event carries the network classification, a positive code evidence level and the SEF record hash (`record_sha256`) | Events with the full evidence chain |

Each entry is `active`, `ready` or `missing`. `missing` means a tool or a
configured file is absent, such as `PHOTOPHORE_EXPLOITGRAPH_REACH_PATH`.
`ready` means the parts are in place but no run has produced the evidence yet,
or the reach document does not cover the language of the packages
(`code_evidence` is `not-covered`), so the code was not checked. The entry then
names the next step.

The contracts:

| Pair | Contract |
|---|---|
| Photophore + Repograph | `repograph.md` |
| Photophore + ExploitGraph | `exploitgraph.md` |
| Repograph + ExploitGraph | `exploitgraph-bridge.md` in both repositories |
| All three | The same two files |

## Rules that keep it modular

- Photophore never imports Repograph or ExploitGraph code. It reads files and
  runs ExploitGraph as a fixed subprocess with no shell.
- Repograph never imports Photophore code. It reads the inventory file.
- ExploitGraph never calls the hub. It reads its inputs and writes `assess.json`.
- An absent tool is reported as unavailable. It does not stop the hub or the
  other integration.
- Integration events are written under keyless sensor rows `integ-<name>`.
  They cannot enter through the ingest app.
- Each integration can be run alone:
  `python3 scripts/run_integrations.py repograph` or `... exploitgraph`.

## Hypervisor integrations

Proxmox VE, Proxmox Backup Server, libvirt and Incus have read-only
integrations at intermediate and advanced tiers. Each endpoint is one
`[[hypervisor]]` block in the operator-only TOML file named by
`PHOTOPHORE_HYPERVISORS`. Setup, least-privilege commands, posture checks
and the plan for XCP-ng, ESXi/vCenter and Hyper-V are in
[hypervisors.md](hypervisors.md).

## Third-party connectors

Other tools use the external connector path, not the first-party registry.
A connector runs as its own process under its own user, registers an `ext`
sensor, and ships a `connector.json` manifest. The manifest declares its id,
version, event kinds, settings schema, permissions and file hashes. The SDK
checks the manifest and hashes offline with
`python3 -m photophore_sdk verify connector.json`.

The hub does not install or import connector code. The `ext` kind gate limits
what a connector key can write, and an absent connector does not stop the hub.
The full contract is in [SDK.md](../SDK.md) and `sdk/README.md`.

## Trio flow

```text
Repograph graph.db --reach--> reach.json
                                  |
Photophore inventory --> ExploitGraph assess --> assess.json + SEF
        |                                           |
        +------------- events and findings <-------+
```

The arrows are files or one subprocess call. There is no shared database, no
shared process and no required order beyond the file a reader asks for.
