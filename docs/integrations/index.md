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

## Pair matrix

| Pair | Contract | What it adds |
|---|---|---|
| Photophore + Repograph | `repograph.md` | Photophore writes `observed-inventory.json`; Repograph imports it. Repograph's graph and ping map feed host and advisory events. |
| Photophore + ExploitGraph | `exploitgraph.md` | Photophore writes packages, services and OSV inputs; ExploitGraph returns matches and a SEF record. |
| Repograph + ExploitGraph | `exploitgraph-bridge.md` in both repositories | Repograph writes a reach document; ExploitGraph adds code evidence. No hub needed. |
| All three | The same two files | Repograph reach goes to ExploitGraph, and both results go to Photophore. Each hop can be removed. |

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
