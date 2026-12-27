# Integrations

Photophore works on its own. Integrations add what other tools know: which
advisories match your services, which ports your code declares, and how your
hypervisors are set up. You manage them on the **Connectors** page of the
console.

## Choose an integration

| You want to | Use |
|---|---|
| Compare the network with your code and infrastructure files | [PhrourRepograph](repograph.md) |
| Match service versions to known advisories | [ExploitGraph](exploitgraph.md) |
| Read guests and settings from Proxmox VE, Proxmox Backup Server, libvirt or Incus | [Hypervisors](hypervisors.md) |
| Import finished Strix pentest runs | [Strix](strix.md) |
| Find scheduled workflows that call a model on GitHub or Forgejo | [Git server](git-server.md) |
| See Prometheus or Wazuh failures as findings | [Prometheus](../sensors/prometheus.md), [Wazuh](../sensors/wazuh.md) |
| Send findings from your own tool | [Integration SDK](../SDK.md) |

## Run a sync

Press **Sync now** on the Connectors page, or run one integration from the
command line:

```sh
python3 scripts/run_integrations.py exploitgraph
```

With no name, the script runs each integration and each hypervisor endpoint that
is due. On the appliance, a timer does this once an hour.

## Use the companion projects together

PhrourRepograph and ExploitGraph are companion projects. You can install one,
both or neither.

| Tool | What it does |
|---|---|
| Photophore | Finds exposed AI services, agent configuration changes and MCP tool changes on the network |
| PhrourRepograph | Builds a graph of your code and infrastructure, and maps changes to tests |
| ExploitGraph | Says, per advisory, if a vulnerable package is installed or reachable |

Each combination turns on one feature:

| Pair | Feature | Active when |
|---|---|---|
| Photophore + Repograph | Observed inventory and asset drift | A Repograph sync wrote `observed-inventory.json` |
| Photophore + ExploitGraph | Network advisory matching | An ExploitGraph sync wrote `assess.json` and the SEF record |
| Repograph + ExploitGraph | Code evidence on advisories | The sync read the reach document, and at least 1 finding has a `code_evidence` level other than `not-covered` |
| All three | Evidence chain | A `vuln.match` event has the network classification, a positive code evidence level and the canonical SEF record hash (`record_sha256`) |

The Connectors page shows a state for each:

| State | Meaning |
|---|---|
| `active` | A sync succeeded and its evidence file exists |
| `ready` | The parts are in place, but no sync has produced the evidence. The page names the next step |
| `missing` | A tool or a configured file is absent, such as the one in `PHOTOPHORE_EXPLOITGRAPH_REACH_PATH` |

The tools exchange files:

```text
Repograph graph.db --reach--> reach.json
                                  |
Photophore inventory --> ExploitGraph assess --> assess.json + SEF
        |                                           |
        +------------- events and findings <-------+
```

## How integrations stay separate

- Photophore does not import code from Repograph or ExploitGraph. It reads files
  and runs ExploitGraph as a subprocess with fixed arguments and no shell.
- If a tool is absent, the page shows it as unavailable. The hub and the other
  integrations keep working.
- The hub writes integration events under the sensor name `integ-<name>`. These
  sensors have no key, so the ingest app accepts no events for them.
- Other tools connect as [external connectors](../SDK.md). Each runs as its own
  process with its own `ext` sensor key. The hub does not install or import
  their code.

## Next steps

- [ExploitGraph](exploitgraph.md)
- [PhrourRepograph](repograph.md)
- [Git server](git-server.md)
