# Vulnerability feed safety

Photophore matches the software versions it sees against public vulnerability
advisories. This page says what leaves your machine when you update those
advisories, and what the hub does with the answer.

Advisories have one way to update: the **Update OSV snapshot** button on the
Integrations page, which needs ExploitGraph. The hub does not fetch advisories on
a schedule. A [scheduled feed](#planned-scheduled-feed) is planned.

A separate command downloads the full public KEV, EPSS and nuclei template lists
and sends nothing about your systems. See [INTELLIGENCE.md](INTELLIGENCE.md).

## What the update sends

| Question | Answer |
|---|---|
| When does it run? | Only when an admin presses the button |
| Where does it connect? | `api.osv.dev`, over `https` |
| What does it send? | The name, version and ecosystem of each mapped package |
| What stays on the hub? | Addresses, host names, file paths and repository names |

The OSV service learns which package versions you run. If you do not accept that,
do not press the button; use [your own file](#work-without-a-network-connection).

The hub writes each request to the network ledger with its reason.

## What the hub does with the answer

1. It writes the advisories to `osv.json` in the ExploitGraph output folder. If a
   package query fails, the hub keeps the advisories from the last update.
2. ExploitGraph reads that file offline and matches it against your inventory.
3. The hub turns each match into a `vuln.match` finding.

Photophore treats advisory text as untrusted data and escapes it on its pages.
The update downloads data only. It does not change a dependency, open a pull
request or run a package manager.

## Work without a network connection

Copy an OSV JSON file to the hub and set `PHOTOPHORE_EXPLOITGRAPH_OSV_PATH` to its
path in the hub's environment. The sync reads the file and makes no network call.

## Planned: scheduled feed

A later release will add an opt-in feed for Photophore, PhrourRepograph and
ExploitGraph. It will be off by default. The
[design](design/vuln-feeds.md) has the full rules; the main ones are:

- **Bulk download by default.** Each tool fetches whole archives from the CVE
  List, NIST NVD, ENISA EUVD and CISA KEV, so no inventory leaves your machine.
- **One fetch per site.** The hub downloads once and serves its nodes.
- **Validation before use.** A failed or corrupt update keeps the old snapshot
  and marks the data as stale.
- **Named sources.** Each finding shows its source and the snapshot date.

## Next steps

- [ExploitGraph integration](integrations/exploitgraph.md)
- [Security model](SECURITY.md)
