# Repo review before install, 2026-12-15

Status: design only. Repograph and ExploitGraph were read, not edited.
Checked 2026-12-15: their command lines in
`~/Work/phrourios/security/CyberGraph/src/phrour_repograph/` and
`~/Work/phrourios/security/ExploitGraph/src/exploitgraph/`, and this
checkout for Photophore.

## Operator direction

A user pulls a repository and checks it before installing it. Repograph
alone, ExploitGraph alone, or Photophore alone must each give a useful
answer. Any pair gives more. All three give the most. No tool requires
another.

Decision 2026-12-15: Repograph owns the entry point
`phrour-repograph review <url>`. It clones into a sandboxed temporary
directory and never runs repository code (no install, no build scripts, no
hooks). It calls ExploitGraph if installed and pushes to a hub if
configured.

## What each tool answers on a repository

| Tool | Truth | Alone answers | Needs |
|---|---|---|---|
| PhrourRepograph | Declared | What the code and infrastructure declare: endpoints, services, third-party packages, which endpoints reach which package, tests that reach a change, security nodes | A local checkout today; Python 3.11 or newer |
| ExploitGraph | Assessed | Which known vulnerabilities match declared packages, and whether the code reaches them | An SBOM (CycloneDX or plain package list), an OSV feed file, optional services file, optional Repograph reach file |
| Photophore | Observed | What is exposed and what changed on the network and hosts: open ports, AI services, MCP tool lists, model digests, web exposure of a live URL, host config hashes | A hub (or standalone) and a sensor; scanner or host sensor |

What Photophore alone gives before install is network context, not code
facts: scan the host or the preview address of the app and see which ports
and AI services would be exposed, whether an AI endpoint or MCP server
answers without authentication, and whether the web checks find exposed
`.git`, `.env`, debug pages or TLS problems. It cannot read a repository's
dependencies.

## Combination matrix

| Combination | What the user gets | Extra step |
|---|---|---|
| Repograph alone | Declared map: endpoints, service routes, packages, reachability from endpoints to packages, security nodes, risky patterns | None; work on a checkout |
| ExploitGraph alone | Known vulnerabilities matched to package versions, with reachability at package level and code evidence if a reach file is given | Produce an SBOM (gap G2) |
| Photophore alone | Live exposure of the machine or URL after a local run: ports, AI services, auth state, web checks, host config | Start the app locally or point the scanner at its URL |
| Repograph + ExploitGraph | Known advisories with code evidence levels: called from an endpoint, imported, test-only, installed only, not covered | Feed `phrour-repograph reach --json` to `exploit-graph assess --repograph` |
| Repograph + Photophore | Declared vs observed drift: undeclared ports and services (`asset.unlisted`), declared services not seen | Push Repograph declared inventory to a hub node (`photophore_sdk node push`) |
| ExploitGraph + Photophore | Advisories on packages that actually run on live hosts, ranked by observed exposure and decoy contact | Hub integration `exploitgraph` with an OSV file and observed products |
| All three | Exposure path from an open port to a vulnerable function, with detection coverage, decoy contact and observed auth state on one host | All of the above; the hub shows the three truths together |

Every result carries a coverage block. A missing partner is a named limit
in `not_checked`, never a silent clean result.

## The flow for `phrour-repograph review <url>`

1. Check the URL scheme (https, or file path for a local checkout) and the
   size limit. Clone with `git clone --depth 1`, hooks disabled
   (`-c core.hooksPath=/dev/null`), submodules off, into a fresh temporary
   directory. Skip symlinks outside the tree. Never run install, build,
   package managers or scripts from the repository.
2. Index the checkout into a throwaway store and produce the first-look
   report: endpoints, services, third-party packages, security nodes and
   ranked events, using the same rules as `review` (today `review` compares
   two commits; the first look is the same diff from the empty tree).
3. If `exploit-graph` is on `PATH` or installed as a module, build a package
   list from the manifested dependencies (gap G2), use the local OSV or
   vulnerability feed snapshot (see `docs/design/vuln-feeds.md`), and run
   `exploit-graph assess --sbom ... --osv ... --repograph reach.json`.
   Advisories are untrusted third-party text and stay inert, per
   `docs/FEED-SAFETY.md`.
4. If a hub is configured (config file or `PHOTOPHORE_HUB_URL` with a join
   token or node key), push a signed `repo-review` artifact to the hub with
   `photophore_sdk node push`. No push and no network call happen when no
   hub is configured.
5. Delete the temporary directory, also on failure or interrupt. Print the
   result as text, Markdown or JSON, with `--fail-on` for CI.

Commands today that the flow can reuse:

- `phrour-repograph --db DB index PATH --json` and
  `phrour-repograph --db DB reach --json --out FILE`.
- `phrour-repograph --db DB review BASE...HEAD --path DIR --json`.
- `exploit-graph assess --sbom FILE --osv FILE [--services FILE] [--repograph FILE] --json`.
- `photophore_sdk node push --kind reach FILE` and the hub ingest path
  `POST /ingest/v1/artifact`.

## Gaps as tickets

### PhrourRepograph (CyberGraph)

| ID | Gap | Exit test |
|---|---|---|
| G1 | `review` takes a git range in a local checkout, not a URL; no sandbox clone | `phrour-repograph review https://example.invalid/repo.git` clones into a temp dir, deletes it, and a test repo with a failing `pre-commit` hook and `setup.py` side effect proves neither ran |
| G2 | No package manifest to SBOM step shared with ExploitGraph | A Python `requirements.txt` or `pyproject.toml`, Node `package-lock.json` and Go `go.mod` produce a CycloneDX 1.5 package list with versions; no command runs install |
| G3 | No automatic call to ExploitGraph | With `exploit-graph` on `PATH`, `review <url>` includes advisories; without it, the output still succeeds with `not_checked: ["advisories: ExploitGraph not installed"]` |
| G4 | No hub push | With a hub configured, one `repo-review` artifact arrives; with none, zero network calls (test asserts the HTTP client is never built) |
| G5 | First-look review from the empty tree is not a documented command | `review --first-look <dir>` returns ranked events for the whole repository |
| G6 | Size and language limits for remote clones | A repository over the configured size cap stops with a clear message; symlinks outside the tree are skipped |

### ExploitGraph

| ID | Gap | Exit test |
|---|---|---|
| E1 | Needs an SBOM; no repo-to-SBOM reader | `exploit-graph sbom-from-repo DIR --out sbom.cdx.json` reads manifests and produces CycloneDX 1.5 with no install and no network |
| E2 | URL or repo review entry point | `exploit-graph review <url>` uses the shared sandbox clone helper, calls the feed snapshot, and prints the same findings as `assess` |
| E3 | Feed snapshot source | Reads the shared local feed cache (`docs/design/vuln-feeds.md`) with snapshot date and confidence; zero network calls when the feed is off |
| E4 | Hub push | Same artifact contract as G4: `repo-review` with findings and snapshot date |
| E5 | Staleness in output and MCP | Every result and MCP response carries "advisory data is N days old"; a stale snapshot opens a coverage item |

### Photophore

| ID | Gap | Exit test |
|---|---|---|
| P1 | No repo review command or hub `repo-review` artifact kind | A route or CLI `photophore review <url>` runs the same flow, or accepts the artifact from Repograph and ExploitGraph and shows one report |
| P2 | Artifact kind list is fixed to `declared-inventory` and `reach` | New kind `repo-review` with schema name and major version; a node without permission is refused |
| P3 | Photophore alone cannot read a repository | Documented honest answer: network and live URL checks only; a `--url` mode on the scanner runs the web exposure checks against a preview address without a full scan |
| P4 | No shared sandbox clone helper | One module used by all three tools; tests cover hooks, submodules, symlinks and archive bombs |

## Order

G1, G2, E1, G6 first, so the entry point works with one or two tools. Then
E2, G3, G4, E3, P1 and P2 for the pairs and the hub. P3 and P4 last.
