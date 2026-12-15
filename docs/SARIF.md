# SARIF export

Photophore findings can be exported as SARIF 2.1.0. SARIF is the format
code-scanning dashboards, CI annotators and advisory pipelines read. The export
is a copy for other tools. The SEF record stays canonical, and the findings
table keeps its own state.

## Run it

Export open findings from the default database to standard output:

```sh
python3 scripts/export_sarif.py
```

Write a file with every state:

```sh
python3 scripts/export_sarif.py --out findings.sarif --state all
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--db` | the hub data dir | Path to the SQLite database. Opened read-only. |
| `--out` | `-` | Output file, or `-` for stdout. |
| `--state` | `open` | `open`, `resolved`, `suppressed` or `all`. |
| `--severity` | all | Only findings at this severity. |
| `--version` | `0.3.0` | Version recorded in `tool.driver.version`. |

The script exits `0` on success and `2` on a usage error or a missing
database. It never writes the database.

## What the log contains

One run, `automationDetails.id` set to `photophore/findings`, and one result
per finding. Each result carries the rule id, a level, the title and fix,
a stable fingerprint from the finding key, and the finding properties:
target, severity, state, fix, first seen, last seen and evidence event ids.

Rules are listed in first-use order. Only the rules a run actually uses are
included. Each rule carries a `defaultConfiguration.level` and a help link to
this page.

## Level mapping

| Finding severity | SARIF level |
|---|---|
| critical | error |
| high | error |
| medium | warning |
| low | note |
| info | note |

## Rules

| Rule id | Finding kind and code |
|---|---|
| `PH-EXPOSED-NOAUTH` | `ai.exposure` no-auth, or `scan.diff` no-auth |
| `PH-MCP-NOAUTH` | `ai.exposure` mcp-no-auth |
| `PH-AI-FLAG` | `ai.exposure` with a `flag:` code |
| `PH-AUTH-LOST` | `scan.diff` auth-lost |
| `PH-MCP-TOOLS-CHANGED` | `scan.diff` mcp-tools-changed |
| `PH-MODEL-DIGEST-CHANGED` | `scan.diff` model-digest-changed |
| `PH-PORT-OPEN` | `scan.diff` port-open |
| `PH-VULN-MATCH` | `vuln.match` |
| `PH-DECOY-HIT` | `pot.hit` |
| `PH-HOST-EXPOSURE` | `host.exposure` |
| `PH-EXT-FINDING` | `ext` |
| `PH-FINDING` | any pair with no dedicated rule |

The findings table stores a hashed key, not the code. The exporter rebuilds
the key for the codes the derivation rules use to recover the code. An
unlabelled `ai.exposure` finding falls to `PH-AI-FLAG`; any other pair with no
rule falls to `PH-FINDING`.
