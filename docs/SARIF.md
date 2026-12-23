# SARIF export

Export Photophore findings as SARIF 2.1.0 to show them in a code-scanning
dashboard, a CI job or another tool that reads the format. The export is a copy;
the hub keeps the finding states.

## Run it

Print the open findings from the default database:

```sh
python3 scripts/export_sarif.py
```

Write a file with findings in every state:

```sh
python3 scripts/export_sarif.py --out findings.sarif --state all
```

| Option | Default | Meaning |
|---|---|---|
| `--db` | The hub data folder | Path to the SQLite database. The script opens it read-only |
| `--out` | `-` | Output file, or `-` for stdout |
| `--state` | `open` | `open`, `resolved`, `suppressed` or `all` |
| `--severity` | All | Only findings at this severity |
| `--version` | The hub version | Version recorded in `tool.driver.version` |

The script exits 0 on success. It exits 2 on a usage error, a missing or
unreadable database, or a database from a newer Photophore release.

## What the log contains

The log has one run with `automationDetails.id` set to `photophore/findings`, and
one result per finding. Each result has:

- the rule id, the level, and the title with its fix
- a fingerprint that stays the same between exports
- the target, severity, state, first and last sighting, and evidence event ids

The rule list holds only the rules that the run uses, each with a default level
and a help link.

| Finding severity | SARIF level |
|---|---|
| critical, high | error |
| medium | warning |
| low, info | note |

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
| `PH-FINDING` | Any other finding |

## Limits

- Web exposure findings have no rule of their own. They export as `PH-FINDING`
  with their own title and fix.
- The database stores a hashed key in place of the code. If the exporter cannot
  recover the code of an `ai.exposure` finding, it uses `PH-AI-FLAG`.

## Next steps

- [Read findings over MCP or the API](MCP.md)
- [Web exposure checks](CHECKS-WEB.md)
