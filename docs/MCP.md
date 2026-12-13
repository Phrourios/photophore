# MCP server

Photophore ships a read-only MCP server. An agent or an MCP client asks it
about findings, sensors, events, the observed inventory, the audit chain and
the integration pairs. The server reads the hub database and the files the
hub already writes. It changes nothing.

- Module: `app/mcp.py`. Run it as `python -m app.mcp`.
- Transport: stdio. One JSON-RPC 2.0 message per line in, one per line out.
  Stdout carries JSON-RPC only; diagnostics go to stderr.
- Data: the data dir in `PHOTOPHORE_DATA`, the same variable the hub reads.
  The server opens `photophore.db` with SQLite `mode=ro`. A missing database
  stays missing: the server never creates it.
- Network: none. The server opens no port and makes no outbound call.

## Run it

From a checkout, with the hub's virtual environment:

```sh
PHOTOPHORE_DATA=/srv/photophore/data .venv/bin/python -m app.mcp
```

Run it as the user that owns the data dir, or as a user with read access to
it. Write access is not needed. The process ends at the end of stdin.

A quick check by hand:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"server/discover"}' \
  | PHOTOPHORE_DATA=/srv/photophore/data .venv/bin/python -m app.mcp
```

## Client configuration

For Claude Desktop, Claude Code, pi and other clients that read an
`mcpServers` file:

```json
{
  "mcpServers": {
    "photophore": {
      "command": "/opt/photophore/.venv/bin/python",
      "args": ["-m", "app.mcp"],
      "cwd": "/opt/photophore",
      "env": {
        "PHOTOPHORE_DATA": "/srv/photophore/data"
      }
    }
  }
}
```

Use absolute paths. A client that does not support `cwd` can set
`PYTHONPATH` to the checkout in `env` instead. The server needs no key, no
token and no hub login: file permissions on the data dir are the access
control. Give the client a user that can read the data dir and nothing more.

## Protocol

The server speaks two MCP revisions on the same pipe.

| Revision | How a client uses it |
|---|---|
| `2026-07-28` (modern) | Stateless. Every request carries `_meta["io.modelcontextprotocol/protocolVersion"]`. `server/discover` answers first and lists the supported versions. Results carry `resultType: "complete"`; list results carry `ttlMs` and `cacheScope: "private"`. `ping` and `initialize` are gone. |
| `2025-11-25` (legacy) | `initialize` negotiates the version. Plain requests without `_meta` are also served without a handshake, because every tool is a pure read. |

Errors:

| Case | Answer |
|---|---|
| Modern request with an unknown version | `-32022` with `data.supported` and `data.requested` |
| `initialize` with any version other than `2025-11-25` | `-32602` with `data.supported` |
| Unknown method | `-32601` |
| A line that is not JSON | `-32700` with a `null` id |
| A message that is not a JSON-RPC request | `-32600` |
| A notification (no `id`) | No response |
| A bad tool argument, a missing record, an inactive pair | A normal result with `isError: true` and a message, never a traceback |

## What every tool result carries

Each successful tool result is a JSON object, as text in `content` and as
`structuredContent`. It has these fields next to the tool's own fields:

| Field | Meaning |
|---|---|
| `engine` | `photophore` and the hub version from `app/version.py`, for example `photophore 0.2.0` |
| `data_age_seconds` | Seconds since the newest timestamp the answer used, when the data has one |
| `not_checked` | A list of what this answer did not cover. Read it: an empty list of findings with `not_checked` entries is not a clean bill |

Text that came from a sensor, the honeypot or an attacker (banners, request
paths, user agents) stays data. It is JSON-escaped like every other string
and never interpreted.

## Tools

Every tool has `readOnlyHint: true` and `destructiveHint: false`. Lists
default to 50 items and never return more than 500; ask for more with
`limit` and narrow with the filters.

### Photophore tools

These are always listed.

| Tool | Arguments | Returns |
|---|---|---|
| `list_findings` | `status` (open, acknowledged, resolved), `severity` (critical, high, medium, low, info), `limit` | Findings, newest first |
| `get_finding` | `id` (required) | One finding with its evidence, or `isError` when the id is unknown |
| `list_sensors` | none | Each sensor with its kind, health, `last_seen`, accepted and rejected event counts. Never key material |
| `list_events` | `kind`, `since` (ISO 8601 time), `limit` | Events, newest first, with the payload capped |
| `inventory` | `limit` | Observed hosts and their services from the latest discovery runs |
| `audit_status` | none | The result of the audit hash chain check: entries checked, first broken entry if any |
| `integration_status` | none | The four pair entries the integrations page shows: `id`, `state`, `number`, `unit`, `next_step` |

Example, `list_findings` with `{"severity": "high", "limit": 1}`:

```json
{
  "engine": "photophore 0.2.0",
  "data_age_seconds": 412,
  "count": 1,
  "truncated": true,
  "findings": [
    {
      "id": 17,
      "severity": "high",
      "status": "open",
      "code": "ai.ollama.unauthenticated",
      "title": "Ollama API answers without authentication",
      "host": "192.168.1.40",
      "port": 11434,
      "first_seen": "2026-12-12T18:02:11Z",
      "last_seen": "2026-12-12T21:40:03Z"
    }
  ],
  "not_checked": ["findings from sensors that have not reported since the last scan"]
}
```

Example, `integration_status`:

```json
{
  "engine": "photophore 0.2.0",
  "pairs": [
    {"id": "photophore+repograph", "state": "active", "number": 12,
     "unit": "observed hosts exported", "next_step": ""},
    {"id": "photophore+exploitgraph", "state": "ready", "number": 0,
     "unit": "advisories matched",
     "next_step": "Run the ExploitGraph sync. It writes assess.json and the SEF record."},
    {"id": "repograph+exploitgraph", "state": "missing", "number": 0,
     "unit": "advisories with code evidence",
     "next_step": "Set PHOTOPHORE_EXPLOITGRAPH_REACH_PATH to the file from phrour-repograph reach --json."},
    {"id": "all-three", "state": "ready", "number": 0,
     "unit": "events with the full evidence chain",
     "next_step": "Run the ExploitGraph sync. It writes assess.json and the SEF record."}
  ],
  "not_checked": []
}
```

### Pair tools

A pair tool is listed in `tools/list` only when its pair is `active`, by the
same rule the integrations page uses (`app/integrations/pairs.py`). The
server checks the state again on each call.

| Tool | Pair | Arguments | Returns |
|---|---|---|---|
| `asset_drift` | Photophore + Repograph | `limit` | Hosts in the observed inventory that Repograph does not list, and listed hosts that were not observed, from `observed-inventory.json` and the Repograph store |
| `network_advisories` | Photophore + ExploitGraph | `severity`, `limit` | Advisories matched to observed services, from `assess.json` and the SEF record in the ExploitGraph output folder |
| `code_evidence` | Repograph + ExploitGraph | `limit` | Advisories with their reach class and code path, from the reach-annotated `assess.json` |
| `evidence_chain` | All three | `finding_id` or `advisory` (one is required) | One chain: host, service, advisory, code path and the SEF record `sha256` |

Example, `evidence_chain` with `{"advisory": "GHSA-xxxx-xxxx-xxxx"}`:

```json
{
  "engine": "photophore 0.2.0",
  "data_age_seconds": 3600,
  "chain": {
    "host": "192.168.1.40",
    "service": {"port": 8000, "product": "example-api", "version": "1.4.2"},
    "advisory": {"id": "GHSA-xxxx-xxxx-xxxx", "package": "example-lib", "severity": "high"},
    "code_path": {"code_evidence": "reachable", "path": ["api/routes.py:handle", "lib/parse.py:load"]},
    "record_sha256": "3b1f...e9"
  },
  "not_checked": ["runtime reachability: the code path is static"]
}
```

A direct call to a pair tool whose pair is not active returns `isError: true`
with the pair `state` and its `next_step`. It never returns an empty list
that looks clean.

The server reads only files Photophore already writes or reads. It never
runs Repograph or ExploitGraph and never imports their packages.

## What it never returns

The server leaves these out of every answer, by design and by test
(`tests/test_mcp_tools.py` seeds each value and searches every tool's
output for it):

- sensor keys and key hashes;
- the key-encryption key (KEK) and every wrapped secret;
- webhook and alert URLs;
- session ids, CSRF tokens and other session data;
- password hashes and the first-run setup token.

## Limits

- Lists: default 50 items, maximum 500. A capped list says `truncated: true`.
- Event payloads and remote text fields are cut to a fixed length.
- Read-only: no tool changes a finding, a sensor, a setting or a file.
- No live probe. Answers are as fresh as the last sensor push or sync; check
  `data_age_seconds`.
- The server answers for the data dir it was given. It does not reach other
  hubs or sites.
- Stdio only. There is no HTTP transport; do not expose the server on a
  network.
