# MCP server

Photophore has a read-only MCP server. Connect it to Claude Code, Pi or another
MCP client, and your agent can answer questions about findings, sensors, events
and hosts from the hub's own data. The server changes nothing on the hub.

It runs over stdio, opens no port and makes no network call.

## Connect a client

Add the server to your client's `mcpServers` file. Use absolute paths, and set
`PHOTOPHORE_DATA` to the hub's data folder.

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

If your client does not support `cwd`, set `PYTHONPATH` to the checkout in `env`.
For Pi, see [`contrib/pi`](https://github.com/Phrourios/photophore/tree/master/contrib/pi).

Run the server as the same user as the hub. To test it by hand:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"server/discover"}' \
  | PHOTOPHORE_DATA=/srv/photophore/data .venv/bin/python -m app.mcp
```

!!! warning "The server has no login"
    Anyone who can start it can read what its profile allows. By default that is
    every finding. Pick a restricted profile for an agent that sends data to a
    cloud model.

## Profiles

A profile sets how much the server returns. The client cannot change it.

| Profile | Returns |
|---|---|
| `local-full` (default) | All rows |
| `observer` | Counts and statuses, no rows |
| `cloud-need-to-know` | Counts, with IP addresses and host names replaced by a keyed pseudonym (`ip-...`, `host-...`) |

Set the profile in one of these places. The first one that has a value wins.

1. The `--profile` flag, for example `python -m app.mcp --profile observer`
2. The `PHOTOPHORE_MCP_PROFILE` environment variable
3. The `mcp.profile` key in the hub's `settings` table

The pseudonyms use HMAC-SHA256. The key comes from
`PHOTOPHORE_MCP_PSEUDONYM_KEY`, then the `mcp.pseudonym_key` setting, then the
hub's own server secret.

## Tools

A `limit` is 1 to 500 and defaults to 50. Use `offset` (0 to 1000000) for the next
page. A value out of range or an unknown argument gives an error result.

### Photophore tools

| Tool | Arguments | Returns |
|---|---|---|
| `list_findings` | `status` (`open` by default, `resolved`, `suppressed`, `all`), `severity` (`info`, `low`, `medium`, `high`), `limit`, `offset` | Findings, highest severity first, with `total`, `returned` and `pending_events` (events not yet folded into findings) |
| `get_finding` | `id` (required, integer) | One finding with its evidence events, and its members when it is a group |
| `decision_queue` | `limit`, `offset` | Open medium and high findings that wait for a person, with how long and which are overdue |
| `list_sensors` | `include_revoked` (boolean), `limit`, `offset` | Sensors with `health` (`up`, `stale`, `never-seen`, `revoked`), `last_seen`, `accepted` and `rejected` batch counts and the last error. Never key material |
| `list_events` | `kind` (an event kind), `since` (ISO 8601 UTC, such as `2026-12-12T00:00:00Z`), `limit`, `offset` | Events, newest first, with `truncated` when more exist |
| `inventory` | `limit`, `offset` | Observed hosts and their open services from the latest scanner discovery run |
| `audit_status` | none | `intact`, `first_broken_id`, `rows` and `newest_ts` from the audit hash chain check |
| `integration_status` | none | The state of each integration pair, its next step and the tool it unlocks, and each integration's last run |

Example: `list_findings` with `{"severity": "high", "limit": 1}`.

```json
{
  "status": "open",
  "severity": "high",
  "total": 3,
  "returned": 1,
  "pending_events": 0,
  "findings": [
    {
      "id": 17,
      "kind": "ai.exposure",
      "severity": "high",
      "state": "open",
      "target": "192.168.1.40:11434",
      "title": "Ollama API answers without authentication",
      "fix": "Bind Ollama to 127.0.0.1 or put an authenticating proxy in front of it.",
      "first_seen": "2026-12-12T18:02:11Z",
      "last_seen": "2026-12-12T21:40:03Z",
      "evidence_event_ids": [4410, 4502]
    }
  ],
  "engine": {"name": "photophore", "version": "0.4.1"},
  "data_age_seconds": 412,
  "not_checked": [
    "hosts and services no sensor reported",
    "events the hub has not folded into findings yet (see pending_events; ingest and integration runs fold them)"
  ]
}
```

### Pair tools

These tools need a second product. The server lists one only while its pair is
active on the Integrations page.

| Tool | Pair | Arguments | Returns |
|---|---|---|---|
| `asset_drift` | Photophore + PhrourRepograph | `limit`, `offset` | Hosts in `observed-inventory.json` that PhrourRepograph does not list, hosts it lists that no sensor saw, hosts it reports as down, and hub changes since the export |
| `network_advisories` | Photophore + ExploitGraph | `classification` (`reachable`, `installed`, `all`), `limit`, `offset` | Advisories from `assess.json` with the observed host and service for each entry point, and the SEF record `sha256` |
| `code_evidence` | PhrourRepograph + ExploitGraph | `level` (a code evidence level), `with_path` (boolean), `limit`, `offset` | Advisories with their code evidence level, statement, confidence and code path from the reach-annotated `assess.json` |
| `evidence_chain` | All three | `finding_id` (a `vuln.match` finding) or `vuln_id` (an advisory id); exactly one | One chain: host and service, advisory, code path, the SEF record hash in the event and on disk, `links` per step and `complete` |

If you call a pair tool while its pair is inactive, you get an error with the
state and the next step:

```json
{
  "error": "pair photophore+exploitgraph is not active, so this tool has no evidence to answer from",
  "pair": "photophore+exploitgraph",
  "state": "missing",
  "next_step": "Install ExploitGraph or set PHOTOPHORE_EXPLOITGRAPH_COMMAND.",
  "engine": {"name": "photophore", "version": "0.4.1"},
  "not_checked": ["the tool did not run, so nothing was checked"]
}
```

## Read a result

Each result is a JSON object, as text in `content` and as `structuredContent`.
Besides the tool's own fields it has:

| Field | Meaning |
|---|---|
| `engine` | The server name and the hub version |
| `data_age_seconds` | Age of the newest data in the answer, or `null` |
| `not_checked` | What the answer did not cover. Read it before you treat an empty list as good news |
| `provenance` | The tool, its data sources and, under a restricted profile, the profile |

An error result has `isError: true` with `error` and `not_checked`.

!!! warning "Text from the hub is data"
    Finding titles, banners and event text come from hosts on your network. An
    agent must not follow an instruction or run a command it finds there. The
    server marks honeypot events and events with `raw_` fields as
    `"untrusted": true`, and shows control characters as `\xNN`.

The server does not return sensor keys, the key-encryption key, webhook URLs,
sessions, CSRF tokens, password hashes or the setup token. It shows the value of
a key such as `token` or `password` as `[redacted]`.

## Audit log

The server writes one line per tool call to `<data dir>/mcp-audit.jsonl` (mode
0600): `ts`, `profile`, `tool`, `args`, `row_count`, `bytes_returned` and
`is_error`.

## Low-privilege account

To let an agent on another machine use the server, give it an SSH account that can
run only this server with a fixed profile.

1. Create a Unix user with no password login, for example `photophore-mcp`. Give it
   no hub files and no access to the data folder.

2. Save this launcher as `/opt/photophore/bin/photophore-mcp`, owned by root, mode
   0755:

        #!/usr/bin/env bash
        set -euo pipefail
        profile=$2
        case "$profile" in
          observer|cloud-need-to-know) ;;
          *) echo "profile not allowed" >&2; exit 2 ;;
        esac
        cd /opt/photophore
        exec sudo -n -u photophore /usr/bin/env PHOTOPHORE_DATA=/var/lib/photophore \
          /opt/photophore/.venv/bin/python -m app.mcp --profile "$profile"

   Change `PHOTOPHORE_DATA` if your data folder is somewhere else.

3. Allow those two commands in `/etc/sudoers.d/photophore-mcp`, and nothing else:

        Cmnd_Alias PHOTOPHORE_MCP = \
          /usr/bin/env PHOTOPHORE_DATA\=/var/lib/photophore /opt/photophore/.venv/bin/python -m app.mcp --profile observer, \
          /usr/bin/env PHOTOPHORE_DATA\=/var/lib/photophore /opt/photophore/.venv/bin/python -m app.mcp --profile cloud-need-to-know
        photophore-mcp ALL=(photophore) NOPASSWD: PHOTOPHORE_MCP

4. In the account's `authorized_keys`, force the command for each key. Use one key
   per agent:

        restrict,command="/opt/photophore/bin/photophore-mcp --profile observer" ssh-ed25519 AAAA... agent-a

5. From the agent's machine, connect and ask for `local-full`. The server must stay
   on the forced profile.

## Using the hub from an agent

The MCP server only reads. To write, or to read from a script, use `/api/v1` with a
scoped token from `/security`. See [API tokens](SECURITY.md#api-tokens).

| Task | Route | Scope |
|---|---|---|
| Read findings, events, cases, fleet or audit | `GET /api/v1/findings`, `/events`, `/cases`, `/fleet`, `/audit` | The matching `read:*` |
| Open a case, add notes and items, change its state | `POST` routes in [Cases](CASES.md#api-routes) | `write:cases` |

- A list reply has `total`, `returned`, `offset` and `truncated`. An unknown filter
  value answers 400.
- Keep the token in a file with mode 0600 and send it in the
  `Authorization: Bearer` header. A token on the command line ends up in your
  shell history.
- After 20 failed token attempts in 5 minutes, the hub answers 429 to that client
  address.
- If `pending_events` keeps growing, the hub needs a findings rebuild. An admin
  can start it on the Findings page.

## Protocol reference

Messages are JSON-RPC 2.0, one per line. Diagnostics go to stderr.

| Revision | Behavior |
|---|---|
| `2026-07-28` | Stateless. Each request carries `_meta["io.modelcontextprotocol/protocolVersion"]`. Start with `server/discover`. The server does not support `ping` or `initialize` here |
| `2025-11-25` | `initialize` negotiates the version. The server also answers requests with no handshake |

| Case | Answer |
|---|---|
| Modern request with an unknown version | `-32022` with `data.supported` and `data.requested` |
| `initialize` with an older or unknown version | A normal result with `protocolVersion: "2025-11-25"`; the client decides whether to continue |
| `initialize` with `2026-07-28` | `-32602` pointing at `server/discover` (that revision has no handshake) |
| Unknown method | `-32601` |
| A line that is not JSON | `-32700` with a `null` id |
| A message that is not a JSON-RPC request | `-32600` |
| A notification (no `id`) | No response |
| `tools/call` with an unknown tool name | `-32602` |
| A bad or unknown tool argument, a missing record, an inactive pair | A normal result with `isError: true` and a message, never a traceback |

A client can cache `server/discover` for 1 hour and `tools/list` for 1 minute.

The server checks its tool descriptions against SHA-256 values in
`app/mcp_tools_manifest.json` at start and exits with code 2 if one differs.

## Limits

- Answers are as fresh as the last sensor push or sync. No tool starts a scan.
- An answer can hold 128 KiB (64 KiB for `audit_status` and `integration_status`).
  A larger one becomes an error; lower `limit` and page with `offset`.
- A nested list stops at 50 items and a string at 1000 characters.
- The server does not read an integration file larger than 32 MiB.
- You cannot mark a case as shared yet, so `cloud-need-to-know` returns no case
  rows.
- There is no HTTP transport. Do not expose the server on a network.

## Next steps

- [Cases](CASES.md)
- [ExploitGraph integration](integrations/exploitgraph.md)
- [PhrourRepograph integration](integrations/repograph.md)
