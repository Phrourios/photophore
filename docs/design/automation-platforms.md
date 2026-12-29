# Automation platforms: n8n and container mounts

Status: design note, 2026-12-29. This covers the rest of step 3 in
[AI automations](ai-automations.md). No code, event kind or setting is added
by this note.

## Goal

The host sensor already reads Linux schedules and running container config.
It does not read jobs defined inside an automation platform, or scripts that
a container runs from a mounted file. This note defines the next two reads:

1. n8n workflows, from a mounted n8n data directory or a loopback local API.
2. Entrypoint scripts in host bind mounts that the sensor can read.

Both keep the existing rule: store signs and schedule facts, never bodies,
parameters, credentials or prompts.

## n8n workflows

### Where it reads

The host sensor has two read modes. The mounted data directory is first
because it needs no network and no API key.

- **Mounted data directory.** A running container inspected over the Docker
  unix socket lists its bind mounts. A mount whose destination is
  `/home/node/.n8n`, or a path in the new setting `n8n_data_paths`, gives a
  candidate data directory on the host. The sensor reads
  `database.sqlite` there, or an SQLite path named in the setting. The file is
  opened with SQLite `mode=ro` and `PRAGMA query_only=ON`. It never creates a
  journal, WAL or temporary table in that directory.
- **Local API.** Optionally, when `n8n_api_url` is a loopback HTTP address and
  a read-only key is supplied in `n8n_api_key_file`, the sensor calls
  `GET /api/v1/workflows?limit=...`. The key is read from the file at use time
  and never stored, logged, put in an event or sent to the hub. Redirects are
  refused. The URL getter is a separate function so tests use a fake client.
  This mode is off unless configured. It parses the same fields as the SQLite
  read and drops the response body before returning.

An external PostgreSQL or MySQL n8n database is not read. A missing,
unreadable, busy or non-SQLite database records a gap, not a clean result.

### SQLite projection

Only `workflow_entity` is selected, and only the columns needed to build the
projection: workflow id, active flag, `nodes` JSON, `connections` and
`settings`. The following tables are never opened:
`credentials_entity`, `execution_entity`, `execution_data`, `user`,
`settings`, binary data and shared workflow tables. Credentials, prompts,
workflow names, node names, parameter values, node code and execution output
never leave the parser.

The projection keeps:

- `workflow_id` when it matches `[A-Za-z0-9_-]{1,64}`, otherwise a short hash
  of it. A display label is `workflow <id or hash>`, never the workflow name.
- `active`: whether the workflow can run.
- `schedule_facts`: cron expressions and interval values from schedule
  trigger nodes, capped at 120 characters each, with an IANA timezone when
  present. A value that does not match the accepted cron or interval grammar
  is dropped and named in `unread`.
- `trigger`: `schedule`, `webhook`, `event` or `manual`, from known trigger
  node types. A webhook path or token is never stored.
- `signs`: the existing sign names from `aisigns.py` when a node type, code
  node or sanitized URL host points at an agent, a model provider or a local
  model endpoint. For Code and Execute Command nodes the code is scanned in
  memory and only the sign, source label and line are kept. A URL keeps
  scheme, host and whether its path matches a model path. User information,
  query strings, fragment and path parameters are dropped.

The parser bounds the SQLite file size, row count, per-row JSON bytes, JSON
depth, node count, string length, sign count and cron length. A malformed
workflow row is skipped and recorded in `unread`; the pass keeps the other
rows. A schema mismatch records a gap and reads no workflow.

### Record shape and page

An n8n workflow uses the existing `host.automation` event kind. No new event
kind is needed.

- `trigger`: `n8n`
- `name`: `workflow <id or hash>`
- `source`: `n8n:<container name or host path>`
- `schedule`: the schedule facts joined as on host jobs
- `enabled`: the workflow active flag
- `signs`, `ai_use`, `routes`: the existing sign result
- `signs[].source`: `n8n:<node type or hash>` and line in inline code, never
  a node name or parameter
- `workflow_id`: the safe id or short hash
- `platform`: `n8n`

The target uses the existing target rule, `n8n/<name>/<id prefix>`. An
active workflow with an agent or model sign and a schedule or webhook trigger
opens the existing `ai-automation` finding. An inactive workflow is listed
and opens no active-job finding. A removed workflow closes its finding on a
complete pass, as host jobs do. A failed read does not close anything.

## Entrypoint scripts in readable container mounts

After n8n, the sensor reads scripts that a container entrypoint, command or
mounted crontab or unit names in a host bind mount.

1. From the Docker inspect record, keep only bind mounts with a host `Source`
   and container `Destination`.
2. Resolve the host path under configured allowed roots. Reject a symlink
   escape, a path outside the roots, a device, a socket or a file larger than
   the per-file cap.
3. Follow only paths named by the container entrypoint, command, or a
   mounted schedule file. Do not walk a whole mounted directory. Scan the
   existing line reader with `aisigns` and hold at most 40 files and 2 MiB per
   file per container.
4. Store the container path, host path, line, sign and file hash. Never store
   script text, arguments, environment values or secrets. The read uses the
   sensor's own privileges; it does not enter the container image or run a
   process.

A path that is not in a bind mount, is outside the allowed roots, is in the
image only, or is unreadable puts `files in container` on the gaps list. It
never reads as clean.

## Limits and gaps

- Only n8n SQLite data directories and loopback API responses are read.
  PostgreSQL and MySQL stores, queue mode workers and remote n8n instances
  are not read.
- n8n node types and SQLite columns vary by version. The implementation must
  be proven against a fixture and one real local n8n install before claiming
  support; an unknown version is a gap.
- Only entrypoint and command files in allowed host bind mounts are read.
  Files in image layers, generated files, compiled binaries and mounts
  outside the allowed roots stay unread.
- Hosts without a readable Docker socket stay on the containers gaps list.
- No workflow is executed, no n8n API write is made, and no credential value
  is read.

## First slice and exit tests

1. An offline SQLite fixture with an active scheduled workflow that uses an
   OpenAI model node yields one `host.automation` record with schedule,
   active state, signs and no workflow body, name, node name, parameter,
   credential or API key.
2. A webhook trigger keeps the trigger type and drops its path and token. A
   Code node with a model call yields a sign and line with no code text.
3. A fixture with a credential row, an execution row and a prompt in a
   workflow name produces no bytes from those fields in an event, log or
   page.
4. A malformed or oversized row is skipped and named in `unread`; an
   unreadable or non-SQLite database creates a gap and closes no finding.
5. A fake container with a readable bind mount script yields signs and line
   numbers with no script text. A path outside the allowed root or in the
   image only is a gap. Image internals stay out.
6. The Automations page shows the n8n group and the gaps list, and an
   existing host job finding is unchanged.
