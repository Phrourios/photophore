# AI integrity design: Phase 1 and Phase 2

Status: design only, 2026-12-15. Phase 1 is AI asset and execution inventory.
Phase 2 is model integrity and provenance. No Phase 1 or Phase 2 code is
built today. The endpoint agents stay design only until the Phase 0 gates
close (decision 2026-12-15); the host sensor and the hub carry Phase 1 and
Phase 2 first.

## Rules

- The hub keeps its internal event schema and exports OCSF and OpenTelemetry
  GenAI (decision 2026-12-15). Add-ons use the same names where they fit.
- Never collect prompts, outputs, tool arguments, tool results, file
  contents or template text by default on any tier (decision 5,
  2026-12-15). Hashes and metadata only.
- Integrity, provenance and behavioral safety are separate properties. A
  matching hash proves integrity of the bytes, not provenance and not safety.
  A valid signature proves who signed, not that the model is safe.
- Observe and alert by default; never block a call (decision 4, 2026-12-15).
- The core hub accepts add-on event kinds only after an admin enrols an
  add-on (decision 2026-12-15). Host sensor events are core and need no
  add-on enrolment.

## Current facts checked 2026-12-15

Checked with `web_search` on 2026-12-15. Anything not confirmed is marked
unverified.

| Standard or tool | State | Source and date |
|---|---|---|
| OpenSSF Model Signing | Python package `model-signing`, PyPI lists 1.1.1 (10 October 2025), Python 3.9 or newer, supports Sigstore; v1.0 stable release exists | PyPI `model-signing`; OpenSSF Model Signing Guide checked 27 October 2026 (found 2026-12-15). A newer release after October 2026 is unverified |
| CycloneDX ML-BOM | Included in CycloneDX 1.5 and higher; `type: machine-learning-model` components; model and dataset transparency | cyclonedx.org/capabilities/mlbom; CycloneDX v1.5 release note (found 2026-12-15). Exact latest CycloneDX version is unverified |
| OpenTelemetry GenAI conventions | Moved to `open-telemetry/semantic-conventions-genai`, covering spans, metrics and events for GenAI clients, MCP and providers; status Development as of December 2026 | OpenTelemetry GenAI repository and semconv move notice; agnost.ai status page dated December 2026 (found 2026-12-15). Attribute names can change |
| OCSF | Schema 1.10.0 released 20 November 2026; 1.9.0 on 3 August 2026; 1.10.0 added `ai_capability` to the `ai_operation` profile | ocsf/ocsf-schema releases; securitydataworks.com version note 24 November 2026 (found 2026-12-15) |
| Existing Photophore pieces | Host sensor hashes agent instruction and config files, never contents (`sensors/host/photophore_host/agentcfg.py`); scanner reads model names and digests and raises `model-digest-changed` (`sensors/scanner/photophore_scanner/state.py:179`, `checks.py`) | This checkout, 2026-12-15 |

## Phase 1: AI asset and execution inventory

Exit criterion: reconstruct a seeded workflow from model selection to tool
call, authorization and network activity.

### Event kinds

All events use the hub's internal schema (`v`, `sensor_id`, `event_id`,
`ts`, `kind`, `severity`, `target`, `summary`, `data`). Each maps to OTel
GenAI span attributes and an OCSF class at export.

| Kind | Emitted by | Fields in `data` | OTel GenAI span and attributes | OCSF export |
|---|---|---|---|---|
| `agent.session` | Host sensor first (process and config watch), later desktop agent | agent id, parent agent id (or empty), session id, app name, app version, os user id hash, start and end time, model id, model digest, MCP server list hash | Span `invoke_agent`: `gen_ai.operation.name=invoke_agent`, `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.conversation.id`, `gen_ai.request.model`, `gen_ai.response.model` | API Activity (6003) with the `ai_operation` profile, or Detection Finding (2004) when a rule fires |
| `agent.tool_call` | Optional MCP proxy or client hook first (metadata at the JSON-RPC layer), desktop agent later | agent id, parent agent id, session id, tool server, tool name, schema hash, call id, authorization result (allowed, denied, unknown), execution result (ok, error, timeout), duration ms, model id, process identity (pid, binary path hash, uid hash), network identity (domain, port, protocol, bytes) when the call opened a connection | Span `execute_tool {tool.name}`: `gen_ai.operation.name=execute_tool`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.type`, `gen_ai.tool.description` as hash only, `gen_ai.agent.id`, `gen_ai.conversation.id`, `gen_ai.request.model`; custom `photophore.authorization.result`, `photophore.execution.result`, `photophore.network.domain` | API Activity (6003) with the `ai_operation` profile; `ai_capability` = tool (added in OCSF 1.10.0) |
| `agent.mcp_server` | Host sensor (config file hash) and MCP proxy | server name, transport (stdio, http), definition hash, tools list hash, approved state, changed field count | Custom `photophore.mcp.*`; no stable core GenAI MCP attribute set yet (status Development) | Detection Finding (2004) on drift |
| `host.inventory` (existing) | Host sensor | listening sockets, AI processes, secret variable names (never values), agent config hashes | None; OCSF Process Activity (1007) for process rows | Process Activity (1007) |

The MCP proxy is optional. It sits between the client and the MCP server,
logs `initialize` and `tools/call` metadata, and forwards bytes unchanged.
It never edits arguments or results and never blocks. Without a proxy, the
host sensor still reports sessions, config hashes and process identity; tool
call counts stay `not_checked`.

### What is never collected by default

Prompts, model outputs, tool arguments, tool results, file contents,
instruction file contents (hash only today), MCP tool descriptions (hash
only), credentials and tokens, full user names (hashed with a per-site key).

## Phase 2: model integrity and provenance

Exit criterion: a changed artifact, a changed chat template, an unapproved
adapter and an altered quant each raise a distinct finding.

### `model.artifact` event

Emitted by the host sensor first, walking configured model directories and
the model store of local AI services. The desktop agent can emit the same
kind later.

Fields in `data`:

- Identity: format (`gguf`, `safetensors`, `onnx`, `diffusers` directory),
  path, size bytes, sha256 of the main file (streamed), mtime, download time
  if known, source (for example `hf:org/repo@revision`), family, revision,
  licence string as found in metadata.
- GGUF metadata, read from the header only with caps: magic `GGUF`, format
  version, tensor count, metadata key count, `general.architecture`,
  `general.name`, `general.file_type` and quant type (for example
  `Q4_K_M`), parameter count, chat template SHA-256 (never the template
  text), tokenizer metadata SHA-256, config SHA-256.
- Safetensors metadata, read from the header only: header length cap, JSON
  header parse, tensor count, dtype set, total tensor bytes, `__metadata__`
  keys, quant type when declared, chat template SHA-256 from
  `tokenizer_config.json` and config SHA-256 from `config.json`.
- Adapters and merges: adapter files present, adapter base model hash,
  merge flag, LoRA rank when declared.
- Approval state: approved sha256, approved template hash, approved adapters
  list, approver, time.
- Provenance: whether an OpenSSF model-signing (Sigstore) bundle was found,
  the signer identity, verification result (`verified`, `invalid`,
  `unsigned`), using the `model-signing` Python package.

Parser rules: read the header with strict bounds, never load tensor data
into memory, never unpickle, never execute model code. A malformed file is a
finding, not a crash.

### Findings from Phase 2

Each is a distinct finding kind or code under `model.artifact`:

| Finding | Trigger | Severity |
|---|---|---|
| `model.changed` | sha256 differs from the approved digest | high |
| `model.replaced` | same path or model name, different digest and different family or revision metadata | high |
| `model.template-changed` | chat template SHA-256 differs from approved | high |
| `model.config-changed` | `config.json` SHA-256 differs from approved | medium |
| `model.adapter-unapproved` | adapter file or merge not in the approved list | high |
| `model.deployed-mismatch` | approved digest differs from the digest the live AI service reports (scanner `model_digest`) | high |
| `model.quant-changed` | quant type or tensor count differs from approved | medium |
| `model.static-suspicious` | Fickling, YARA-X or parser check hit | high |
| `model.unsigned` | no valid signature bundle (provenance, not integrity) | low |
| `model.signer-mismatch` | signature valid but signer is not in the approved signers list | medium |

Behavioral safety is not part of these. A model can be signed, unchanged
and still unsafe; the hub says so in each finding's `coverage` and does not
label a hash match as safe.

### Approval flow

Reuse the MCP baseline pattern (`photophore_scanner mcp-approve` pins the
tool set read in the last snapshot):

1. The host sensor reports the model artifact; the hub stores it as
   `model.artifact` with severity `info` while unapproved.
2. In learning mode it is part of the baseline review like any finding.
   In production an unapproved model path or changed digest opens a finding.
3. An admin approves the artifact (digest, template hash, config hash,
   adapters) from the model page, or re-approves after a change. Each
   approval writes an audit row and a signed baseline entry.
4. A change after approval opens a distinct finding; suppressing one code
   does not suppress another.

State lives in a new `model_approvals` table (migration), keyed by site,
host, path and model id, holding hashes only. An unapprove removes the
approval.

### ML-BOM export

Export CycloneDX 1.5 or higher JSON from the hub and from the host sensor
CLI: `bomFormat: CycloneDX`, `specVersion: "1.5"`, components of type
`machine-learning-model` with name, version, SHA-256 hashes,
`modelCard.modelParameters` (architecture, quantization), external
references (source), licenses, and `properties` for the Photophore path,
approval state and signature verification result. One component per model
artifact and one per adapter. The export carries the snapshot time and the
hub version. A file with no hash appears with an empty hash list and a
property saying so, never a made-up hash.

Static checks in Phase 2: Fickling on pickle-based model files, YARA-X
rules on model and tokenizer files, bounded parser checks on GGUF and
safetensors headers, and a sandbox run only when the operator turns it on
(disabled by default). Quantization comparison compares approved and deployed
quant type, tensor count and size; a quality comparison is out of scope for
this phase.

## Ticket list and exit tests

### Phase 1

1. Host sensor: emit `agent.session` and process identity for known AI
   tools. Exit test: a seeded process start yields one event with agent id,
   session id, model id and no prompt or output text.
2. MCP proxy: `agent.tool_call` metadata. Exit test: a seeded call yields
   tool name, schema hash, call id, authorization result and execution
   result, and the payload never contains arguments or results.
3. Hub: accept the new kinds from the host sensor and an enrolled add-on
   only. Exit test: a hub with no add-on enrolled refuses `agent.tool_call`.
4. Hub: workflow reconstruction view. Exit test: from seeded events the view
   shows the chain model selection, session, tool call, authorization
   result and network destination for one workflow.
5. Export: OTel GenAI spans and OCSF 6003/2004. Exit test: an exported span
   carries the mapped `gen_ai.*` names and validates against the GenAI
   convention file pinned at build time.
6. Findings: tool drift after approval (existing MCP rule extended to
   `agent.tool_call`). Exit test: a new tool name after approval opens one
   finding and a repeat does not duplicate it.

### Phase 2

7. Host sensor: bounded GGUF header reader. Exit test: a seeded GGUF returns
   quant type, tensor count, template hash, size and sha256; a file with an
   absurd header length fails as a finding, not a crash.
8. Host sensor: bounded safetensors header reader. Exit test: tensor count,
   dtype set and metadata keys; no tensor bytes read.
9. `model.artifact` event and `model_approvals` table. Exit test: approve a
   seeded model, change one byte, and one `model.changed` finding opens.
10. Distinct findings. Exit test: four seeded cases (changed artifact,
    changed template, unapproved adapter, altered quant) produce four
    distinct finding codes, and suppressing one leaves the other three.
11. Deployed mismatch. Exit test: scanner digest and host artifact digest
    differ, and one `model.deployed-mismatch` finding opens.
12. Signature verification. Exit test: a seeded Sigstore bundle verifies
    offline with the `model-signing` package; a tampered bundle is
    `model.unsigned` or `model.signer-mismatch`, never `verified`.
13. ML-BOM export. Exit test: the export parses as CycloneDX 1.5, has one
    component per seeded model, and carries the SHA-256 and snapshot time.
14. Static checks. Exit test: a seeded pickle payload triggers Fickling and
    one `model.static-suspicious` finding; no model code runs.

## Dated addition, 2026-12-16: local model service origin

[Local AI activity origin](local-ai-activity.md) defines a separate,
optional model-host sensor for the origin of local model API calls, loads
and swaps (`ai.request`, `ai.model_event`, `ai.request.rollup`). It
complements the Phase 1 `agent.session`, `agent.tool_call` and
`agent.mcp_server` kinds. This design says which process, remote source,
agent claim or schedule called a model and what lifecycle change it
caused. The Phase 1 workflow view joins both streams through `session_id`,
`call_id`, `correlation.id` and `origin.key`. No code is built.

## Dated addition, 2026-12-28: bounded model header readers (tickets 7 and 8)

Tickets 7 and 8 of Phase 2 are built in
`sensors/host/photophore_host/modelheaders.py`. The module uses only the
standard library and reads headers with strict bounds. It adds no hub event
kind, no settings key and no `model_approvals` table; those stay in ticket 9.

- GGUF: `read_gguf(path)` checks magic `GGUF` and format version 2 or 3. It
  returns the format version, tensor count, metadata key count,
  `general.architecture`, `general.name`, `general.file_type`, quant type from
  the llama.cpp file type table (for example `Q4_K_M`), `general.parameter_count`
  when present, chat template SHA-256, tokenizer metadata SHA-256, config
  SHA-256, file size and a streamed whole-file SHA-256. The chat template
  bytes are hashed in chunks and the template text is never stored or returned.
  Tensor info entries are parsed with bounds so a truncated header fails;
  tensor data is never read. Caps are 32 MiB of header, 4096 metadata keys,
  1024 bytes per key or tensor name, 4 MiB per string, 1,000,000 array items,
  array depth 4, 100,000 tensors and tensor rank 8. The tokenizer hash covers
  `tokenizer.*` entries except `tokenizer.chat_template`; the config hash
  covers the other entries. Each entry is framed with key length, key bytes,
  value type and value bytes.
- Safetensors: `read_safetensors(path)` reads the 8-byte little-endian header
  length and the JSON header bytes only. The header cap is 16 MiB. It checks
  the JSON object strictly, rejects duplicate keys and non-finite JSON
  constants, and validates tensor dtype, shape and data offsets against the
  file size and each other. It returns tensor count, sorted unique dtype set,
  total tensor bytes, sorted `__metadata__` keys, a short declared quant type,
  and optional chat template and config hashes from sibling
  `tokenizer_config.json` and `config.json`. Tensor bytes are never read.
- Both readers return a dataclass with an `error` field. A malformed, absurd
  or truncated file sets a clear error string and does not raise. The
  streamed helper `stream_sha256(path)` returns size and digest in bounded
  chunks. `template_sha256(value)` hashes a string as UTF-8 or a template list
  as compact sorted JSON.
- Tests are in `tests/test_model_headers.py` with synthetic files in
  `tmp_path`. They cover a valid GGUF and safetensors file, the template text
  never appearing in the result, only header bytes being read for
  safetensors, and clean errors for bad magic, absurd lengths or counts, bad
  JSON, truncated headers and malformed tensor entries.

Remaining Phase 2 work: ticket 9 `model.artifact` event and the
`model_approvals` table, ticket 10 distinct findings, ticket 11 deployed
mismatch, ticket 12 signature verification with `model-signing`, ticket 13
ML-BOM export, and ticket 14 static checks. Model directory walking, adapter
and merge fields, provenance state and hub storage are not built. No host
sensor CLI inspection command is added; the module functions are the
interface for the ticket 9 collector.


## Dated addition, 2026-12-29: tickets 9 and 10 built

Tickets 9 and 10 are built. The operator lifted the event-kind freeze for
`model.artifact` on 2026-12-29.

- Host sensor: `sensors/host/photophore_host/modelwatch.py` walks the
  directories in the `model_dirs` setting, with `model_watch`, `model_watch_max`
  and `model_max_bytes` bounds. It reads GGUF and safetensors headers with
  `modelheaders.py`, hashes the whole file in bounded chunks, and reports
  drifters, ONNX files and directories with `model_index.json` as
  `model.artifact` events. Template text, tensor bytes, prompts and file
  contents never leave the sensor. Unchanged files reuse a stored digest and
  send once a day.
- Hub validation: `model.artifact` is a core host sensor kind. Content-bearing
  keys, non-finite numbers, oversized strings and malformed hashes are refused.
- Storage and approval: migration 10 adds `model_approvals` with hashes and
  short metadata only. The Models page at `/models` lists current artifacts
  and lets an admin approve or unapprove the current hashes. The baseline row
  is signed with an HMAC derived from the hub server secret, verified on every
  read, and every change writes a `model.approved` or `model.unapproved` audit
  row.
- Findings: `model.changed`, `model.template-changed`, `model.config-changed`,
  `model.quant-changed` and `model.adapter-unapproved` under kind
  `model.artifact`. A specific change opens its specific code without a
  duplicate generic `model.changed`. Suppressing one code leaves the others.
  Re-approving the current artifact closes its findings. In learning mode an
  unapproved artifact opens no finding; in production it opens `model.changed`.
- Tests: `tests/test_model_watch.py`, `tests/test_model_integrity.py` and the
  existing header tests. Four seeded changes (file, template, adapter, quant)
  open four distinct codes; suppressing one leaves the other three.

Still open in Phase 2: ticket 11 deployed mismatch, ticket 12 signature
verification, ticket 13 ML-BOM export and ticket 14 static checks.
