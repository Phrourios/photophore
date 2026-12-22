# Local AI activity origin design

Status: design only, 2026-12-16. No code, event kind or sensor is built.
The Phase 0 scope guard keeps new product surfaces frozen until the gates
close. Schema drafts and seeded fixtures can start during the soak.

Related designs: [AI integrity](ai-integrity.md) covers agent sessions, tool
calls and model artifacts. [Endpoint AI activity](endpoint-ai-activity.md)
covers the optional desktop and browser add-ons. This note covers the local
model host: API calls, model loads, model swaps and the origin behind them.

## Problem

A local model host often has one GPU shared by several agents, automations
and people. A request for an idle model can queue, load, unload the active
model or swap it out. The user sees a model appear or an active session
fail, but the runtime log names only the engine or the model. It does not
name the caller.

On 2026-12-16 a check of a one-GPU host found this gap in the current
gateway logs. During an active session, a new engine start was logged and
then waited on the active model's minimum turn. The log had the model, the
engine and the wait. It had no client address, process, agent session,
schedule or request id, so the trigger could not be tied to a source. The
person using the active model had not asked for that load.

Photophore today records exposure and configuration, not activity:

| Question | Current evidence | Gap |
|---|---|---|
| Which model API calls arrived? | Runtime logs stay on the host | The hub receives no request metadata |
| Which process or automation sent a local call? | Host sensor reads listening sockets | Active connection owners and process context are not recorded |
| Which request caused a load or swap? | Runtime log line at best | No link from lifecycle change to request, process or schedule |
| Which model and caller were displaced? | Runtime log at best | No structured previous-model or previous-caller evidence |
| Which scheduled task or agent did it? | None in Photophore | No cgroup, unit, timer, container or agent claim in the event |
| What happens at fleet scale? | No local activity stream | No aggregation, baseline or backpressure plan |

The goal is evidence that answers "what called this, from where, and what did
it displace", with a confidence level and a list of what could not be
checked.

## Goals and non-goals

Goals:

1. Record metadata for local model API requests and model lifecycle changes
   on configured model hosts.
2. Link a model load, unload, queue or swap to the request or local action
   that caused it, or mark it `unattributed` with the checks that ran.
3. Name the origin as far as the evidence allows: local process, container,
   service unit, timer or schedule, remote address, agent or session claim.
4. Show the displaced model and the origin of an active request when a swap
   or queue happens.
5. Support many autonomous and scheduled agents without storing every
   routine request as a raw row.
6. Keep the local-first rules: metadata only, signed one-way push, no cloud,
   no packet capture, no TLS interception, no decrypting proxy.
7. Export the evidence to cases, CSV or JSONL, OCSF and OpenTelemetry GenAI
   with the same limits as other Photophore events.

Non-goals:

- Prompts, completions, tool arguments, file contents, API keys or request
  bodies. These are never collected.
- Blocking, delaying, rerouting or throttling model calls.
- Proxying model API traffic or terminating TLS.
- Packet capture, eBPF required for the first slice, or a kernel module.
- Claiming identity from a self-reported header. Headers are hints.
- Distinguishing deliberate action from an accident as a fact. Evidence
  shows the chain; a rule can flag a pattern.
- General endpoint process lineage. Only clients and servers that touch
  configured local model endpoints are in scope.

## Design principles

1. **Evidence first.** Record facts with source and time. State confidence
   and do not fill gaps with guesses.
2. **Kernel facts over claims.** A socket owner from `/proc` outranks a
   `User-Agent` or `X-Photophore-Agent` header. A claim can explain intent
   after the fact, not replace process evidence.
3. **Separate request, lifecycle and origin.** A request has metadata, a
   lifecycle change has a cause, and an origin has a context. Link them with
   ids and store an origin copy on the lifecycle event, so a missing request
   event does not lose the trigger.
4. **Metadata only.** The sensor reads process and connection metadata,
   runtime status and access logs. It never reads message bodies.
5. **Small raw stream, bounded aggregates.** Keep raw rows for control and
   notable events. Fold routine traffic into hourly top-N rollups.
6. **Absence is visible.** When a check could not run, the event says
   `not_checked` or `degraded`. A missing check never reads as clean.
7. **One-way sensor.** The sensor pushes signed batches to the hub. The hub
   does not connect to the sensor or the runtime.

## Event kinds and envelopes

All events use the frozen nine-key envelope in `app/platform_store.py`:
`v, sensor_id, event_id, ts, kind, severity, target, summary, data`. New
fields live inside `data`. New kinds are additive; existing kinds do not
change. Proposed working names below are frozen only when implemented.

| Kind | Shape | Purpose |
|---|---|---|
| `ai.request` | raw event | One notable model API call, with origin and result metadata |
| `ai.model_event` | raw event | One model lifecycle transition, with previous model and origin |
| `ai.request.rollup` | aggregated event | Hourly top-N counts for routine requests |
| `sensor.health` | existing kind | Sensor health, adapter status, gaps and dropped counts |

The optional sensor kind is `ai-activity`. Its gate in `KINDS_BY_SENSOR`
allows only `ai.request`, `ai.model_event`, `ai.request.rollup` and
`sensor.health`. Another sensor kind cannot send these events. The sensor is
first-party and optional, like the host sensor. It is installed only on a
model host by an admin. The hub install contains no collection code for it,
and it is not part of the endpoint or browser add-ons.

Top-level `target` is `<service.host>:<service.port>` for a TCP service or
`<service.host>:unix:<name>` for a Unix socket. `summary` is generated by
the sensor and names the operation, model and origin class. Raw runtime
lines never go in `summary`. Raw `ai.request` and `ai.model_event` events
carry severity `info`; findings derived from them carry the finding
severity.

Suggested OCSF and OTel mapping for the later export ticket:

- `ai.request`: OCSF API Activity (6003) with the `ai_operation` profile.
  Span attributes use the pinned GenAI names for model, operation, token
  counts and duration. Custom `photophore.origin.*` attributes carry the
  confidence and origin key.
- `ai.model_event`: OCSF API Activity (6003) or Detection Finding (2004)
  when a rule fires. Custom attributes carry `photophore.model.*` and the
  previous model.
- Origin fields stay inside OCSF `actor.process` and related fields. No
  field carries prompt or response text.

### Common origin object

`origin` appears on `ai.request` and `ai.model_event`. It is bounded and
capped at 8 KiB after JSON encoding. Long optional fields are dropped first
and recorded in `not_checked`.

```json
{
  "origin": {
    "schema": 1,
    "key": "hmac-sha256:6f1c...",
    "kind": "process",
    "method": "socket_inode",
    "confidence": "strong",
    "candidate_count": 1,
    "process": {
      "pid": 4242,
      "started_at": "2026-12-16T10:04:25Z",
      "uid": 1000,
      "comm": "python3",
      "exe": "/usr/bin/python3",
      "exe_sha256": "optional:sha256",
      "argv": ["python3", "-m", "nightly_agent", "--model", "other-model"],
      "cwd": "/srv/work",
      "parent_chain": [
        {"pid": 4241, "started_at": "2026-12-16T10:04:24Z", "comm": "systemd", "exe": "/usr/lib/systemd/systemd"}
      ],
      "cgroup": "/user.slice/user-1000.slice/user@1000.service/app.slice/nightly-agent.service",
      "systemd_unit": "nightly-agent.service",
      "container": null
    },
    "socket": {
      "protocol": "tcp",
      "src_addr": "127.0.0.1",
      "src_port": 39056,
      "dst_addr": "127.0.0.1",
      "dst_port": 9799
    },
    "remote": null,
    "claimed": {
      "agent": "nightly-summarizer",
      "session": "session-2f6a",
      "run": "run-91c0",
      "parent_agent": "",
      "schedule": "hourly",
      "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
      "span_id": "00f067aa0ba902b7",
      "user_agent": "nightly-agent/1.4",
      "api_key_id": "hmac-sha256:8ab1..."
    },
    "automation": {
      "class": "scheduled",
      "scheduler": "systemd-timer",
      "unit": "nightly-agent.timer",
      "schedule_key": "hourly"
    },
    "not_checked": []
  }
}
```

Field rules:

- `kind`: `process`, `remote` or `unknown`.
- `method`: `socket_inode`, `socket_window`, `unix_peer`, `runtime_field`,
  `header_claim`, `schedule` or `none`.
- `confidence`: `exact`, `strong`, `probable`, `inferred`, `conflict` or
  `unattributed`.
- `key`: HMAC-SHA256 with a sensor-local pseudonym key over a stable tuple:
  `(host_id, service_id, exe_sha256 or exe path, systemd_unit or container
  identity, claimed.agent, automation.unit or schedule_key)`. The key excludes
  PID, source port, request id, trace id and session id, so routine sessions
  do not create new origin keys. The pseudonym key stays in the sensor state
  directory at mode 0600 and never leaves the host.
- `process.started_at`: kernel process start time converted to UTC. PID plus
  start time prevents PID reuse from linking two processes.
- `process.argv`: passed through the existing redaction in
  `photophore_host.procs.redact_argv`. Paths and arguments that look like
  credentials are replaced before storage.
- `process.parent_chain`: at most 8 ancestors, each with pid, start time,
  comm and executable path. Missing ancestors are marked in `not_checked`.
- `claimed`: self-reported fields from allowlisted request headers or runtime
  fields. All values are bounded to 128 characters and stripped of control
  characters. They are never used for authorization. Header claims without
  a matching process or remote address are stored with `confidence` lowered
  to `probable`, never `exact`.
- `automation.class`: `interactive`, `scheduled`, `service`, `agent` or
  `unknown`. A process with a controlling terminal and no scheduler context
  is `interactive`. A systemd timer, cron entry, CI job or container job is
  `scheduled`. A daemon unit is `service`. An agent claim without a scheduler
  is `agent`. Anything else is `unknown`.
- `not_checked`: list of named checks that did not run, for example
  `container_netns`, `runtime_client_port`, `parent_chain_clipped` or
  `proc_permission_denied`.

### `ai.request`

One event for a notable call. It is emitted immediately for:

- a request that targets a model that is not loaded, or starts while another
  model is loaded or queued;
- a request that causes a queue, load, unload, swap, eviction or failure;
- a control call (`load`, `unload`, `swap`, model management) from an API;
- an error response, model-not-found, or authentication failure;
- the first seen origin for a service, model or operation after a baseline
  reset;
- a bounded sample of ordinary calls (default one per origin per model per
  hour) for local evidence and testing.

Routine calls that do not meet these rules go to `ai.request.rollup` only.
The raw request event is sent when the call completes, except that a call
that triggers a lifecycle change sends its `ai.model_event` at the state
change with its own origin copy, so evidence is not delayed by a long
stream. Both events share `correlation.id`.

```json
{
  "schema": "photophore.ai.request/1",
  "service": {
    "id": "llama-swap-1",
    "kind": "llama-swap",
    "host": "model-host",
    "port": 8080
  },
  "endpoint": {
    "method": "POST",
    "path": "/v1/chat/completions",
    "operation": "chat",
    "stream": true
  },
  "model": {
    "requested": "other-model",
    "resolved": "",
    "previous": "active-model",
    "digest": ""
  },
  "result": {
    "status": 200,
    "error_class": "",
    "duration_ms": 12345,
    "queue_wait_ms": 4200,
    "ttft_ms": 4310,
    "tokens_in": 1200,
    "tokens_out": 80
  },
  "origin": {"...": "common origin object"},
  "correlation": {
    "id": "4f1c7d27-7e57-4cb2-9d64-9e0d4c7c3a10",
    "runtime_request_id": "",
    "request_ref": "conn:127.0.0.1:39056->127.0.0.1:8080",
    "session_id": "session-2f6a",
    "call_id": "",
    "caused_model_event": ""
  },
  "evidence": {
    "adapter": "llama-swap",
    "source": "access_log+proc",
    "observed_at": "2026-12-16T10:08:27Z",
    "runtime_ts": "2026-12-16T10:08:27.021Z",
    "client_port_known": false
  },
  "not_checked": ["runtime_client_port"]
}
```

Rules:

- `endpoint.path` is the path only. Query strings, fragments, headers and
  cookies are never stored. Paths are normalised and capped at 256 bytes.
- `operation` is one of `chat`, `completion`, `embedding`, `image`, `audio`,
  `rerank`, `models`, `load`, `unload`, `swap`, `admin` or `other`.
- `result` fields are optional when the runtime does not report them. Zero
  means measured zero; an absent field means not reported. `not_checked`
  carries the reason.
- `correlation.id` is generated by the sensor. `runtime_request_id` is
  filled only when the runtime reports a stable request id. `request_ref`
  is a connection id or log key, not a secret.
- `evidence.source` names one or more of `runtime_api`, `access_log`,
  `lifecycle_log`, `proc` and `fixture`. `runtime_ts` keeps the runtime's own
  timestamp when it differs from the sensor clock.

### `ai.model_event`

One event per lifecycle transition:

| `op` | Meaning |
|---|---|
| `queued` | Runtime accepted a request that must wait for a model or the card |
| `load_started` | Runtime began a load; `previous` is set when another model was active |
| `loaded` | The model is ready to serve |
| `unload_started` | Runtime began to stop or drain a model |
| `unloaded` | A model is no longer resident |
| `swap_started` | Runtime reports an atomic model swap |
| `swap_complete` | The swap finished, with both models and elapsed time |
| `failed` | A load, unload or swap failed |
| `evicted` | A model was removed for policy, memory, lease or drain |

```json
{
  "schema": "photophore.ai.model_event/1",
  "service": {
    "id": "llama-swap-1",
    "kind": "llama-swap",
    "host": "model-host",
    "port": 8080
  },
  "op": "load_started",
  "model": {
    "id": "other-model",
    "requested_as": "other-model",
    "digest": ""
  },
  "previous": {
    "model": "active-model",
    "active_requests": 1,
    "origin_key": "hmac-sha256:6f1c...",
    "correlation_id": "d9f1...",
    "origin": {"...": "optional capped origin snapshot"}
  },
  "elapsed": {
    "queue_wait_ms": 4200,
    "load_ms": 38800,
    "total_ms": 43000
  },
  "trigger": {
    "kind": "request",
    "correlation_id": "4f1c7d27-7e57-4cb2-9d64-9e0d4c7c3a10",
    "request_runtime_id": "",
    "request_event_id": ""
  },
  "origin": {"...": "common origin object"},
  "evidence": {
    "adapter": "llama-swap",
    "source": "runtime_event",
    "observed_at": "2026-12-16T10:08:27Z",
    "runtime_ts": "2026-12-16T10:08:27.021Z"
  },
  "not_checked": []
}
```

Rules:

- `op` uses the runtime's reported state when available. The hub derives a
  missing `swap_started` or `swap_complete` when a load starts or finishes
  while another model was loaded. The derived transition is marked in
  `evidence.source` as `derived`, never as reported.
- `previous` preserves the displaced or active model and, when known, the
  origin of its active request. The origin copy is capped and can be
  truncated; `not_checked` says `previous_origin_truncated`.
- `trigger.kind` is `request`, `schedule`, `admin`, `warmup`, `drain`,
  `eviction` or `unknown`. It is `unknown` unless evidence supports it.
- A load with no matching request, control call, process or schedule emits
  `trigger.kind: "unknown"` and `origin.confidence: "unattributed"`. The
  finding text says which checks ran.

### `ai.request.rollup`

Routine request counts go into hourly rollups. The shape follows the
telemetry lane conventions (`schema`, `window`, `dim`, `count`, first and
last seen, provenance), but it uses a new `ai_rollups` table. The existing
`net_rollups` columns are network-specific and must not be overloaded.

```json
{
  "schema": "photophore.ai.request.rollup/1",
  "window": {"seconds": 3600, "start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:59:59Z"},
  "dim": {
    "service_id": "llama-swap-1",
    "origin_key": "hmac-sha256:6f1c...",
    "operation": "chat",
    "model": "active-model",
    "status_class": "2xx",
    "bucket": "top"
  },
  "count": 120,
  "errors": 1,
  "duration_ms_sum": 840000,
  "duration_ms_max": 12000,
  "tokens_in": 140000,
  "tokens_out": 12000,
  "first_seen": "2026-12-16T10:00:04Z",
  "last_seen": "2026-12-16T10:58:52Z",
  "provenance": {"source": "ai-activity", "method": "rollup"}
}
```

- Window: 3600 seconds by default, accepted range 60 to 86400 seconds,
  matching the telemetry lane.
- Cardinality: top-N (default 20) origin keys per service, model and
  operation per window, with the rest in one `other` bucket. The hub
  enforces the cap again on ingest.
- The rollup carries no source port, PID, session id, trace id or endpoint
  query. Those stay on raw events.
- `ai.request.rollup` is accepted only from the `ai-activity` sensor.

## Collection architecture

The collection code runs in a new optional first-class sensor, working name
`ai-activity`. It is separate from the host sensor for three reasons:

- The host sensor is a periodic snapshot with an interval of minutes and
  least-privilege rules. Connection attribution needs a faster watch loop
  and a runtime adapter.
- A model host may run the host sensor without granting runtime access, and
  a hub may run neither. The sensor is installed only where model activity
  is in scope.
- The sensor has its own outbox, health, rate limits and failure mode. A
  runtime adapter failure does not break host exposure checks.

The sensor is Linux first, Python standard library first, with a SQLite
outbox and signed push through the SDK, like the other first-class sensors.
It opens no listening socket. Its only network targets are the configured
local runtime endpoints and the hub. It runs as root only when process
metadata of other users, Docker metadata or a container network namespace
needs it; unprivileged mode reports `proc_permission_denied` in
`not_checked` and never silently drops a candidate.

### 1. Process and socket watcher

A watch loop samples `/proc` every `poll_ms` (default 1000 ms, minimum
250 ms):

1. Read `/proc/net/tcp`, `/proc/net/tcp6` and `/proc/net/unix` for sockets
   that connect to configured service endpoints or are owned by configured
   service processes.
2. Resolve each socket inode to a PID through `/proc/<pid>/fd`. Keep the
   socket owner, peer inode and connection state in a bounded table.
3. For each candidate process, read:
   - `/proc/<pid>/stat` for start time and comm;
   - `/proc/<pid>/exe` and `/proc/<pid>/cmdline` (redacted);
   - `/proc/<pid>/cwd` when permitted;
   - `/proc/<pid>/cgroup` and derive the systemd unit or scope and container
     identity where present;
   - the parent chain through `/proc/<ppid>/stat` and `/proc/<ppid>/cmdline`,
     with loop and depth caps;
   - Docker or Podman container labels from the runtime socket when the
     cgroup identifies a container, as a fixed read-only metadata call.
4. Keep an active connection row keyed by socket inode and a short recent
   closed table (default 2048 entries, 300 seconds) for correlation with
   runtime log lines that arrive after the connection closes.
5. Build a local connection graph. A local process can have an inbound
   server connection and an outbound client connection at the same time.
   That lets the sensor walk a chain such as browser or agent -> local
   console -> gateway -> model engine, using shared PID, matching request
   context or a short time window. A hop with no shared evidence is marked
   `probable` or `conflict`, not merged silently.

The watcher never reads `/proc/<pid>/environ` values, open file contents or
memory. It reads metadata only. The existing `procs.redact_argv` rules apply
to command lines.

### 2. Runtime adapters

An adapter is a small read-only module for one model runtime or gateway.
Each adapter declares:

- `capabilities`: `lifecycle`, `requests`, `model`, `client_address`,
  `client_port`, `request_id`, `tokens`, `queue_wait`;
- the local endpoints and optional log paths it reads;
- strict parsers for its own versioned formats, with line and field caps;
- a mapping from runtime fields to the common event fields.

Configured adapters proposed for the first slice:

| Adapter | Lifecycle source | Request source | Notes |
|---|---|---|---|
| `llama-swap` | `/api/events` event stream and `/running` | Access log or configured log file, plus active socket map | Read-only loopback; no body logging |
| `openai-compatible` | Process and listener watch, optional log | Socket watch and optional access log | Covers vLLM, llama.cpp server, LM Studio server and similar |
| `ollama` | `/api/ps` and process watch | Access log if exposed | Loaded-model poll, no tool calls |
| `comfyui` | Process and listener watch | Socket watch and access log fields | Image jobs are operations, not chat calls |
| `jsonl-lifecycle` | A local JSON-lines lifecycle file | Access log fields where present | Generic contract for local supervisors |

A gateway or console that makes a second local hop is covered by the
connection graph and by optional header or request-id propagation from its
own adapter. The first adapter uses recorded-shape fixtures and never loads a
model, unloads a model or calls a generation endpoint. Runtime control
calls are not made by the sensor.

If an adapter is missing, unreachable, returns malformed data or loses its
place, the sensor emits `sensor.health` with `degraded` and the reason. It
does not mark the interval clean.

### 3. Request metadata and claims

The request metadata comes from the runtime API, its access log, or the
connection snapshot. The sensor accepts a small allowlist of optional
metadata fields from a local request:

- W3C `traceparent` and `tracestate` (bounded values, stored as trace and
  span ids);
- `X-Photophore-Agent`, `X-Photophore-Session`, `X-Photophore-Run`,
  `X-Photophore-Parent`, `X-Photophore-Schedule` (each at most 128 bytes);
- `User-Agent` (at most 128 bytes, sanitised);
- a runtime API-key identifier hash when the runtime reports a key id or
  name. The key value is never stored or sent.

These are claims. A local process can write any header. The sensor stores
them in `origin.claimed`, records the reason when a claim has no process or
remote match, and never uses them for access control or as the sole basis
for `exact` confidence. A future SDK middleware and OpenAI-compatible client
wrapper can add these headers for agents that can cooperate. Agents that
cannot send them still get process and schedule evidence.

### 4. Scheduler and automation context

The sensor derives automation context from facts already on the host:

- systemd unit or scope from the cgroup path, and timer metadata when the
  unit can be linked to a timer in a read-only way;
- parent chain names such as `cron`, `crond`, `atd`, `systemd-run`, a CI
  runner or a container entrypoint;
- container name, image digest and labels from Docker or Podman metadata;
- optional claimed schedule header or run id.

The context names a class, scheduler, unit and a coarse schedule key. It does
not try to prove a person's intent. A timer that starts a service every hour
has a stable origin key and schedule key, so 24 runs collapse into one
baseline row while each lifecycle change remains a raw event.

### 5. Time and ordering

The sensor writes event `ts` in UTC from its own clock and keeps the
runtime timestamp in `evidence.runtime_ts`. The join window defaults to 2
seconds and extends while a request is active (a queued request can stay
open for minutes while a model loads). If the clocks differ by more than
the configured skew limit, the event carries `clock_skew` in `not_checked`
and the join uses monotonic observation times. The sensor emits
`ai.model_event` at the state change with an origin copy, then emits the
completed `ai.request` when the call ends. Shared `correlation.id` links
them, so event arrival order does not matter.

## Attribution confidence rules

The origin has one confidence and keeps all candidates that matter.

| Confidence | When the sensor can claim it | What is stored |
|---|---|---|
| `exact` | Runtime gives a source port or Unix peer that matches a live socket owner in `/proc`, or the runtime itself reports a verified process identity | One process or remote address, method `socket_inode` or `unix_peer` |
| `strong` | One live local socket owned by a process connects to the service during the request or load, source address matches the runtime record, and no other candidate fits | Process, socket, parent chain and unit |
| `probable` | Two or more processes could explain the same source address and time window, or the connection closed before the runtime line was read | Candidate list, up to 4, and the matching rule |
| `inferred` | No socket match, but a scheduler unit, container job or process chain is the only local source of the lifecycle change | Scheduler and process chain, method `schedule` |
| `conflict` | Runtime address or port disagrees with the process socket, or two sources point to different processes | Both facts, candidate list and the conflict reason |
| `unattributed` | No request, socket, process or schedule explains the change within the grace window | The checks that ran and `not_checked` |

Additional rules:

- Never select one of several unrelated candidates just because it started
  nearest the timestamp. Keep the list and lower the confidence.
- Local loopback connections may be short. A request that starts a model
  load normally stays open for the load wait and stream, so the 1 second
  sample catches it. A missed short call is `not_checked` with
  `short_lived_connection`. Optional audit or eBPF depth can reduce this
  gap later; it is not required for the first slice.
- Container processes in a separate network namespace are visible only if
  the sensor can read that namespace's `/proc/<pid>/net/tcp`. If not, the
  event says `container_netns` in `not_checked`. Docker published ports
  describe the host side, not the container client.
- A reverse proxy, local gateway or console is a real local process. The
  sensor records that hop and does not label the browser or remote agent as
  the caller unless the upstream metadata or connection graph supports it.
  A trusted-proxy configuration for `X-Forwarded-For` is opt-in and checks
  the immediate source address first. It is not default behavior.
- A remote LAN, tailnet or loopback source with no local socket owner is
  `kind: remote` with the source address. It can be matched to an asset from
  the existing inventory later. It does not claim a user or process on
  another host.

## Scale for large and autonomous environments

Large environments create many routine calls and many ephemeral identities.
The design keeps raw rows proportional to lifecycle changes and exceptions,
not total request rate.

### Local sensor budgets

| Limit | Default | Behavior at the limit |
|---|---|---|
| Poll interval | 1000 ms | Configurable 250 to 5000 ms; slower costs short-call coverage |
| Configured services | 32 | Extra services rejected at config load |
| Active connections | 4096 | Oldest closed entries drop; health warning |
| Recent closed connections | 2048 for 300 s | Oldest drop first |
| Process cache | 2048 entries | Least recently used drop; live connections keep their owner |
| Parent chain | 8 ancestors | Stop and set `parent_chain_clipped` |
| Origin object | 8 KiB target | Trim optional fields and list the trim |
| Event data | 64 KiB platform cap | Sensor refuses and reports a local error |
| Raw event safety cap | 600 per minute | Buffer burst; drop routine samples first, then rollup rows, then non-trigger requests; never drop lifecycle or control events before raising a health warning |
| Local outbox | 20000 events | Same drop order; oldest routine rows may drop before lifecycle events |

The sensor stores counters for dropped rows and last successful ingest in
`sensor.health`. A gap in local cursor or log read is a health event, not a
silent clean interval.

### Aggregation and retention

- Every model lifecycle change and every control or failure request is a
  raw event.
- Routine requests go to `ai.request.rollup`: one-hour window, top 20 origin
  keys per service, model and operation, plus one `other` bucket. The hub
  applies the same cap.
- The raw sample rate for ordinary calls is one per origin key, model and
  operation per hour by default.
- Raw `ai.request`, `ai.model_event` and `sensor.health` events follow the
  existing event retention (180 days). `ai.request.rollup` rows keep 90 days,
  matching the telemetry lane. The disk guard prunes rollups first.
- The hub keeps a small baseline projection keyed by site, sensor, service,
  origin key, model, operation and schedule slot. It records first and last
  seen and the learned classes. Suppressing one finding does not remove the
  baseline unless an admin resets it.

### Scenario fit

- **Many scheduled agents.** A cron or timer job has a stable unit and
  origin key. Its routine calls roll up. Each model load remains a raw event
  and names the unit, timer or parent chain.
- **Many subagents inside one harness.** If they share one process, the
  origin is the harness process and the claimed session or run fields carry
  the branch when the harness sends them. The hub does not invent subagent
  identity from a connection alone.
- **Interactive user at a console.** The user's terminal process, SSH session
  or local console process is the origin. A browser session is a remote
  source unless the console adapter forwards a trace or session claim.
- **Container workloads.** The origin includes the container name, runtime,
  image digest and labels. A container with an isolated network namespace
  is marked `not_checked` until a namespace read or container-scoped sensor
  is available.
- **Bursts and campaigns.** Rollup counts and raw lifecycle rows group by
  stable origin key. A burst of many short-lived processes with one agent
  claim shares a key; a burst of new origins raises `origin-new` once per
  key, not once per request.
- **Multiple hosts.** Each model host pushes its own signed batches. A
  remote client address can later join an asset or another sensor's host
  row. The hub does not pull from hosts.

## Hub views and findings

### Views and exports

- Events page: filter by `ai.request`, `ai.model_event` and
  `ai.request.rollup`; show target, model, op, confidence and summary.
- New AI activity view (after the first ingest slice): one lane per model
  service, model state blocks, request rows and origin badges. The side
  panel shows the full evidence chain, including the displaced model's
  origin, candidate list, `not_checked` and source links.
- Cases: any raw event can be added to a case and appears in the case
  timeline with its evidence. Case export includes the metadata fields and
  never prompts or outputs.
- API: existing event and case APIs read the raw kinds. A dedicated read
  endpoint can add origin and model filters with cursor pagination.
- OCSF and OTel GenAI export follow the mappings above once the Phase 1
  export ticket lands.

### Findings and learning mode

Findings derive from raw events. Default severities are proposals for the
learning-mode review.

| Finding code | Kind | Trigger | Default severity |
|---|---|---|---|
| `swap-during-active` | `ai.model_event` | A load, queue or swap starts while another model has an active request or is inside its protected turn | high when an active request exists, medium for a protected idle lease |
| `unattributed-load` | `ai.model_event` | A load, unload or swap has no matching request, process or schedule within the join window | medium |
| `origin-new` | `ai.request` or `ai.model_event` | An origin key not in the baseline calls or changes a model | low during learning, medium after |
| `schedule-drift` | `ai.request` or `ai.model_event` | A scheduled origin changes unit, model, operation or schedule slot from its baseline | medium |
| `origin-conflict` | `ai.request` or `ai.model_event` | Runtime and socket evidence disagree or several candidates remain | low, as a data-quality finding |

Rules:

- The finding title states what happened and the confidence. It never says
  "compromised" or "malicious" from a model swap alone.
- Evidence links point to both the request that triggered the change and the
  displaced model's request when known.
- Repeat events for the same key and window update `last_seen`; they do not
  open a row per request.
- Learning mode records the baseline for model changes, origins and
  schedules. The first production deviations open findings; suppressing one
  code does not hide a different drift.
- A finding records what was tested, what was not tested and the sensor
  version, per the repository rule.

## Privacy, consent and trust boundaries

This sensor is optional and installed only on a model host by an admin. The
hub install does not run it. The existing compliance rule stays: an
organization can run the hub with endpoint and browser usage collection
absent. Before this sensor ships, update the core collection list and DPIA
text in `docs/VISION.md` and `docs/PLATFORM.md` to name the optional model
host sensor. If legal review classifies local client process metadata as
endpoint monitoring, move its kinds behind add-on enrolment in
`KINDS_BY_SENSOR` and keep the event schema unchanged.

Never collected:

- prompts, messages, completions, tool arguments or tool results;
- request or response bodies, embeddings or uploaded files;
- API keys, authorization headers, cookies or environment values;
- file contents, model weights or chat templates;
- packet capture, TLS contents, SNI or proxied plaintext;
- browser history, desktop window titles, keystrokes or clipboard.

Collected metadata is bounded and sanitised before storage. Paths and
process arguments follow the existing host sensor policy. The sensor holds
only its own hub key and local runtime credentials when a runtime needs a
read-only key; credentials stay in the sensor config, never in SQLite,
events or logs.

Trust limits:

- A local process with the same user can set any self-reported header. A
  root process can hide a socket, edit logs or kill the sensor. Photophore
  records kernel and runtime facts and shows conflicts; it does not claim
  tamper-proof endpoint attestation.
- Signed HMAC batches protect transit and hub ingest, not a compromised
  host. A separate collector or eBPF path in an advanced tier can raise the
  bar later.
- A runtime log line is untrusted text. Parsers are bounded, fixed and have
  no shell or eval. Summary text is generated by the sensor; raw runtime
  text never goes into `summary`.
- Self-reported agent, session and schedule claims are evidence hints. The
  interface marks them as claims and does not use them for authorization.

## Failure modes

| Failure | Event behavior | Operator view |
|---|---|---|
| Short-lived connection missed between polls | No owner; `not_checked: short_lived_connection` | Origin confidence lowered; optional audit/eBPF path later |
| Two local clients at the same time | Both candidates kept, confidence `probable` | Candidate list, no arbitrary pick |
| Runtime hides client port or model | Field empty; `not_checked` names it | Strong or probable from socket where possible |
| Remote caller on LAN or tailnet | `kind: remote` with address | Asset lookup later; no process claim |
| Local console or proxy in the path | Each local hop recorded; graph links shared PID or trace | Chain view marks unlinked upstream hops |
| Container network namespace unreadable | `not_checked: container_netns` | Health and event flag |
| Process exits before metadata read | Missing process fields; `not_checked` | Candidate kept if socket was seen |
| PID reused | Start time mismatch refuses the link | No false origin |
| Clock skew | `clock_skew` in `not_checked`; monotonic join | Times shown with source clock |
| Adapter unreachable or malformed | `sensor.health` degraded; line or cursor gap recorded | Gap visible, no clean claim |
| Hub down | Outbox buffers; drops routine first; lifecycle kept | Sensor health shows queue and drops |
| Local root edits logs or headers | Facts can conflict; claims marked self-reported | Evidence shows both, not proof of attestation |
| Model load with no request | `origin.kind: unknown`, `confidence: unattributed` | `unattributed-load` finding with checks run |

## Implementation tickets and exit tests

The scope guard freezes product code until the Phase 0 gates close. Ticket
1 can start during the soak as a fixture and schema draft.

1. **Schema draft and fixtures.** Add a seeded timeline, origin examples,
   queued/swap states and negative cases under `tests/fixtures/phase1/`.
   Exit: a schema test rejects a missing origin confidence, rejects prompt or
   body fields, and accepts both raw kinds and the rollup.
2. **Optional sensor skeleton and proc watcher.** Create `sensors/ai-activity/`
   with config, SQLite outbox, signed push, health, fake `/proc` root in
   tests, socket-owner map and argv redaction. Exit: a seeded long-lived
   connection resolves to one PID and start time; a reused PID does not
   match; an unreadable socket becomes `not_checked`; no argument secret
   reaches an event.
3. **Event kind and sensor gate.** Add the three kinds to
   `app/platform_store.py`, the SDK contract and docs; add sensor kind
   `ai-activity` with only its allowed kinds. Exit: another sensor kind is
   refused; the hub stores a valid request and model event; a bad size or
   unknown sensor kind is rejected.
4. **Runtime adapters.** Add the `llama-swap` adapter first, then the generic
   OpenAI-compatible adapter and `ollama` polling. Exit: recorded fixtures
   produce queue, load, swap or unload events and request rows; a missing
   log or unreachable endpoint produces degraded health, never a clean
   interval.
5. **Correlation and local hop chain.** Match requests, lifecycle events and
   active connections; build the local process and connection graph. Exit: a
   seeded request for an idle model while another model is active produces a
   `queued` or `load_started` event linked to the request, the displaced
   model origin and a confidence; two candidates produce `probable` with both
   listed; no match produces `unattributed`.
6. **Hub storage, rollups and scale.** Add a forward-only migration for the
   AI rollup and baseline tables and the needed indexes. Apply top-N in the
   sensor and hub. Exit: a synthetic 10000-origin test stays inside the row
   and disk budget; routine calls appear only in rollups; raw lifecycle and
   control rows survive a full outbox; retention prunes rollups before raw
   lifecycle events.
7. **Findings and learning mode.** Add the finding codes, baseline capture
   and dedupe. Exit: each seeded case opens one finding with the expected
   severity and evidence links; a repeat does not duplicate it; suppressing
   one code leaves the other codes open; learning mode records without
   paging.
8. **UI and case evidence.** Add the AI activity view and event filters; link
   raw events into cases and case exports. Exit: the seeded timeline shows
   the request, load, displaced model and origin confidence; a case export
   contains no prompt or body field.
9. **Context propagation and export.** Document the optional headers and SDK
   middleware; add OCSF and OTel GenAI mapping tests against a pinned
   convention file. Exit: a header claim with no process match stays
   self-reported; exported spans carry mapped model and token fields and no
   content.
10. **Advanced depth, later.** Optional audit or eBPF connection capture,
    container namespace reads and a container-scoped sensor. Exit tests must
    show a short call that the 1 second watcher missed, with the same
    confidence rules.

## Decisions needed

1. **Package.** Ship `ai-activity` as a separate optional first-class sensor
   on model hosts. (Recommended over extending the host sensor.)
2. **Names.** Confirm `ai.request`, `ai.model_event`, `ai.request.rollup` and
   sensor kind `ai-activity` before the kinds are frozen.
3. **First adapters.** Start with `llama-swap` and the generic
   OpenAI-compatible socket watcher. (Recommended; then Ollama, vLLM,
   llama.cpp and ComfyUI as dedicated adapters.)
4. **Local metadata.** Keep redacted argv, cwd, executable path, cgroup,
   unit and container labels for local evidence, with a config option to
   hash paths. (Recommended for a security product; the hub stays local.)
5. **Compliance text.** Approve the update to the core collection list and
   the data-protection note before the sensor ships. If local client process
   metadata is treated as endpoint monitoring, require add-on enrolment.
6. **Finding defaults.** Confirm the default severities and that
   `swap-during-active` is the main high-signal finding for this use case.

## What this does not solve

- It does not identify a human user behind a remote address or a claimed
  agent label.
- It does not prove that a model load was malicious. It shows who or what
  asked, what else was active, and how strong the evidence is.
- It does not stop a swap, queue or load. Blocking or reservation policy is
  a later feature in the advanced tier.
- It does not replace model artifact integrity, template hashing or
  provenance. Those remain in [AI integrity](ai-integrity.md).

## Operator decisions, 2026-12-16

The operator answered the six decisions above on 2026-12-16. These
confirm the recommendations.

1. **Package.** Ship a separate optional first-class `ai-activity` sensor on
   model hosts.
2. **Names.** Confirm `ai.request`, `ai.model_event`, `ai.request.rollup`
   and sensor kind `ai-activity`.
3. **First adapters.** Start with `llama-swap` and the generic
   OpenAI-compatible socket watcher. Ollama, vLLM, llama.cpp and ComfyUI
   follow.
4. **Local metadata.** Keep redacted argv, cwd, executable path, cgroup,
   systemd unit and container labels, with the config option to hash paths.
   The hub stays local.
5. **Compliance.** Update the core collection list and data-protection note
   before the sensor ships. If legal review treats local client process
   metadata as endpoint monitoring, require add-on enrolment.
6. **Finding defaults.** Confirm the design's default severities and
   `swap-during-active` as the main high-signal finding.

The ticket 1 schema draft and fixtures are in
`tests/fixtures/phase1/local-ai-activity/`. Tickets 2 to 10 stay frozen
until the Phase 0 gates close.

## Build note, 2026-12-21

Tickets 2, 3, 5 and 7 are built, with the llama-swap part of ticket 4 and a
first page from ticket 8. The operator asked for this work on 2026-12-21, on a
branch that merges after the v0.4.0 tag.

What the build changed in this design, and why:

- **Arguments are kept by allowlist.** The design kept redacted arguments. A
  command line can hold the prompt (`ollama run m "..."`, `curl -d`), which
  breaks the rule that prompts are never collected.
- **A socket that only listens is not a candidate.** On a real model host, five
  processes sat on the llama-swap event stream at all times, so every caller
  was one of six. The kernel says when each socket last sent data
  (`sock_diag`). That rules the listeners out without a guess.
- **The sensor leaves out its own connection.** It is a client of the service
  too.
- **A displacement needs an unload.** Two models that run side by side are not
  a swap. An unload with no waiting request is not blamed on the next caller.
- **No `ai_rollups` table yet.** Rollups are events, capped at 20 callers per
  model and operation per hour.
- `candidates` joins the origin object. `status_class` can be `unknown`, and
  token counts are optional, because this stream does not report them.
- `schedule-drift` and `origin-conflict` are not built. A systemd timer behind
  a service is `not_checked`.

Open: the Ollama, vLLM and llama.cpp adapters, ticket 6 (separate retention)
and tickets 9 and 10.
