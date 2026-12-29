# Runtime proof for automation jobs

Status: design note, 2026-12-29. This covers step 4 in
[AI automations](ai-automations.md). No code, event kind or setting is added
by this note.

## Goal

The Automations page says what a job can call. It does not say that the job
made a model call. This design ties a cloud call to the job that made it,
from host sockets and process evidence. It uses explicit `not_checked` states
when a link cannot be proven.

The first slice alerts when a registered job calls a model for the first
time, or at an hour it did not call at during learning. It does not block,
delay or inspect traffic.

## What is known, and by whom

| Source | Proves | Cannot prove |
|---|---|---|
| Host socket table (`/proc/net/tcp*`, `/proc/<pid>/fd`) | A process owns a connection to a remote address and port at a sampled time | Which domain, or what was sent over TLS |
| Host process and cgroup data | The process, its unit, container or parent chain | A job name when no unit or container matches |
| Automations register (`host.automation`) | The job, its schedule and its code signs | That this job made a call |
| Gateway flow telemetry (`ai.egress`, `telemetry` sensor) | A client machine talked to a named provider address | Which local program |
| Learning baseline | Which job, provider and hour pairs were normal | Intent or safety |

A host socket proves that a process connected to an IP address and port. It
does not prove the destination domain, and it does not prove the payload was
a model request. A provider claim needs either a gateway flow match or a
destination that matches a signed provider address list. Without one, the
event says `provider: unknown` and does not open a model-call finding.

## Event shape

Proposed working kind: `automation.call`, emitted by the host sensor as
metadata `info`. The hub correlates it with gateway `ai.egress` events. The
new kind needs the operator to lift the event-kind freeze for this slice.

Fields in `data`:

- **Job identity:** job target from `host.automation`, trigger group and name
  hash from that record, plus `identity_method`: `unit`, `container`,
  `process` or `unattributed`.
- **Process:** pid at sample, process start time, executable name and hash,
  uid hash, scope and unit or container id when present. No arguments and no
  environment values.
- **Socket:** local address and port, remote address and port, protocol
  `tcp` or `tcp6`, socket inode hash, first and last seen at second
  resolution, state `open` or `closed`, sample count. No packet bytes, no
  payload and no TLS fields.
- **Correlation:** gateway event id and provider domain when a matching
  `ai.egress` flow exists, with the match method (`flow_match`, `provider_ip`
  or `none`) and the time delta. When only a provider IP range matched, the
  domain stays empty and the method says `provider_ip`.
- **Checks:** `not_checked` list naming every check that did not run, for
  example unreadable socket owner, missing gateway telemetry, process exited
  before a second sample, network namespace not readable, or polling gap.

One event is emitted per flow, not per sample, when the socket closes or
after a bounded lifetime. Repeated samples of the same socket update a local
cache and do not create raw events. A pass caps flows and drops are counted
and shown as a gap, never as zero.

## Collection on the host

The host sensor runs a bounded socket sampler when `automations` and a new
`runtime_proof` setting are on. It reuses the socket-owner technique from the
AI activity sensor, without opening a socket or capturing packets.

1. Read `/proc/net/tcp` and `/proc/net/tcp6`, and the same files in each
   process network namespace that can be read, for established and
   connecting sockets. Exclude loopback, Unix sockets, link-local multicast
   and addresses in the configured local networks unless a gateway flow
   names the peer as a provider.
2. Resolve socket inodes to open file descriptors under `/proc/<pid>/fd`.
   A descriptor that cannot be read because of permissions adds
   `socket owner not readable` and does not guess a process.
3. Read `/proc/<pid>/cgroup`, the unit from the cgroup path, the container id
   from the cgroup or Docker label, process start time and executable path.
   Match these against the job records that the same pass already produced.
   A unit or container match is `unit` or `container`; a matching script path
   with no unit is `process`; no match is `unattributed`.
4. Keep only new public remote peers for configured provider address ranges,
   or peers that a gateway telemetry event names. A peer with no provider
   match is not emitted as a model call; it is counted in a gap summary.
5. Rate limits: one event per job, provider and remote peer per window, a
   cap of events per pass, a cap on the socket table and a cap on process
   lookups. A short-lived process that disappears before the first sample is
   missed and named in `not_checked`; the sensor does not claim completeness.

The sampler runs as the host sensor user. Without root it may not read other
users' file descriptors, and that is reported as a gap on the Automations
page. No kernel module, eBPF, packet capture, TLS interception or SNI read is
part of this slice.

## Correlation at the hub

The hub stores raw `automation.call` events from the host sensor and matches
them against `ai.egress` events from the gateway telemetry sensor:

- Match on client address and remote address, and on a time window around
  first seen and last seen. A matching flow gives the provider domain and
  `flow_match`.
- If no flow matches and the remote address is inside a known provider
  address range from the models data pack, use `provider_ip` with no domain.
- If neither applies, `provider: unknown`, no provider claim and no finding.
- Conflicts, such as two provider domains or a different port, are recorded
  in `not_checked` and do not pick one silently.

Gateway telemetry is optional. Without it, provider domains stay unknown
unless the address list is pinned and fresh. The page says so instead of
showing an empty clean state.

## Findings

The first slice has two codes under a new `automation.call` finding kind or
the existing automations finding family:

- `first-call`: a job made a provider call that it never made in the
  learning baseline. Severity `medium` (an unattended job that reaches a
  provider for the first time).
- `new-hour`: a later call from a job to a known provider at an hour of day
  that was not in the learning baseline. Severity `low`.

Findings close only by a person's decision, as one-off activity findings do.
The finding target is the job target. A suppression of `first-call` does not
suppress `new-hour`. Learning mode records the baseline; in production the
same calls open findings. Repeated calls in the same job, provider and hour
do not duplicate the finding.

A job that is not in the Automations register produces `unattributed` socket
evidence only when gateway telemetry confirms a known provider call; that
evidence is a gap item until a later ticket defines a finding.

## Limits and gaps

- No packet capture, TLS interception, SNI read, proxy or payload read.
  Prompts, outputs, credentials and request bodies are never collected.
- Polling misses calls shorter than a sample interval. The interval, the
  pass cap and the count of dropped flows are reported.
- A provider IP list is coarse and changes. A CDN address shared by many
  services may stay `provider: unknown` unless the gateway confirms the
  domain. A VPN, tailscale exit node or local HTTP proxy routes the socket to
  a local peer, so the host sees the proxy and the gateway sees the exit; the
  join is incomplete and marked `not_checked`.
- Containers with their own network namespace need their `/proc/<pid>/net`
  view and readable descriptors. A container without either stays
  `not_checked`; no connection is claimed.
- macOS and Windows jobs are not covered by this Linux `/proc` sampler.
  Workstation schedule parsers do not add runtime sockets.
- The sensor cannot prove authorization, intent or safety. It reports a job
  identity, a socket and the matching evidence, with confidence and gaps.

## First slice and exit tests

1. A seeded process in a systemd unit with a connection to a provider address
   and a matching gateway flow emits one `automation.call` with the job
   target, `identity_method: unit`, `provider` and `flow_match`, and no
   payload or credentials.
2. A container process matches its container target with
   `identity_method: container`. A process with no matching job emits
   `unattributed` and no job finding.
3. A first provider call after learning opens `first-call`. A second call in
   the same hour does not duplicate it. A call at an hour not in the baseline
   opens `new-hour`; a call at a baseline hour opens nothing.
4. Suppressing `first-call` leaves `new-hour` open.
5. A process whose file descriptors cannot be read produces
   `not_checked: socket owner not readable`, not a guessed process. A missing
   gateway feed leaves the provider unknown and says so.
6. No code opens a network listening socket, captures packets, reads packet
   payloads or blocks a process.
