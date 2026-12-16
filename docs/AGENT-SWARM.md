# Agent and swarm defense

An agent swarm is several AI agents, or one agent driving many workers, doing
work that used to need a team. The attack does not need a new exploit. It
needs speed, many identities, and a place to persist.

Photophore watches the parts a network sensor can see. It does not pretend to
see the endpoint.

## What changes with agents

Four patterns matter for a local network:

1. **Compressed time.** Recon, a first action and cleanup arrive close
   together. A human scan leaves hours between steps; an agent leaves
   seconds.
2. **Many identities.** Parallel workers use many sessions, user agents and
   source ports. A count per address hides the pattern; a count per campaign
   would show it.
3. **Persistence in instructions.** An agent obeys files such as `AGENTS.md`,
   `CLAUDE.md` and MCP configuration. A small edit changes later behaviour
   without a new binary.
4. **Tool drift.** An MCP server can add or change a tool after it was
   approved. The next agent session inherits the new capability.

## Signals Photophore collects

| Signal | Source | What it proves |
|---|---|---|
| AI service exposure | scanner | A model, agent console or MCP endpoint answers on this network, and whether it requires authentication |
| MCP tool list | scanner | The tools an endpoint advertises, each hashed as a full object, read without calling any tool |
| Agent config hash | host sensor | An instruction, config or skill file was added, changed or removed; contents are never sent |
| Decoy tool calls | decoy | An agent called a fake MCP tool or used a decoy key |

On a 2026-07-28 server the scanner reads `tools/list` once, with the
protocol version and client identity in the request headers and `_meta`.
Older servers get `initialize` then `tools/list`. It never calls
`tools/call`, so it cannot execute a tool while checking one. The host sensor
sends a hash, a size and an mtime, not the file.

## What it does not see

- Process lineage, credential reads and memory on the endpoint.
- Sub-agent tempo inside one host.
- Raw packets, TLS contents or prompt text.
- Whether a model output is truthful or safe.

Those need an endpoint agent or a packet sensor. Photophore can correlate
their facts later, but it does not claim them today.

## Rules that keep the check safe

- Read-only probes, no redirects, no credentials.
- A fixed request budget and a timeout per host.
- No tool execution, no shell, no file upload.
- Hashes only for agent files; no contents in events or logs.
- Every outbound call appears in the egress ledger.

## Roadmap

v0.3 adds model inventory and first-seen egress. v0.4 adds swarm signals that
need more than one observation: an agent config change followed by a new
egress pair, an MCP tool change followed by a call to that tool, and a decoy
tool call correlated with a scanner finding on the same host. Each needs two
signals to fire, so a single noisy event does not page anyone.

See [ROADMAP.md](ROADMAP.md) for targets and [PLATFORM.md](PLATFORM.md) for the
platform rules.

## Local model service origin, 2026-12-16

Dated note: the design in [Local AI activity origin](design/local-ai-activity.md)
adds an optional sensor on the model host for the origin of local model API
calls, loads and swaps. It covers clients of configured local model
services. It does not see general endpoint lineage, sub-agent identity
without claims, or whether a model output is safe. It is design only while
the Phase 0 gates are open.
