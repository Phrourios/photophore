# Agent and swarm defense

An attacker can run several AI agents at once and do work that used to need a
team. Photophore helps you find what such agents look for on a local network:
open AI services, MCP tools without a login, and agent instruction files they can
edit. This page lists the signals, how to turn them on, and what they miss.

## Turn on the signals

1. Install the [scanner](sensors/scanner.md) to find AI services and MCP
   endpoints that need no login.
2. Pin the MCP tools you trust with `mcp-approve`. A later change is then a high
   event.
3. Install the [host sensor](sensors/host.md) on each machine that runs agents.
4. Put a [honeypot](sensors/honeypot.md) on its own address and plant a decoy
   key.
5. If you run llama-swap, add the [AI activity sensor](sensors/ai-activity.md)
   to see which process called a model.

## What changes with agents

| Pattern | What it looks like |
|---|---|
| Compressed time | Recon, a first action and cleanup arrive seconds apart, where a person takes hours |
| Many identities | Parallel workers use many sessions, user agents and source ports, so a count per address misses the pattern |
| Persistence in instructions | A small edit to `AGENTS.md`, `CLAUDE.md` or an MCP config changes what an agent does later, with no new binary |
| Tool drift | An MCP server adds or changes a tool after you approved it, and the next agent session can use it |

## Signals Photophore collects

| Signal | Source | What it proves |
|---|---|---|
| AI service exposure | Scanner | A model, agent console or MCP endpoint answers on this network, and if it requires a login |
| MCP tool list | Scanner | The tools an endpoint offers, each stored as a hash |
| Agent file hash | Host sensor | An instruction, config or skill file was added, changed or removed |
| Decoy tool calls | Honeypot | A client called a fake MCP tool or used a decoy key |
| Model caller | AI activity sensor | Which process or address called a model on llama-swap, with a confidence level |

## How the checks stay safe

- The scanner reads `tools/list` and never sends `tools/call`, so it cannot run a
  tool while it checks one.
- Probes are read only. They send no credentials and follow no redirects.
- Each request has a timeout, and web checks have a request limit per host.
- The host sensor sends a hash, a size and a modified time for an agent file. It
  never sends the contents.
- Each outbound call from the hub appears in the egress ledger.

## Limits

- Photophore does not see process history, credential reads or memory on a
  machine, or how sub-agents work inside one host. You need an endpoint agent for
  that.
- It does not read packets, TLS contents or prompt text.
- It cannot tell if a model's output is true or safe.
- It reports each signal as its own finding. For example, it does not link an
  agent file change to later network traffic. You can group related findings in a
  [case](CASES.md).

## Next steps

- [Scanner sensor](sensors/scanner.md)
- [Honeypot sensor](sensors/honeypot.md)
- [Roadmap](ROADMAP.md)
