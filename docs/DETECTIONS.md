# Detection rules

A finding says that something is open or that something changed. A detection rule
says how to see somebody use it. The finding page shows the rules that fit, under
"How to detect an attack".

The rules are in [Sigma](https://sigmahq.io/) form in the `detections/` folder.
They are written for Photophore and have the same licence, Apache-2.0. The hub
runs no rule and reads no log. Convert a rule for your own log system, for example
with `sigma-cli`.

## Status

Every rule has the status `experimental`. A test checks the structure of each
file, and `sigma check` found no errors on 2026-12-23. No rule has run on a real
event log yet. Try a rule on your own logs before you let it wake somebody.

## The rules

| Rule file | What it sees | Log source | Level | ATT&CK |
|---|---|---|---|---|
| `ai_server_wildcard_bind` | An AI server that starts on every interface | Process start | medium | None |
| `ai_api_management_from_network` | Another device pulls, creates or deletes a model | Proxy access log | medium | T1190 |
| `ai_api_unknown_caller` | An unknown address uses a model | Proxy access log | low | T1496 |
| `proxmox_api_token_change` | An API token is created or changed | Proxmox VE access log | medium | T1098 |
| `proxmox_token_without_privsep` | `pveum` turns privilege separation off | Process start | high | T1098 |
| `agent_config_file_written` | A write to an agent's instructions or settings | File events | low | None |
| `decoy_address_contacted` | A connection to a decoy | Firewall or flow log | high | T1046 |
| `mcp_server_package_runner` | `npx`, `uvx` or a similar tool starts an MCP server | Process start | informational | None |
| `web_admin_page_opened` | An admin page answers another device | Web access log | low | T1190 |
| `web_private_file_served` | A server gives out `.git`, `.env` or a dump | Web access log | high | T1552.001 |

"None" means that no ATT&CK technique describes what the rule sees. A server that
binds every interface is a mistake and not an attack step.

## Before a rule works

- **Access log.** Ollama, llama.cpp and similar servers write no complete access
  log. Put a reverse proxy in front and log the real client address.
- **Process start.** You need full command lines, from auditd `execve` records or
  Sysmon for Linux.
- **File events.** Sysmon for Linux reports a file that is created. For an edit in
  place, add auditd watches on the paths in the rule.
- **Your own lists.** `ai_api_unknown_caller` needs `known_ai_callers` and
  `decoy_address_contacted` needs `decoy_addresses`. They are Sigma placeholders:
  fill them when you convert the rule.

## What the rules do not see

- A bind that comes from a configuration file or from `OLLAMA_HOST`. The host
  sensor reads the real listener.
- The privilege separation of a token that somebody makes in the Proxmox web
  interface. The access log has no request body.
- The tool list of an MCP server. No standard log has it. The rule sees the start
  of a server that can load new code each time.
- The use of one certain CVE. The rules show use of the open service.

Many findings have no rule, for example a missing backup or an account without a
second factor. The page then says "No log source for this".
