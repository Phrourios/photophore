# Photophore host sensor

The host sensor reports AI exposure that a network scan cannot see: which
process listens on all interfaces, which ports Docker publishes, what UFW
allows, and which files and systemd units that agents obey changed. Install it on the machine
that runs your AI stack. It needs Python 3.11 or later and no other package.

## Install

1. On the hub, open **Sensors** and register a sensor of kind `host`. Use the
   machine's address as its only source. The page shows the key once.
2. Create the folders.

    ```sh
    mkdir -p /opt/photophore-host-sensor /etc/photophore-host-sensor /var/lib/photophore-host-sensor
    ```

3. Copy `photophore_host/` and `deploy/` to `/opt/photophore-host-sensor`.
4. Copy `host.example.toml` to `host.toml` and set `hub_url` and `ca_file`. Save
   the key in a file named `key`, then install both.

    ```sh
    install -m 600 key /etc/photophore-host-sensor/key
    install -m 640 host.toml /etc/photophore-host-sensor/host.toml
    ```

5. Start the service.

    ```sh
    cp /opt/photophore-host-sensor/deploy/photophore-host-sensor.service /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now photophore-host-sensor
    ```

If you change `state_dir`, change `ReadWritePaths` in the unit to match. The
unit makes no other path writable.

## Commands

Run these as root from `/opt/photophore-host-sensor`:

```sh
python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml run
```

| Command | Use |
|---|---|
| `run` | One pass |
| `push` | Send the queued events again |
| `loop` | Repeat each `interval_s`. The unit runs this |

To read the log:

```sh
journalctl -u photophore-host-sensor
```

## Settings

| Setting in `[host]` | Example value | Meaning |
|---|---|---|
| `interval_s` | `900` | Seconds between passes |
| `docker` | `true` | Read running containers and their published ports over the unix socket; also lists running containers for Automations when `automations` is on |
| `docker_socket` | `/var/run/docker.sock` | Path of that socket |
| `ufw` | `true` | Read the UFW rules. Needs root |
| `ai_ports` | 10 common AI ports | Ports that count as AI services |
| `agent_watch` | `true` | Watch agent files |
| `agent_homes` | `["/home/*", "/root"]` | Home folders to watch |
| `agent_watch_max` | `8000` | Stop after this many files |
| `agent_projects` | `["clients/*/*"]` | More project folders, as globs under a home |
| `agent_units` | `true` | Watch systemd units |
| `automations` | `true` | List jobs that start by themselves, and whether their code needs a model |
| `agent_writer` | `"off"` | `"fanotify"` records who wrote a file. Needs the drop-in |
| `max_outbox` | `20000` | Events kept while the hub is away |

## What a pass reads

| Source | What the sensor takes from it |
|---|---|
| `/proc/net/tcp`, `/proc/net/tcp6` | Listening TCP sockets, bind address and owning process |
| Process list | AI processes (`ollama`, `llama-server`, `llama-swap`, `lms`, `vllm`, `open-webui`, `comfyui`, `jupyter`): uid, ports and arguments with secrets redacted |
| Process environments | Variable names that contain `KEY`, `TOKEN`, `SECRET`, `PASSWORD` or `CREDENTIAL`. Never the values |
| Docker socket | Running containers, their published ports and container config for Automations: name, image, label names, compose project, entrypoint and command signs, environment variable names and mount paths. Never env values or file contents |
| `ufw status` | If UFW is active, and which rules allow AI ports |
| Agent files under each home and in `/etc` | A hash, a size and a modified time. Never the contents |
| systemd unit files | A hash, the unit name and the path of the program. Never arguments |

## Model header readers

The sensor includes bounded header readers for GGUF and safetensors files in
`sensors/host/photophore_host/modelheaders.py`. The module uses only the
standard library. It reads metadata and never loads tensor data into memory.
A malformed, absurd or truncated file returns a result with a clear `error`
value instead of raising.

| Reader | Returns |
|---|---|
| `read_gguf` | Format version, tensor count, metadata key count, architecture, name, file type, quant type, parameter count when present, chat template SHA-256, tokenizer metadata SHA-256, config SHA-256, size and streamed whole-file SHA-256 |
| `read_safetensors` | Header length, tensor count, dtype set, total tensor bytes, sorted `__metadata__` keys, declared quant type, chat template SHA-256 from `tokenizer_config.json` and config SHA-256 from `config.json` |

The chat template bytes are hashed and the template text is never stored or
returned. The safetensors reader reads only the 8-byte header length and the
JSON header, with a 16 MiB header cap. The GGUF reader caps the header at
32 MiB, strings at 4 MiB, metadata keys at 4096, array items at 1,000,000 and
tensors at 100,000.

The readers are not called by a sensor pass yet. They are the interface for
the next Phase 2 work: the `model.artifact` event and `model_approvals`
table, distinct findings, deployed mismatch, signature verification, ML-BOM
export and static checks. See
[AI integrity design](https://github.com/Phrourios/photophore/blob/master/docs/design/ai-integrity.md).

## Model header readers

The sensor includes bounded header readers for GGUF and safetensors files in
`sensors/host/photophore_host/modelheaders.py`. The module uses only the
standard library. It reads metadata and never loads tensor data into memory.
A malformed, absurd or truncated file returns a result with a clear `error`
value instead of raising.

| Reader | Returns |
|---|---|
| `read_gguf` | Format version, tensor count, metadata key count, architecture, name, file type, quant type, parameter count when present, chat template SHA-256, tokenizer metadata SHA-256, config SHA-256, size and streamed whole-file SHA-256 |
| `read_safetensors` | Header length, tensor count, dtype set, total tensor bytes, sorted `__metadata__` keys, declared quant type, chat template SHA-256 from `tokenizer_config.json` and config SHA-256 from `config.json` |

The chat template bytes are hashed and the template text is never stored or
returned. The safetensors reader reads only the 8-byte header length and the
JSON header, with a 16 MiB header cap. The GGUF reader caps the header at
32 MiB, strings at 4 MiB, metadata keys at 4096, array items at 1,000,000 and
tensors at 100,000.

The readers are not called by a sensor pass yet. They are the interface for
the next Phase 2 work: the `model.artifact` event and `model_approvals`
table, distinct findings, deployed mismatch, signature verification, ML-BOM
export and static checks. See
[AI integrity design](https://github.com/Phrourios/photophore/blob/master/docs/design/ai-integrity.md).

## Agent files

The list is in [`agentpaths.py`](https://github.com/Phrourios/photophore/blob/master/sensors/host/photophore_host/agentpaths.py).
It covers instructions, settings, hooks, MCP servers, commands, sub-agents,
rules, plugins, extensions and skills of Claude Code, Codex, Gemini CLI, Cursor,
OpenCode, Pi, Windsurf, VS Code, Copilot, Zed, Goose, OpenClaw, Qwen Code, Kiro,
Crush, Factory, Continue, Cline and Roo Code.

The sensor looks in each home, in `/etc`, and in project folders. It does not
search a whole home. It finds a project in three ways:

- The folder is directly in `projects`, `src`, `code`, `dev`, `repos`, `git` or
  `workspace`.
- Claude Code, Codex, Gemini CLI or Pi lists the folder in its own file.
- You name it in `agent_projects`.

The first pass writes a baseline. After an upgrade, files that the old version
did not watch join the baseline and open no finding. The example config of 0.4.0
set `agent_watch_max = 1000`. Delete that line or raise it if the sensor reports
that it reached the cap.

Files such as `.claude.json` also hold counters and history. For these the
sensor hashes only MCP servers, hooks, permissions and project trust.
`data.hash_of` is then `selected`. To name a risk, the sensor compares the parts
of a settings file on this machine. It sends counts, never a name or a value.

The sensor follows a link to an agent file, as an agent does. It does not read a
private file of another owner through a link. It reports that link as a low
finding.

## Severity of a change

| Severity | Change |
|---|---|
| high | An agent can now act without asking, for example `bypassPermissions` |
| medium | A new hook, MCP server, plugin, permission or trusted project, with any writer |
| medium | A change to instructions, a skill, a command or a hook script |
| medium | A settings change by an unknown program |
| low | An agent changed its own settings and gained nothing from it |
| low | A project folder with agent files appeared or was deleted |

A hook in a new project makes that finding medium. A new skill, or more than five
changed files in one skill, is one finding.

## systemd units

A timer can start an agent again after a session ends. On a machine with agent
files, the sensor also reads unit files:

| Units | Added or changed | Removed |
|---|---|---|
| All services, timers, paths and sockets in a user's unit folders | medium | low |
| Units in `/etc` and `/usr/local` that start an agent | medium | low |
| Units in `/usr/lib` that start an agent | low | No event |
| Timers from `systemd-run` | medium when added | No event |
| Services from `systemd-run` that start an agent | low when added | No event |

A user can write to the user folders without root, so every change there counts.
Package updates write to `/usr/lib`, so those are low. The sensor ignores a system
unit that starts no agent. It finds an agent in the command, or in a script of up
to 64 KiB that the command names. Turning a user unit on or off is low.

## Workstation schedule parsers

`sensors/host/photophore_host/launchd.py` reads macOS launchd job plists and
`taskscheduler.py` reads Windows Task Scheduler job XML with bounded parsers.
Both produce the same automation records and code signs as the systemd and cron
collectors, and never store arguments, environment values, prompts or file
contents. They are not called by a sensor pass yet, so Linux collection is
unchanged. Fixtures and tests are in `tests/fixtures/workstations/` and
`tests/test_workstation_schedules.py`.

## Which program wrote the file

The writer is `unknown` unless you turn this on. Linux tells a program who
writes a file only if it holds `CAP_SYS_ADMIN`, the widest capability. With the
drop-in, someone who takes over the sensor gets more power than without it.
Decide if the answer is worth that.

It needs Linux 5.15 or later. Set `agent_writer = "fanotify"` in `host.toml`, then:

```sh
cp -r /opt/photophore-host-sensor/deploy/photophore-host-sensor.service.d /etc/systemd/system/
systemctl daemon-reload && systemctl restart photophore-host-sensor
```

`data.writer` then holds the executable, the uid, the executables of the parents,
and the agent that started it, if one did. It never holds arguments.
`agent_writer` in `host.inventory` says if the source works.

What the record does not tell you:

- **A short program is `unknown`.** `cp`, `mv` or a one-line shell script ends
  before the sensor can read it. In a test, 0 of 25 one-line writes had a name.
- **A name is not proof.** Anyone can copy a program to `~/.local/share/claude`.
  An agent that follows a hostile prompt is still the real agent. So a known
  writer lowers a finding only when the change gives no new power.
- **An agent inside Node or Python has a weaker name.** It comes from the script
  path, which the process can change. The event says `agent_via: script`, and the
  finding stays medium. Gemini CLI and Pi are examples.
- A write in a folder made since the last pass is `unknown`.

The audit log can also name a writer, but only with `auditd` and your own rules.
The sensor does not read it.

## Cost

Measured on 2026-12-23 on a workstation with one home, 73 projects, 3,657 agent
files (100 MB) and 71 units, without the writer source:

| | First pass | Later passes |
|---|---|---|
| Time | 1.2 to 2.0 s | 0.3 to 0.5 s |
| CPU | 0.6 to 1.2 s | 0.3 to 0.5 s |

Peak memory was 36 MB and the state file 0.8 MB. A `.claude.json` of 6 MB raised a
pass to 85 MB in another test, so the limit for such a file is 4 MiB. The unit's
`CPUQuota=25%` makes a pass take up to four times as long.

## Events

| Kind | Severity | When |
|---|---|---|
| `host.inventory` | info | Every pass: listener and process counts, secret variable names, Docker and UFW state, raw listener and process lines |
| `host.exposure` | high | A wildcard listener (`0.0.0.0`, `::`) on an AI port or owned by an AI process |
| `host.exposure` | high | Docker publishes an AI port on all interfaces |
| `host.exposure` | medium | UFW allows an AI port |
| `host.exposure` | low to high | An agent file or unit was added, changed or removed. See [severity](#severity-of-a-change) |
| `host.exposure` | medium | An agent file is too large to hash, or the watch reached `agent_watch_max` |
| `host.exposure` | low | An agent file links to a private file of another owner |
| `host.automation` | info | A job that starts by itself, its schedule and model signs, including a running container read over the Docker socket |

A wildcard listener on another port, such as ssh, stays in `host.inventory` and
opens no finding.

Each `host.exposure` event carries a plain-text `data.fix` and a `data.code`:

| Code | Meaning |
|---|---|
| `wildcard-bind` | Listener on all interfaces |
| `docker-wildcard-publish` | Docker port on all interfaces |
| `ufw-ai-allow` | UFW rule for an AI port |
| `agent-config-changed-<hash>` | Agent file added or changed |
| `agent-config-removed-<hash>` | Agent file removed |
| `agent-folder-changed` | New skill, or many changes in one folder |
| `agent-folder-removed` | Folder with agent files deleted |
| `agent-project-new` | First sight of a project with agent files |
| `agent-unit-changed` | Unit added, changed, enabled or disabled |
| `agent-unit-removed` | Unit removed |
| `agent-file-too-large` | Agent file over 2 MiB, or 4 MiB for a file with history |
| `agent-link-not-followed` | Link to another owner's private file |
| `agent-watch-capped` | Limit of files, 500 projects or 1,000 units reached |
| `ai-automation` | Active job that starts an agent or can call a model |

An agent file event also carries `sha256`, `previous_sha256`, `change`, `agent`,
`role`, `risks`, `power` and `writer`. When a file has its earlier contents again,
`sha256` equals the `previous_sha256` of the first change.

The hub keeps one finding per agent file. If you suppress it, you accept the
changes seen so far, and the next change opens it again.

`host.inventory` carries `data.exposures`, the targets each check found. The hub
closes a listener, Docker, UFW, file size, link or file cap finding when its
check ran and no longer lists the target. A check that did not run closes
nothing: when the walk stops at `agent_watch_max`, the size and link checks are
left out. `data.raw_listeners` and
`data.raw_processes` hold local process text, 4096 characters each at most.

## Why it runs as root

Another user's `/proc/<pid>/environ` and `ufw status` both need root. The unit
keeps three capabilities (`CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH` and
`CAP_NET_ADMIN`) and drops the others. It also sets `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp` and
`SystemCallFilter=@system-service`. It does not set `ProtectProc=invisible`,
because the sensor must see other users' processes.

The sensor opens no port. Its one outbound connection is the signed push to the
hub.

## Limits

- The sensor sees the host network namespace only. It sees a container with its
  own network through Docker's port list.
- UFW rules do not prove that a port is closed. A published Docker port can
  bypass UFW, so the sensor checks both.
- The sensor reports secret variable names. It cannot tell if a key still works.
- The sensor does not hash an agent file over 2 MiB. It reports it.
- It misses agent files in a project that it does not know, and in `node_modules`,
  virtual environments and `models` folders.
- It reads cron and the scripts of jobs for signs of a model only. It does not
  watch shell profiles.
- It reads running containers over the Docker socket when `docker` and
  `automations` are on: entrypoint, command, labels, environment variable names
  and mount paths only. It does not read files inside a container image or
  automation platforms such as n8n. A missing or unreadable socket stays on
  the gaps list and closes no container finding.
- It compares states between passes. A change that is undone within one
  `interval_s` leaves no event.
- A finding about a changed file or unit closes by itself when the file has the
  hash again that it had before the first change. After a change that you made,
  resolve it yourself.

## Next steps

- [AI activity sensor](https://docs.photophore.dev/sensors/ai-activity/), for
  who called a local model
- [Agent and swarm defense](https://docs.photophore.dev/AGENT-SWARM/)
