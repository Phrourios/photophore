# Photophore host sensor

The host sensor reports AI exposure that a network scan cannot see: which
process listens on all interfaces, which ports Docker publishes, what UFW
allows, and which agent instruction files changed. Install it on the machine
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
| `docker` | `true` | Read running containers over the unix socket |
| `docker_socket` | `/var/run/docker.sock` | Path of that socket |
| `ufw` | `true` | Read the UFW rules. Needs root |
| `ai_ports` | 10 common AI ports | Ports that count as AI services |
| `agent_watch` | `true` | Watch agent files |
| `agent_homes` | `["/home/*", "/root"]` | Home folders to watch |
| `agent_watch_max` | `1000` | Stop after this many files |
| `max_outbox` | `20000` | Events kept while the hub is away |

## What a pass reads

| Source | What the sensor takes from it |
|---|---|
| `/proc/net/tcp`, `/proc/net/tcp6` | Listening TCP sockets, bind address and owning process |
| Process list | AI processes (`ollama`, `llama-server`, `llama-swap`, `lms`, `vllm`, `open-webui`, `comfyui`, `jupyter`): uid, ports and arguments with secrets redacted |
| Process environments | Variable names that contain `KEY`, `TOKEN`, `SECRET`, `PASSWORD` or `CREDENTIAL`. Never the values |
| Docker socket | Running containers and their published ports |
| `ufw status` | If UFW is active, and which rules allow AI ports |
| Agent files under each home | A hash, a size and a modified time. Never the contents |

The agent files are `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, the
Claude, Codex, Cursor, Gemini, OpenCode and OpenClaw configs, project
instruction files under `projects/*` and `src/*`, and skill files. The first
pass writes a baseline.

The sensor follows a link to an agent file, as an agent does. It does not read a
private file of another owner through a link. It reports that link as a low
finding.

## Events

| Kind | Severity | When |
|---|---|---|
| `host.inventory` | info | Every pass: listener and process counts, secret variable names, Docker and UFW state, raw listener and process lines |
| `host.exposure` | high | A wildcard listener (`0.0.0.0`, `::`) on an AI port or owned by an AI process |
| `host.exposure` | high | Docker publishes an AI port on all interfaces |
| `host.exposure` | medium | UFW allows an AI port |
| `host.exposure` | medium | An agent file was added, changed or removed |
| `host.exposure` | medium | An agent file is too large to hash, or the watch reached `agent_watch_max` |
| `host.exposure` | low | An agent file links to a private file of another owner |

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
| `agent-file-too-large` | Agent file over 256 KiB |
| `agent-link-not-followed` | Link to another owner's private file |
| `agent-watch-capped` | File limit reached |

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
- The sensor does not hash files over 256 KiB. It reports them.
- An agent file finding closes by itself when the file has the hash again that it
  had before the first change. After a change that you made, resolve it yourself.

## Next steps

- [AI activity sensor](https://docs.photophore.dev/sensors/ai-activity/), for
  who called a local model
- [Agent and swarm defense](https://docs.photophore.dev/AGENT-SWARM/)
