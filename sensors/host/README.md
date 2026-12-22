# Photophore host sensor

Some exposure is invisible from the network. A scanner sees an open port, but
not whether the process behind it binds `0.0.0.0`, whether Docker published a
port past the host firewall, which environment holds an API key, or what UFW
actually allows. This sensor runs on the machine that hosts the AI stack and
reads that local state.

It runs one pass, queues events in a local outbox, and pushes them to the
Photophore ingest app as signed batches. Python standard library only, 3.11
or later.

## What a pass reads

1. Listening TCP sockets from `/proc/net/tcp` and `/proc/net/tcp6`, with the
   bind address and the owning PID when it resolves from `/proc/<pid>/fd`.
   A wildcard bind (`0.0.0.0`, `::`) is a finding.
2. AI processes. It matches argv against `ollama`, `llama-server`,
   `llama-swap`, `lms`, `vllm`, `open-webui`, `comfyui` and `jupyter`, and
   reports the argv, the uid and the ports each one listens on.
3. Secret-looking environment variable NAMES only, from every process the
   kernel lets the sensor read. A name qualifies if it contains `KEY`,
   `TOKEN`, `SECRET`, `PASSWORD` or `CREDENTIAL`. Values are never read into
   an event.
4. Docker. When `/var/run/docker.sock` is readable, it lists running
   containers and their published ports over the unix socket with
   `http.client`, no docker CLI. A publish on `0.0.0.0` or `::` is a finding.
5. UFW. As root it runs `ufw status` with `subprocess` and no shell. It
   reports whether UFW is active and which allow rules cover AI ports. It
   skips this step cleanly when not root.
6. Agent instruction and configuration files, hash only. It hashes a fixed,
   bounded path set under each home: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
   `.mcp.json`, the Claude, Codex, Cursor, Gemini, OpenCode and OpenClaw
   configs, project instruction files under `projects/*` and `src/*`, and
   skill files. It never reads a file into an event. The first pass writes a
   baseline; a later add, change or removal is a finding. A link is followed,
   as an agent does, but not to a private file of another owner: that link is
   a low finding.

## Events

| Kind | Severity | When |
|---|---|---|
| `host.inventory` | info | Every pass: listener and process counts, secret env names, Docker and UFW state, raw listener and process lines |
| `host.exposure` | high | Wildcard listener on an AI port or owned by an AI process |
| `host.exposure` | high | Docker publishes an AI port on every interface |
| `host.exposure` | medium | UFW allows an AI port |
| `host.exposure` | medium | Agent instruction or config file added, changed or removed |

A wildcard listener or publish on a port that is not an AI port stays in
`host.inventory` only. Flagging ssh, rpc and ephemeral ports is noise.

Every `host.exposure` event carries `data.fix` as plain text and a short
`data.code` (`wildcard-bind`, `docker-wildcard-publish`, `ufw-ai-allow`,
`agent-config-changed-<hash>`, `agent-config-removed-<hash>`). The hub
keeps one finding per file and drops the hash from the finding key (rules
version 5). Suppressing a file's finding accepts the changes seen so far; the
next change opens it again.

`host.inventory` carries `data.exposures`: for each check that ran, the targets
it found (`wildcard-bind`, `docker-wildcard-publish`, `ufw-ai-allow`). The hub
resolves an open finding of this host when its check ran and its target is no
longer listed. A check that did not run is absent from the map.

Local process text goes in `data.raw_listeners` and `data.raw_processes`,
capped at 4096 characters each.

## Why it runs as root

`/proc/<pid>/environ` of another user and `ufw status` both need root. The
sensor reads them and nothing else.

This is an exception to rule S5 (least privilege). Rule S4 (one way) still
holds: the sensor exposes no API, reads local state only, and its only
outbound connection is the signed push to the hub. The unit drops every
capability, sets `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome=read-only`, `PrivateTmp`, `SystemCallFilter=@system-service` and
makes only the state directory writable. It does not set
`ProtectProc=invisible`, because it must see other users' processes.

## Install (systemd host)

```sh
apt-get install --no-install-recommends python3 ufw
mkdir -p /opt/photophore-host-sensor /etc/photophore-host-sensor /var/lib/photophore-host-sensor
# copy photophore_host/ and deploy/ to /opt/photophore-host-sensor
install -m 600 key /etc/photophore-host-sensor/key
install -m 640 host.toml /etc/photophore-host-sensor/host.toml
cp /opt/photophore-host-sensor/deploy/photophore-host-sensor.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now photophore-host-sensor
```

Register the sensor on the hub's Sensors page with kind `host` and the
machine's address as its only source. The page shows the key once.

If you change `state_dir`, change `ReadWritePaths` in the unit to match. The
unit makes no other path writable.

## Commands

```sh
cd /opt/photophore-host-sensor
python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml run    # one pass
python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml push   # resend the outbox
python3 -m photophore_host --config /etc/photophore-host-sensor/host.toml loop   # what the unit runs
journalctl -u photophore-host-sensor
```

## Limits

- It sees the host network namespace only. A container with its own network
  stack shows through Docker's port list, not through `/proc/net`.
- UFW state is a reading, not proof: a published Docker port can bypass UFW
  rules on some setups. That is why the Docker check exists next to it.
- It reports names, never values. v0.1 has no way to verify a key is live.
- The agent file watch keeps hashes, sizes and mtimes. It does not store or
  send file contents, and it skips symlinks and files over 256 KiB. A change
  stays open until you resolve or suppress it; the sensor does not approve
  new content.
- It sends nothing to anything except the hub.
