# Photophore scanner sensor

Finds what is on your network, what changed since the last run, and which
AI services answer without authentication. Sends signed events to the
Photophore ingest app. Python standard library plus the `nmap` binary.

## What a run does

1. Discovery: host discovery and a SYN scan of the top 1000 TCP ports plus
   the AI ports in `extra_ports`, over `scope.include`, minus `scope.deny`.
   A SYN scan never completes a connection.
2. Service detection: `nmap -sV --version-light` on each host's open ports,
   minus its `no_probe` ports.
3. AI service checks: read-only GETs from `checks/*.toml` on HTTP-like and
   AI ports, minus `no_probe` ports. No credentials, no redirects, a 4 s
   timeout and a 512 KB body cap.
4. Diff against the last run (the first run is the baseline) and queue the
   events in a local outbox.
5. Push the outbox to the hub in signed batches. Events that do not get
   through wait for the next run.

Each phase also sends a `scan.run` event, so the hub's scan ledger shows
what was probed, when, and how many results came back.

## Events

| Kind | When |
|---|---|
| `scan.run` | Each phase of each run (feeds the scan ledger) |
| `scan.host` | First run: one per host |
| `scan.diff` | Host new or gone, port opened or closed, service changed, auth lost, models added or removed, a model digest moved, the MCP tool list changed, AI version changed, finding resolved |
| `ai.exposure` | AI service found, and each finding (no auth, unauthenticated MCP tools, open signup, info leak) |
| `sensor.health` | End of each run |

Text a remote host controls (banners, versions, model names) goes only in
`data` fields named `raw_*`, never in `summary` or `target`.

## Install (Debian 13 LXC)

```sh
apt-get install --no-install-recommends nmap python3 ca-certificates
useradd --system --home /var/lib/photophore-scanner --shell /usr/sbin/nologin photophore
mkdir -p /opt/photophore-scanner /etc/photophore-scanner /var/lib/photophore-scanner
# copy photophore_scanner/, checks/ and deploy/ to /opt/photophore-scanner
install -m 600 -o photophore -g photophore key /etc/photophore-scanner/key
install -m 640 -o root -g photophore scanner.toml /etc/photophore-scanner/scanner.toml
chown photophore:photophore /var/lib/photophore-scanner
cp /opt/photophore-scanner/deploy/photophore-scanner.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now photophore-scanner.timer
```

The key comes from the hub's Sensors page, which shows it once. Register
the sensor with the CT's address as its only source.

The service runs as `photophore` with `CAP_NET_RAW` and `CAP_NET_ADMIN`
only, at nice 10, idle IO class, `CPUQuota=50%` and `MemoryMax=256M`.

## Commands

```sh
cd /opt/photophore-scanner
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.5
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml push
systemctl start photophore-scanner     # one run now
journalctl -u photophore-scanner
```

## Adding a check

Add a `[[check]]` block to a file in `checks/`. Use read-only GET paths
only; a test fails on paths that look like they generate, pull, load or
free anything. Put a specific check before a generic one: the first
`identify` that matches wins.

`identify` matches a 200 JSON object by `json_keys` or `json_equals`. It
can also match without a JSON body: `status` takes one code or a list
instead of the default 200, `content_type_contains` needs a substring in
Content-Type, and `header_contains` needs a substring in a named
response header. Use these only on a shape that belongs to the service.

Current checks: llama-swap, Open WebUI, Ollama, ComfyUI, LM Studio,
koboldcpp, LocalAI, text-generation-webui, llama.cpp server, vLLM,
MCP over HTTP (`mcp-http`) and a last generic OpenAI-compatible match.
`mcp-http` has three shapes: a 405 with `Allow: POST` on `/mcp` (the
streamable transport refuses GET), a 200 `text/event-stream` on `/sse`,
and a 401 or 403 on `/sse`, which names the server but raises no finding.
For an endpoint that is not pinned to authentication, the scanner sends one
`initialize` and one `tools/list`, stores a hash per tool, and never calls a
tool. If it gets a tool list, it raises a high finding: an unauthenticated MCP
endpoint can execute tools. A change after the first list is one medium
event. Ollama model names carry their digest, so a moved tag is a medium
event even when the name stays the same.
Jan is not a separate check: its local API is the OpenAI and llama.cpp
shape, so the last two checks cover it.
