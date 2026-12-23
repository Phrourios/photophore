# Photophore scanner sensor

The scanner tells you which hosts and services are on your network, what
changed since the last run, and which AI services answer without a login.
Install it on one machine that can reach the network you want to watch. It
sends signed events to the hub and needs Python 3 plus, for the default
engine, `nmap`.

To try it on one machine first, follow the
[Quickstart](https://docs.photophore.dev/QUICKSTART/).

## Install on Debian 13

1. On the hub, open **Sensors** and register a sensor of kind `scanner`. Use
   the scanner machine's address as its only source. The page shows the key
   once.
2. Install the packages. Photophore does not ship `nmap`. Skip the second
   command if you plan to use the native engine.

    ```sh
    apt-get install --no-install-recommends python3 ca-certificates
    apt-get install --no-install-recommends nmap
    ```

3. Create the user and the folders.

    ```sh
    useradd --system --home /var/lib/photophore-scanner --shell /usr/sbin/nologin photophore
    mkdir -p /opt/photophore-scanner /etc/photophore-scanner /var/lib/photophore-scanner
    chown photophore:photophore /var/lib/photophore-scanner
    ```

4. Copy `photophore_scanner/`, `checks/` and `deploy/` to
   `/opt/photophore-scanner`.
5. Copy `scanner.example.toml` to `scanner.toml`. Set `hub_url`, `ca_file` and
   `scope.include`. Save the key in a file named `key`, then install both.

    ```sh
    install -m 600 -o photophore -g photophore key /etc/photophore-scanner/key
    install -m 640 -o root -g photophore scanner.toml /etc/photophore-scanner/scanner.toml
    ```

6. Start the timer.

    ```sh
    cp /opt/photophore-scanner/deploy/photophore-scanner.{service,timer} /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now photophore-scanner.timer
    ```

The service runs as `photophore` with `CAP_NET_RAW` only, at nice 10, idle IO
class, `CPUQuota=50%` and `MemoryMax=256M`. `nmap` needs the capability for its
SYN scan. The native engine needs none.

## Commands

Start one run now and read its log:

```sh
systemctl start photophore-scanner
journalctl -u photophore-scanner
```

Run the other commands from `/opt/photophore-scanner`:

```sh
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.5
```

| Command | Use |
|---|---|
| `scope-check 192.168.1.5` | Say if an address is in scope |
| `push` | Send the queued events |
| `mcp-approve` | Pin the MCP tools from the last scan |
| `verify-checks` | Test the checks against their fixtures |

## What a run does

1. **Discovery.** The scanner finds hosts and SYN-scans the top 1000 TCP ports
   plus the AI ports in `extra_ports`. It covers `scope.include` minus
   `scope.deny`.
2. **Service detection.** It runs `nmap -sV --version-light` on open ports,
   minus `no_probe` ports.
3. **AI service checks.** It sends read-only requests from `checks/ai.toml` to
   HTTP-like and AI ports, minus `no_probe` ports. It sends no credentials,
   follows no redirects, waits 4 s and reads 512 KB at most.
4. **Web exposure checks.** It sends read-only GETs from `checks/web.toml` to
   HTTP and HTTPS services.
5. **Compare.** It compares the result with the last run and queues events in a
   local outbox. The first run is the baseline.
6. **Push.** It sends the outbox to the hub in signed batches. Events that do
   not get through wait for the next run.

## Settings

`scanner.example.toml` lists the full set with comments. You are most likely to
change these:

| Setting | Default | Meaning |
|---|---|---|
| `scope.include` | none | Networks the scanner can touch |
| `scope.deny` | `[]` | Addresses it must not touch. Wins over `include` |
| `[[scope.no_probe]]` | none | Ports to find by SYN scan only, with no connection |
| `scan.top_ports` | `1000` | Common ports for the `nmap` engine |
| `scan.extra_ports` | 11 AI ports | Ports to add to the list |
| `scan.max_rate` | `300` | Packets per second, 10 to 2000 |
| `scan.timing` | `3` | `nmap -T`, 1 to 4 |
| `scan.native` | `false` | Use the native engine |
| `scan.native_max_hosts` | `4096` | Refuse a larger scope, 1 to 65536 |
| `scan.web_checks` | `true` | Run the web exposure checks |
| `scan.web_opt_out` | `[]` | Skip `"192.168.1.20"` or `"192.168.1.20:8080"` |

## Choose an engine

Both engines use the same scope rules, checks, comparison and events.

| | `nmap` (default) | Native (`scan.native = true`) |
|---|---|---|
| Needs | The `nmap` binary and `CAP_NET_RAW` | Python only |
| Port scan | SYN scan, no completed connection | One completed TCP connection per port |
| Ports | Top ports plus `extra_ports` | Built-in common list plus `extra_ports` |
| Service detection | `-sV --version-light` | One GET `/`, one TLS handshake |
| `no_probe` ports | Found, then left alone | Skipped |

The native engine records the HTTP status, the Server header, six security
headers and the redirect target. From TLS it records the protocol, cipher,
certificate subject, issuer, SANs and expiry. It gives each service label a
fixed confidence:

| Confidence | Evidence |
|---|---|
| `0.9` | Banner or check rule |
| `0.7` | HTTP response |
| `0.6` | TLS handshake |
| `0.3` | Well-known port only |

The label names a service. It does not say that the service is vulnerable. The
evidence goes to the hub in the `scan.host` event under `raw_native`.

## Events

| Kind | When |
|---|---|
| `scan.run` | Each phase of each run, for the hub's scan ledger. `engine` is `nmap` or `native` |
| `scan.host` | First run: one per host |
| `scan.diff` | Host new or gone, port opened or closed, service changed, auth lost, models added or removed, a model digest moved, the MCP tool list changed, AI version changed, finding resolved |
| `ai.exposure` | AI service found, and each finding (no auth, unauthenticated MCP tools, open signup, info leak) |
| `web.exposure` | Web exposure check hit: code, path, short redacted evidence, severity, fix |
| `sensor.health` | End of each run |

Text that a remote host controls (banners, versions, model names) goes only in
`data` fields named `raw_*`, never in `summary` or `target`.

## Approve an MCP tool set

Approve the tools of an MCP server, and the scanner tells you when they change.

1. Run a scan. Without one, the command exits `2`.
2. Pin the tool set. `--target` limits it to one server. `--by` records who
   approved it (default `operator`).

    ```sh
    python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml \
      mcp-approve --target 192.168.1.20:8000 --by alex
    ```

A pin stores a hash of each tool and of its title, description, input and output
schemas and annotations. If a pinned server later offers a different set, each
scan raises a high `scan.diff` event with `change: "mcp-rugpull"` until you
approve the new set. Its data holds `approved_by` and `approved_at`. Without a
pin, a change raises one medium `mcp-tools-changed` event.

## AI service checks

| Fixture key | Check |
|---|---|
| `llama-swap` | llama-swap |
| `open-webui` | Open WebUI |
| `koboldcpp` | koboldcpp, with its own password flag |
| `ollama` | Ollama |
| `comfyui` | ComfyUI |
| `lm-studio` | LM Studio |
| `localai` | LocalAI |
| `text-generation-webui` | text-generation-webui |
| `llama.cpp-server` | llama.cpp server |
| `vllm` | vLLM |
| `mcp-http-405` | MCP over HTTP, streamable transport refusing GET |
| `mcp-http-sse` | MCP over HTTP, SSE transport without auth |
| `mcp-http-sse-auth` | MCP over HTTP, SSE transport requiring auth |
| `openai-compatible-key` | OpenAI-compatible API with a public model list and a required key |
| `openai-compatible` | Generic OpenAI-compatible API |

Jan has no check of its own. It serves the OpenAI and llama.cpp API, so those
checks find it.

On an MCP endpoint without a login, the scanner reads the tool list and stores a
hash per tool. It never calls a tool. On a server that speaks the 2026-07-28
protocol it sends one `tools/list` request, with the version in
`MCP-Protocol-Version` and the client identity in `_meta`. On an older server it
sends `initialize`, then `tools/list`. A tool list without a login is a high
finding, because anyone on the network can run those tools.

Ollama model names carry their digest. A moved tag is a medium event even when
the name stays the same.

## Web exposure checks

Each web check makes at most 2 GET requests and confirms a hit from the response
content. The scanner first requests a random path, so it does not report an app
that serves the same page for all paths. It sends 4 requests per second per host
at most, and 60 per host per scan by default. Evidence stops at 200 bytes. For
`.env` files it keeps variable names only.

The full list of checks, requests, proofs and fixes is in
[Web exposure checks](https://docs.photophore.dev/CHECKS-WEB/).

## Add a check

1. Add a `[[check]]` block to a file in `checks/`. Use read-only GET paths. A
   test fails on paths that look like they generate, pull, load or free
   anything.
2. Put a specific check before a generic one. The first `identify` that matches
   wins.
3. Add a `fixture` key and the file `fixtures/<fixture>.json` with a positive
   and a negative case. The negative case must produce no service, so change
   the identify shape as well as any version string.
4. Run the verifier from the repository root. It works offline and exits `0`
   when each check has a fixture and both cases pass.

    ```sh
    PYTHONPATH=sensors/scanner python3 -m photophore_scanner verify-checks \
      --checks-dir sensors/scanner/checks --fixtures-dir sensors/scanner/fixtures
    ```

`identify` matches a 200 JSON object by `json_keys` or `json_equals`. For a
service without a JSON body, use `status` (one code or a list),
`content_type_contains` or `header_contains`.

A fixture looks like this:

```json
{
  "check": "<fixture key>",
  "positive": {
    "routes": [
      {"method": "GET", "path": "/", "status": 404, "body": "404 page not found", "content_type": "text/plain"}
    ],
    "expect": {"service": "...", "version": "...", "auth": "...", "models": [], "findings": [], "mcp_tools": []}
  },
  "negative": {"routes": [], "expect": null}
}
```

A route matches an exact method and path. Use `json` in place of `body` to send
`application/json`. A `POST` route adds `"rpc": "initialize"` or
`"rpc": "tools/list"` to match the JSON-RPC method. An unknown `GET` path answers
404, and an unknown `POST` gets no answer. The verifier compares findings and
`mcp_tools` as sets, and models as a list.

## Limits

- The native engine skips `no_probe` ports, because a connect scan completes a
  connection. Use `nmap` to see such a port without touching it.
- The native engine counts a host as up when a probed port answers. It has no
  ICMP or ARP discovery, so it misses a host that filters all probed ports.
- The native engine refuses a scope larger than `native_max_hosts`. Narrow
  `scope.include` or raise the limit.
- The native engine scans ports on IPv6 addresses but gives them no HTTP
  fingerprint.
- The scanner does not match versions to CVEs. The
  [ExploitGraph integration](https://docs.photophore.dev/integrations/exploitgraph/)
  does.
- The scanner cannot name an MCP server behind a proxy that refuses all paths.

## Next steps

- [Host sensor](https://docs.photophore.dev/sensors/host/), for what a network
  scan cannot see
- [Learning period](https://docs.photophore.dev/LEARNING/)
