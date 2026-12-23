# Photophore scanner sensor

Finds what is on your network, what changed since the last run, and which
AI services answer without authentication. Sends signed events to the
Photophore ingest app. Python standard library plus the optional `nmap`
binary; the native engine needs no external scanner.

## What a run does

1. Discovery: host discovery and a SYN scan of the top 1000 TCP ports plus
   the AI ports in `extra_ports`, over `scope.include`, minus `scope.deny`.
   A SYN scan never completes a connection.
2. Service detection: `nmap -sV --version-light` on each host's open ports,
   minus its `no_probe` ports.
3. AI service checks: read-only GETs from `checks/ai.toml` on HTTP-like and
   AI ports, minus `no_probe` ports. No credentials, no redirects, a 4 s
   timeout and a 512 KB body cap.
   Web exposure checks: read-only GETs from `checks/web.toml` on each HTTP
   and HTTPS service, at most 2 requests per check, 4 requests per second
   per host, a total cap per host per scan and a random-path probe first.
   See [Web exposure checks](https://docs.photophore.dev/CHECKS-WEB/).
4. Diff against the last run (the first run is the baseline) and queue the
   events in a local outbox.
5. Push the outbox to the hub in signed batches. Events that do not get
   through wait for the next run.

Each phase also sends a `scan.run` event, so the hub's scan ledger shows
what was probed, when, and how many results came back. The data carries
`engine` (`nmap` or `native`).

## Engines

Two engines share the same scope rules, checks, diff and events:

- nmap (default, needs the `nmap` binary): a SYN scan of the top ports and
the AI ports, then `-sV --version-light`. A SYN scan never completes a
connection. The packaged product does not ship nmap; a user installs it.
- native (opt-in, `scan.native = true`): a TCP connect scan of a built-in
common port list plus `extra_ports`, then read-only HTTP, HTTPS and TLS
probes. No nmap binary and no raw sockets.

An explicit nmap runner still wins when one is passed in code, so the
option can be rolled out per host.

### Native engine: what it measures

- Connect scan: one completed TCP connection per port. No packet capture
and no raw socket.
- HTTP and HTTPS: one GET `/`, then status, Server header, the presence of
`strict-transport-security`, `content-security-policy`,
`x-content-type-options`, `x-frame-options`, `referrer-policy` and
`permissions-policy`, plus the redirect target.
- TLS: one handshake. Protocol, cipher name and bits, certificate subject,
issuer, SANs, expiry and an `expired` flag, read with `cryptography`.
- Fingerprint: a service label with a fixed confidence and the evidence
behind it (`0.9` banner or check rule, `0.7` HTTP response, `0.6` TLS
handshake, `0.3` well-known port only). The label is a fingerprint, not a
vulnerability verdict.

Evidence goes to the hub in the existing `scan.host` event under
`raw_native` (capped JSON) and in the local snapshot. The native engine
adds no event kind.

### Native engine: limits

- A connect scan completes a connection, so `no_probe` ports are skipped
entirely. Only the nmap SYN scan can find them without connecting. If a
port must be seen but not touched, keep nmap for that host.
- A host counts as up only when a probed port answers. ICMP and ARP
discovery need a raw socket, so a host with every probed port filtered is
missed. Use nmap where that matters.
- The scan refuses a scope larger than `native_max_hosts` (default 4096)
rather than scan part of it. Narrow `scope.include` or raise the cap.
- IPv6 addresses are connect-scanned, but the HTTP and HTTPS probes use
IPv4-style URLs in this slice, so an IPv6 host gets a port result without
an HTTP fingerprint.
- Version and advisory matching is not part of this slice. The native
engine does not map a fingerprint to a CVE, and no result says
"vulnerable".

## Events

| Kind | When |
|---|---|
| `scan.run` | Each phase of each run (feeds the scan ledger) |
| `scan.host` | First run: one per host |
| `scan.diff` | Host new or gone, port opened or closed, service changed, auth lost, models added or removed, a model digest moved, the MCP tool list changed, AI version changed, finding resolved |
| `ai.exposure` | AI service found, and each finding (no auth, unauthenticated MCP tools, open signup, info leak) |
| `web.exposure` | Web exposure check hit: code, path, short redacted evidence, severity, fix |
| `sensor.health` | End of each run |

Text a remote host controls (banners, versions, model names) goes only in
`data` fields named `raw_*`, never in `summary` or `target`.

## Install (Debian 13 LXC)

```sh
apt-get install --no-install-recommends python3 ca-certificates
# optional, for the nmap engine only:
apt-get install --no-install-recommends nmap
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
The native engine needs no capability at all; the unit's capabilities
are for the optional nmap SYN scan.

## Commands

```sh
cd /opt/photophore-scanner
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml scope-check 192.168.1.5
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml push
python3 -m photophore_scanner --config /etc/photophore-scanner/scanner.toml mcp-approve
systemctl start photophore-scanner     # one run now
journalctl -u photophore-scanner
```

## Approving an MCP tool set

`mcp-approve` pins the MCP tool set read in the last snapshot. With no
option it pins every MCP server in the snapshot; `--target IP:PORT` pins
one. `--by` records who approved it (default `operator`). Run a scan
first: with no snapshot the command exits `2`.

A pin stores a hash of each tool object and a hash per field (title,
description, input and output schemas, annotations). When a pinned server
later advertises a different set, every scan raises a high `scan.diff`
event with `change: "mcp-rugpull"`. The event repeats on each run until
the operator approves the new set, and its data names `approved_by` and
`approved_at`. Without a pin, a change against the previous scan is one
medium `mcp-tools-changed` event.

## Verifying checks with fixtures

Every check needs a positive and a negative fixture. The verifier runs both
cases offline; it never opens a socket.

```sh
PYTHONPATH=sensors/scanner python3 -m photophore_scanner verify-checks \
  --checks-dir sensors/scanner/checks --fixtures-dir sensors/scanner/fixtures
```

It prints one line per check with the positive, negative and coverage
result, and exits `0` only when every check is covered and both cases pass.
A check without a fixture fails. So does a fixture that names a different
service, version, auth state, model list, finding set or MCP tool set, and a
check path that the positive routes do not serve.

Each check in `checks/*.toml` names its fixture with a `fixture` key. The
fixture lives at `fixtures/<fixture>.json`:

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

A route matches an exact method and path. It can use `json` instead of
`body`; the loader serialises it and sets `application/json`. A `POST`
route adds `"rpc": "initialize"` or `"rpc": "tools/list"` to match the
JSON-RPC method in the request body. An unknown `GET` path answers 404
and an unknown `POST` answers nothing. `expect` compares findings as a set
of codes, models as a list, and `mcp_tools` as a set of tool names.

The negative case must make the check produce no service. Change the
identify shape, not only a version string.

| Fixture key | Check |
|---|---|
| `llama-swap` | llama-swap |
| `open-webui` | Open WebUI |
| `ollama` | Ollama |
| `comfyui` | ComfyUI |
| `lm-studio` | LM Studio |
| `koboldcpp` | koboldcpp, with its own password flag |
| `localai` | LocalAI |
| `text-generation-webui` | text-generation-webui |
| `llama.cpp-server` | llama.cpp server |
| `vllm` | vLLM |
| `mcp-http-405` | MCP over HTTP, streamable transport refusing GET |
| `mcp-http-sse` | MCP over HTTP, SSE transport without auth |
| `mcp-http-sse-auth` | MCP over HTTP, SSE transport requiring auth |
| `openai-compatible` | generic OpenAI-compatible API |

## Web exposure checks

`checks/web.toml` holds data-only web checks. The engine in
`photophore_scanner/webchecks.py` runs them against every HTTP and HTTPS
service the scan found. Each check makes at most two GET requests and
confirms a hit from response content, never from the status code alone.
Before the checks the engine requests one random path and compares the
answer, so an SPA that serves `index.html` for every path is not reported.
Each host is limited to 4 requests per second and a total cap per scan.

Scope rules apply as before: `scope.deny`, `include` and `no_probe` decide
what is touched. Skip targets with `scan.web_opt_out = ["192.168.1.20"]`
or `"192.168.1.20:8080"`, or turn the lane off with
`scan.web_checks = false`. Evidence is capped at 200 bytes; for `.env` only
variable names are kept. Full check list, requests, proofs and fixes:
[Web exposure checks](https://docs.photophore.dev/CHECKS-WEB/).

## Adding a check

Add a `[[check]]` block to a file in `checks/`. Use read-only GET paths
only; a test fails on paths that look like they generate, pull, load or
free anything. Put a specific check before a generic one: the first
`identify` that matches wins. Add a `fixture` key and a positive and
negative fixture under `fixtures/`; the test suite fails a check without
one.

`identify` matches a 200 JSON object by `json_keys` or `json_equals`. It
can also match without a JSON body: `status` takes one code or a list
instead of the default 200, `content_type_contains` needs a substring in
Content-Type, and `header_contains` needs a substring in a named
response header. Use these only on a shape that belongs to the service.

Current AI checks: llama-swap, Open WebUI, Ollama, ComfyUI, LM Studio,
koboldcpp, LocalAI, text-generation-webui, llama.cpp server, vLLM,
MCP over HTTP (`mcp-http`) and a last generic OpenAI-compatible match.
`mcp-http` has three shapes: a 405 with `Allow: POST` on `/mcp` (the
streamable transport refuses GET), a 200 `text/event-stream` on `/sse`,
and a 401 or 403 on `/sse`, which names the server but raises no finding.
A server that also refuses a path that does not exist is not named: a Mac's
AirPlay receiver on port 5000 refuses every path. The limit is that an MCP
server behind a proxy that refuses everything is not named either.
For an endpoint that is not pinned to authentication, the scanner reads the
tool list once, stores a hash per tool, and never calls a tool. On a
2026-07-28 server it sends one `tools/list` request, with the protocol
version in `MCP-Protocol-Version` and the client identity in `_meta`. On an
older server it sends `initialize` then `tools/list`. If it gets a tool
list, it raises a high finding: an unauthenticated MCP endpoint can execute
tools. Ollama model names carry their digest, so a moved tag is a medium
event even when the name stays the same.
Jan is not a separate check: its local API is the OpenAI and llama.cpp
shape, so the last two checks cover it.
