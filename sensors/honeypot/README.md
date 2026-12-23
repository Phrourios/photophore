# Photophore honeypot sensor

The honeypot is a decoy LLM API. It answers like Ollama, LM Studio or an
OpenAI-style server, has no model behind it, and reports each session to the
hub. Your own tools have no reason to call it, so a session is a sign that
someone or something is looking around your network.

Run it in its own container, with its own address and nothing else on it. Keep
it off the internet unless you intend to run a public honeypot. In that case,
read your hosting provider's policy first, and do not use your home address or a
client's address.

## Install on Debian 13

1. On the hub, open **Sensors** and register a sensor of kind `honeypot`. Use
   the container's address as its only source. The page shows the key once.
2. Install the packages and create the user and folders.

    ```sh
    apt-get install --no-install-recommends python3 python3-fastapi python3-uvicorn
    useradd --system --home /var/lib/photophore-honeypot --shell /usr/sbin/nologin photophore
    mkdir -p /opt/photophore-honeypot /etc/photophore-honeypot /var/lib/photophore-honeypot
    chown photophore:photophore /var/lib/photophore-honeypot
    ```

3. Copy `photophore_honeypot/` and `deploy/` to `/opt/photophore-honeypot`.
4. Copy `honeypot.example.toml` to `honeypot.toml` and set `hub_url`, `ca_file`
   and `bind`. Save the key in a file named `key`, then install both.

    ```sh
    install -m 600 -o photophore -g photophore key /etc/photophore-honeypot/key
    install -m 640 -o root -g photophore honeypot.toml /etc/photophore-honeypot/honeypot.toml
    ```

5. Start the service.

    ```sh
    cp /opt/photophore-honeypot/deploy/photophore-honeypot.service /etc/systemd/system/
    systemctl daemon-reload && systemctl enable --now photophore-honeypot
    ```

## Block new outbound connections (rule H3)

The decoy must answer clients and reach the hub, and nothing else.

1. Set your hub address and port in `deploy/honeypot-egress.nft`.
2. Install the rules and the unit that loads them.

    ```sh
    cd /opt/photophore-honeypot
    install -m 0644 deploy/honeypot-egress.nft /etc/photophore-honeypot/egress.nft
    install -m 0644 deploy/photophore-honeypot-egress.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now photophore-honeypot-egress.service
    ```

3. Check both directions from the container. A connection to the internet must
   fail, and the hub port must connect.

## Settings

| Setting in `[honeypot]` | Example value | Meaning |
|---|---|---|
| `bind` | `192.168.1.77` | One address. The sensor refuses `0.0.0.0` |
| `ports` | `11434`, `1234`, `8000` | Port and persona: `ollama`, `lmstudio` or `openai` |
| `session_window_s` | `1800` | One source inside this window is one session |
| `rate`, `burst` | `5.0`, `30` | Requests per second per source, and the burst |
| `max_body` | `65536` | Bytes per request |
| `session_raw_cap` | `262144` | Bytes of client text stored per session |
| `session_hit_cap` | `100` | `pot.hit` events per session |
| `[[honeypot.known_sources]]` | none | Your own tools, such as the scanner. Their sessions are info |
| `[[honeypot.decoy_keys]]` | none | SHA-256 and label of each planted key |
| `[[honeypot.models]]` | four Ollama models | The fake model list |

To use a decoy key, plant it where an intruder looks, such as an old `.env`
file, with a base URL that points at the honeypot. Store only its SHA-256 in the
config. You get a high event when a request presents the key.

## What it answers

| API | Routes |
|---|---|
| Ollama | `/api/version`, `/api/tags`, `/api/ps`, `/api/show`, `/api/generate`, `/api/chat`, `/api/embed`, `/api/pull`, `/api/create` |
| OpenAI style | `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings` |
| LM Studio | `/api/v0/models` |
| MCP | `POST /mcp` with `initialize`, `tools/list` and `tools/call` |

- Each session gets a canary string in its replies. You can search for it later
  if the output turns up somewhere else.
- A model pull shows progress and downloads nothing. The sensor records the
  requested name and digest. `/api/create` records the name and body and builds
  nothing.
- The MCP tools `read_file`, `http_get` and `run_shell` return fixed strings and
  touch nothing.

## Events

| Kind | Severity | When |
|---|---|---|
| `pot.canary` | info | A new session starts. Links the canary to the session |
| `pot.hit` | high | A request presented a decoy key or called an MCP tool |
| `pot.hit` | medium | A prompt, a pull or a model management request |
| `pot.hit` | low | An embedding request, or a suspicious path (`..`, `/etc/`, `.env`) |
| `pot.session` | low, medium or high | A session ends: request counts per route, prompts, pulls, create attempts, tool calls, decoy key uses |

A request to `/`, `/api/tags`, `/v1/models` and similar counts toward the
session and raises no event of its own. Client text goes only in `raw_*` fields,
4000 characters each at most.

## Limits

These are rules H1 to H5 in
[Platform](https://docs.photophore.dev/PLATFORM/):

- The honeypot does not run, evaluate or fetch anything a client sends.
- It does not download or host a model, and its replies do not repeat the
  prompt.
- Its one outbound connection is the signed push to the hub.
- After 256 KB of client text in a session it stores no more raw text.

## Next steps

- [Alert channels](https://docs.photophore.dev/ALERTS/)
- [Cases](https://docs.photophore.dev/CASES/)
