# Photophore honeypot sensor

A decoy LLM API. It answers like Ollama, an OpenAI-style server or LM
Studio, with canned replies and no model behind it, and reports every
session to the Photophore hub. On a home network nothing should ever talk
to it, so any session is worth a look.

## What it does

- Serves the Ollama API (`/api/version`, `/api/tags`, `/api/ps`, `/api/show`,
  `/api/generate`, `/api/chat`, `/api/embed`, `/api/pull`), the OpenAI-style
  API (`/v1/models`, `/v1/chat/completions`, `/v1/completions`,
  `/v1/responses`, `/v1/embeddings`) and LM Studio (`/api/v0/models`). Each
  port has a persona: `ollama`, `lmstudio` or `openai`.
- Gives each session (one source address within 30 minutes) a canary string.
  The canary is in every reply, so you can search for it later if the
  endpoint's output turns up somewhere else.
- Fakes model pulls: it records the requested name and digest, shows
  progress, and downloads nothing.
- Raises a high-severity event when a request presents one of your decoy
  keys.
- Answers MCP-style JSON-RPC on `POST /mcp` (`initialize`, `tools/list`,
  `tools/call`). A tool call is a high event with the tool name, the
  argument count and the arguments as capped text. The tools are cans:
  `read_file`, `http_get` and `run_shell` return fixed strings and touch
  nothing.
- Fakes model creation too: `/api/create` records the name and body and
  builds nothing.

## Events

| Kind | Severity | When |
|---|---|---|
| `pot.canary` | info | A new session starts; links the canary to the session |
| `pot.hit` | medium | A prompt, a pull or a model management request |
| `pot.hit` | high | A decoy key was presented, or an MCP tool call was attempted (tool name, argument count) |
| `pot.hit` | low | An embedding request, or a suspicious path (`..`, `/etc/`, `.env`) |
| `pot.session` | low, medium or high | A session ends: request counts per route, prompts, pulls, create attempts, tool calls, decoy key uses |

Looking around (`/`, `/api/tags`, `/v1/models` and similar) counts toward
the session but raises no event of its own. Text the client sent goes only
in `raw_*` fields, capped at 4000 characters, and each session stops storing
raw text after 256 KB.

## Rules it keeps

These are the honeypot rules H1 to H5 in `docs/PLATFORM.md`:

- It never runs, evaluates or fetches anything a client sends. A test fails
  if any module except `outbox.py` imports a network or process module, or
  calls `eval` or `exec`.
- It never downloads or hosts a model.
- Its only outbound connection is the signed push to the hub.
- Every source is rate limited (5 requests per second, burst 30), request
  bodies are capped at 64 KB, and each session has a cap on stored text and
  on hit events.
- Replies never repeat the prompt back.

## Install (Debian 13 LXC)

```sh
apt-get install --no-install-recommends python3 python3-fastapi python3-uvicorn
useradd --system --home /var/lib/photophore-honeypot --shell /usr/sbin/nologin photophore
mkdir -p /opt/photophore-honeypot /etc/photophore-honeypot /var/lib/photophore-honeypot
# copy photophore_honeypot/ and deploy/ to /opt/photophore-honeypot
install -m 600 -o photophore -g photophore key /etc/photophore-honeypot/key
install -m 640 -o root -g photophore honeypot.toml /etc/photophore-honeypot/honeypot.toml
chown photophore:photophore /var/lib/photophore-honeypot
cp /opt/photophore-honeypot/deploy/photophore-honeypot.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now photophore-honeypot
```

Register the sensor on the hub's Sensors page with kind `honeypot` and the
container's address as its only source.

Run it on its own container, with its own address, and nothing else on it.
Keep it off the internet unless you mean to run a public honeypot. If you
do, read the hosting provider's policy first, and use a host that is not
your home or a client address.


## Block new outbound connections (rule H3)

The decoy needs to answer clients and reach the hub, nothing else. Edit
`deploy/honeypot-egress.nft` with your hub address and port, copy it to
`/etc/photophore-honeypot/egress.nft`, and enable the unit:

```sh
install -m 0644 deploy/honeypot-egress.nft /etc/photophore-honeypot/egress.nft
install -m 0644 deploy/photophore-honeypot-egress.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now photophore-honeypot-egress.service
```

Check both directions: a connection to the internet must fail, and the hub
port must connect.
