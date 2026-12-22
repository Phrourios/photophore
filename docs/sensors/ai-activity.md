# AI activity sensor

Answers two questions on a machine that serves local models: what called this
model, and what did the load displace. Optional. Install it on the model host,
never on the hub.

First runtime: llama-swap (checked against v257). Ollama, vLLM and llama.cpp
have no adapter yet.

## What it reads

| Source | What for |
|---|---|
| `GET /api/events` on llama-swap, loopback only | Requests in flight and model state. Log text in the stream is dropped before it is parsed |
| `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/<pid>/fd` | Which process holds the other end of the connection |
| Kernel `sock_diag` | When each client socket last sent data. A dashboard that only listens to the stream is not the caller |
| `/proc/<pid>/stat`, `exe`, `cwd`, `cmdline`, `cgroup` | The caller's name, arguments without secrets or free text, unit, container and parents |

It opens no port, loads no model and makes no generation call. It cannot
block or delay a request.

## What it never collects

Prompts, answers, tool arguments, request or response bodies, API keys,
cookies, environment values and file contents. From the request headers it
keeps `User-Agent`, `traceparent` and `X-Photophore-*`; it drops the rest. The
hub refuses an activity event that has a content field.

A command line can hold a prompt, as in `ollama run m "..."` or `curl -d`. The
sensor keeps flags, paths, model tags, numbers and one subcommand, and sends
`[text]` for every other argument.

## What it sends

| Kind | When |
|---|---|
| `ai.model_event` | Every load, unload, queue and failure, at once |
| `ai.request` | The first call per caller, model and operation in an hour, and each call that waited for or caused a load |
| `ai.request.rollup` | Hourly counts: the top 20 callers per model and operation, the rest in `other` |
| `sensor.health` | Every 15 minutes, and at once when a stream breaks or returns |

## Confidence

| Value | Meaning |
|---|---|
| `strong` | One process, or one remote address, holds a connection that fits |
| `probable` | More than one process fits, so all are listed and none is picked; or the runtime named an address with no socket to match |
| `unattributed` | No socket fits. `not_checked` says which check could not run |

A header is a claim. Any local process can write one, so it is shown as a
claim and never raises the confidence. The sensor does not use `exact`:
llama-swap does not report the client port.

## Findings

| Code | Severity | Meaning |
|---|---|---|
| `swap-during-active` | high | A request displaced, or waited for, a model that another caller was using |
| `unattributed-load` | medium | A model loaded and no request was seen |
| `origin-new` | low in learning, medium in production | First calls from a caller to a model |

One caller is one finding, however often it calls.

## Install

1. On the hub, open **Sensors** and register a sensor of kind `ai-activity`.
2. Copy `photophore_ai_activity/` and `sdk/photophore_sdk/` to
   `/opt/photophore-ai-activity/`.
3. Copy `ai-activity.example.toml` to
   `/etc/photophore-ai-activity/ai-activity.toml`. Put the key in
   `/etc/photophore-ai-activity/key`, mode 600.
4. Look at what it would send, without sending it:

   ```sh
   cd /opt/photophore-ai-activity
   sudo python3 -m photophore_ai_activity --config /etc/photophore-ai-activity/ai-activity.toml watch
   ```

5. Install `deploy/photophore-ai-activity.service` and start it.

It runs as root with two capabilities, because the owner of another user's
socket is not readable without them. Without root, callers of other users show
as `unattributed` with `proc_permission_denied`.

## Limits

- A call that opens and closes before the sensor reads `/proc` has no owner:
  `short_lived_connection`. A call that causes a load waits for it, so it is
  caught.
- Two clients that send within the same second both fit. Then the origin is
  `probable` with the candidates listed.
- A caller in a container with its own network has no visible client socket:
  `container_netns`.
- An idle timeout and an unload through the API look the same from outside.
  The event says both were not checked.
- The sensor does not know if a systemd service was started by a timer.
- Request status and token counts are not in this stream, so they are
  `not_checked`.
