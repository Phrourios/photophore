# AI activity sensor

The AI activity sensor tells you what called a local model, and which model the
load displaced. Install it on the machine that runs the models, never on the
hub. It works with llama-swap and was checked against v257.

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

The service runs as root with two capabilities, because Linux hides the owner of
another user's socket without them. If you run it without root, callers of other
users show as `unattributed` with `proc_permission_denied`.

## Settings

| Setting | Example value | Meaning |
|---|---|---|
| `activity.push_s` | `15` | Seconds between pushes. Model changes go at once |
| `activity.health_s` | `900` | Seconds between `sensor.health` events |
| `activity.top_n` | `20` | Callers per model and operation in an hourly count |
| `activity.hash_paths` | `false` | Send keyed hashes in place of paths, and no arguments |
| `[[service]]` | one block per service | `id`, `kind = "llama-swap"`, `address` and `port` |
| `service.api_key_file` | none | Key file, when llama-swap has `apiKeys` set |

## What it reads

| Source | What for |
|---|---|
| `GET /api/events` on llama-swap, loopback only | Requests in flight and model state. The sensor drops log text before it parses the stream |
| `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/<pid>/fd` | Which process holds the other end of the connection |
| Kernel `sock_diag` | When each client socket last sent data. This separates a caller from a dashboard that only listens |
| `/proc/<pid>/stat`, `exe`, `cwd`, `cmdline`, `cgroup` | The caller's name, arguments without secrets or free text, unit, container and parents |

The sensor opens no port, loads no model and makes no generation call. It cannot
block or delay a request.

## What it never collects

The sensor does not collect prompts, answers, tool arguments, request or
response bodies, API keys, cookies, environment values or file contents. From
the request headers it keeps `User-Agent`, `traceparent` and `X-Photophore-*`.
The hub refuses an activity event that has a content field.

A command line can hold a prompt, as in `ollama run m "..."`. The sensor keeps
flags, paths, model tags, numbers and one subcommand, and sends `[text]` for
each other argument.

## What it sends

| Kind | When |
|---|---|
| `ai.model_event` | Every load, unload, queue and failure, at once |
| `ai.request` | The first call per caller, model and operation in an hour, and each call that waited for or caused a load |
| `ai.request.rollup` | Hourly counts: the top 20 callers per model and operation, the rest in `other` |
| `sensor.health` | Every 15 minutes, and at once when a stream breaks or returns |

## Findings

| Code | Severity | Meaning |
|---|---|---|
| `swap-during-active` | high | A request displaced, or waited for, a model that another caller was using |
| `unattributed-load` | medium | A model loaded and the sensor saw no request |
| `origin-new` | low in learning, medium in production | First calls from a caller to a model |

One caller is one finding, however often it calls.

## Confidence

| Value | Meaning |
|---|---|
| `strong` | One process, or one remote address, holds a connection that fits |
| `probable` | More than one process fits, so the event lists them all; or the runtime named an address with no socket to match |
| `unattributed` | No socket fits. `not_checked` says which check could not run |

Any local process can write a request header. The hub shows a header as a claim,
and a claim does not raise the confidence.

## Limits

- Ollama, vLLM and llama.cpp have no adapter.
- A call that opens and closes before the sensor reads `/proc` has no owner and
  shows `short_lived_connection`. A call that causes a load waits for it, so the
  sensor sees it.
- If two clients send within the same second, both fit. The origin is then
  `probable`, with both listed.
- A caller in a container with its own network has no visible client socket and
  shows `container_netns`.
- An idle timeout and an unload through the API look the same. The event lists
  both as not checked.
- The sensor does not know if a timer started a systemd service.
- llama-swap does not report the client port, request status or token counts in
  this stream. Status and tokens show as `not_checked`.

## Next steps

- [Host sensor](host.md)
- [Agent and swarm defense](../AGENT-SWARM.md)
- [Learning period](../LEARNING.md)
