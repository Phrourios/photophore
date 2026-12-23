# Secure your self-hosted AI

Anyone who can reach an open model server can use your GPU. On some servers they
can also read or delete your models, or run code. Bind each server to loopback
(`127.0.0.1`) or put a login in front of it, and never forward its port on your
router.

We checked the defaults below against each project's documentation or source on
23 December 2026. Older versions can differ.

## Check what is open now

Run this on any computer in your network. It needs Python 3.9 or newer.

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

It lists the AI services that answer without a login. [Quick check](CHECK.md)
explains the options and what it misses.

To test one service by hand, use a second device. Replace `192.168.1.20` with the
address of your server:

```sh
curl http://192.168.1.20:11434/api/version
```

"Connection refused" or a timeout means that device cannot reach the port.

!!! warning "Docker can bypass UFW"
    `-p 11434:11434` publishes a port on all of the host's addresses, and Docker
    [routes that traffic around UFW](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw).
    Put the loopback address in the option: `-p 127.0.0.1:11434:11434`. Use Docker
    28.0.0 or newer, because in older releases
    [your local network can still reach such a port](https://docs.docker.com/engine/network/port-publishing/).

## Ollama

- **Default:** `127.0.0.1:11434`, with no login. The Docker image listens on all
  addresses inside the container.
- **Close it:** remove `OLLAMA_HOST=0.0.0.0` or set `OLLAMA_HOST=127.0.0.1`, then
  restart Ollama. In the desktop app, turn off **Expose Ollama to the network**.
  In Docker, use `-p 127.0.0.1:11434:11434`.
- **Check it:** open `http://192.168.1.20:11434/api/tags` from a second device. An
  open server lists your models.
- **Watch out:** the local API has no password setting. `OLLAMA_API_KEY` is for
  Ollama's cloud service and does not protect your server. For access from other
  devices, use one of the [methods below](#reach-it-from-your-phone-or-laptop-safely).

Sources: [Ollama FAQ](https://docs.ollama.com/faq#how-can-i-expose-ollama-on-my-network),
[authentication](https://docs.ollama.com/api/authentication).

## Open WebUI

- **Default:** all addresses, with a login. The usual Docker command publishes port
  3000. The first person to sign up becomes the administrator, and sign-up then
  turns off.
- **Close it:** create your account right after the install. Keep `WEBUI_AUTH=True`.
  If only this computer needs it, use `-p 127.0.0.1:3000:8080`, or start it with
  `open-webui serve --host 127.0.0.1`.
- **Check it:** open the page in a private browser window. You must see a sign-in
  form with no option to sign up.
- **Watch out:** the login protects Open WebUI only. If Ollama also listens on your
  network, anyone can skip the login and use Ollama on port 11434.

Source: [Open WebUI hardening guide](https://docs.openwebui.com/getting-started/advanced-topics/hardening).

## llama.cpp server

- **Default:** `127.0.0.1`, with no API key. The default port
  [changed from 8080 to 9931](https://github.com/ggml-org/llama.cpp/pull/30159) in
  October 2026.
- **Close it:** remove `--host 0.0.0.0`. If other devices need it, add
  `--api-key-file /path/to/keys.txt`.
- **Check it:** open `http://192.168.1.20:9931/v1/models` from a second device. With
  a key set, you get a 401 error.
- **Watch out:** `--tools` lets clients read files and run shell commands on the
  server. Leave it off on any server that other devices can reach.

Source: [llama-server README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md).

## llama-swap

- **Default:** port 8080 on all addresses, with no API key.
- **Close it:** start it with `-listen 127.0.0.1:8080`. If other devices need it, add
  a key to the configuration file:

    ```yaml
    apiKeys:
      - "${env.LLAMA_SWAP_KEY}"
    ```

- **Check it:** open `http://192.168.1.20:8080/v1/models` from a second device.
- **Watch out:** in Docker, keep the listen address at `0.0.0.0:8080` and limit the
  published port: `-p 127.0.0.1:9292:8080`.

Sources: [API keys and access control](https://github.com/mostlygeek/llama-swap/blob/main/docs/kb/guides/api-integration/api-keys-and-auth.md),
[README](https://github.com/mostlygeek/llama-swap/blob/main/README.md).

## vLLM

- **Default:** port 8000 on all addresses, with no API key.
- **Close it:** start it with `vllm serve MODEL --host 127.0.0.1`. In Docker, use
  `-p 127.0.0.1:8000:8000`.
- **Check it:** open `http://192.168.1.20:8000/version` from a second device. This
  route answers without a key even when you set one.
- **Watch out:** `--api-key` covers only the paths under `/v1`, `/v2`, `/inference`
  and `/cohere`. Anyone can still run your model through `/invocations`. Put a proxy
  with a login in front of the whole port.

Sources: [vLLM security guide](https://docs.vllm.ai/en/latest/usage/security/#api-key-authentication-limitations),
[bind address in the source](https://github.com/vllm-project/vllm/blob/main/vllm/entrypoints/launchers/launcher.py).

## LM Studio

- **Default:** `127.0.0.1`, with no login. The examples in its documentation use port
  1234.
- **Close it:** turn off **Serve on Local Network** in the server settings, or run
  `lms server start --bind 127.0.0.1`. If other devices need it, turn on **Require
  Authentication** and create an API token (LM Studio 0.4.0 or newer).
- **Check it:** open `http://192.168.1.20:1234/v1/models` from a second device.
- **Watch out:** serving on the network does not turn authentication on. You must
  change both settings.

Sources: [Serve on Local Network](https://lmstudio.ai/docs/developer/core/server/serve-on-network),
[authentication](https://lmstudio.ai/docs/developer/core/authentication).

## ComfyUI

- **Default:** `127.0.0.1:8188`, with no login.
- **Close it:** start it without `--listen`. With no address after it, `--listen` opens
  ComfyUI on all IPv4 and IPv6 addresses.
- **Check it:** open `http://192.168.1.20:8188/system_stats` from a second device.
- **Watch out:** custom nodes are Python code that runs on your server, and anyone who
  reaches ComfyUI can queue a workflow that uses them.

Sources: [startup flags](https://docs.comfy.org/development/comfyui-server/startup-flags),
[custom node safety](https://docs.comfy.org/installation/install_custom_node).

## KoboldCpp

- **Default:** port 5001 on all addresses, with no password.
- **Close it:** start it with `--host 127.0.0.1`. If other devices need it, set
  `--password` or the `KCPP_PASSWORD` variable.
- **Check it:** open `http://192.168.1.20:5001/api/extra/version` from a second device.
  `"protected": true` means that a password is set.
- **Watch out:** `--admin` lets clients load other models and settings, and it has a
  separate password. Set `--adminpassword` if you use it. If you use `--mcpfile`,
  anyone can call those tools until you set `--password`.

Source: [option list in koboldcpp.py](https://github.com/LostRuins/koboldcpp/blob/concedo/koboldcpp.py).

## LocalAI

- **Default:** port 8080 on all addresses, with no login.
- **Close it:** set `LOCALAI_ADDRESS=127.0.0.1:8080`. In Docker, use
  `-p 127.0.0.1:8080:8080`. If other devices need it, set `LOCALAI_API_KEY`, or
  `LOCALAI_AUTH=true` for user accounts.
- **Check it:** open `http://192.168.1.20:8080/v1/models` from a second device.
- **Watch out:** each key in `LOCALAI_API_KEY` has full administrator access. With user
  accounts, registration is open by default. Set `LOCALAI_REGISTRATION_MODE=approval`.

Sources: [authentication](https://github.com/mudler/LocalAI/blob/master/docs/content/administration/authentication.md),
[server options](https://github.com/mudler/LocalAI/blob/master/core/cli/run.go).

## text-generation-webui

- **Default:** `127.0.0.1`, with no login. The web page uses port 7860. The API uses
  port 5000 when you start it with `--api`.
- **Close it:** remove `--listen`, also from `user_data/CMD_FLAGS.txt`. If other devices
  need it, set `--gradio-auth "user:password"` and `--api-key`.
- **Check it:** open ports 7860 and 5000 from a second device, for example
  `http://192.168.1.20:5000/v1/models`.
- **Watch out:** `--listen` opens the web page and the API together, and each has its
  own login setting. `--share` and `--public-api` create public internet addresses.

Source: [text-generation-webui README](https://github.com/oobabooga/text-generation-webui/blob/main/README.md).

## MCP servers

- **Default:** a server that uses stdio opens no port. For HTTP, each server chooses its
  own address and login. The official Python SDK binds to `127.0.0.1` by default.
- **Close it:** use stdio if the client runs on the same computer. For HTTP, set the
  server's host option to `127.0.0.1`.
- **Check it:** list the listening ports on the server: `ss -ltnp` on Linux, or
  `lsof -nP -iTCP -sTCP:LISTEN` on macOS. Look for `0.0.0.0`, `*` or `[::]`.
- **Watch out:** a caller gets the same access as the tools: files, shell, home
  automation or accounts. The MCP specification recommends a login but does not require one.

Source: [MCP specification, Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

## Reach it from your phone or laptop safely

Keep the server on `127.0.0.1` and use one of these methods.

### Tailscale Serve

[Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) shares a local
port over HTTPS with the devices in your own Tailscale network. For Open WebUI on port
3000, run this on the server:

```sh
tailscale serve --bg 3000
```

Ollama on loopback refuses requests for a host name it does not know, so it answers a
Tailscale name with a 403 error. Share Open WebUI, or use an SSH tunnel for Ollama.

### SSH tunnel

Run this on your laptop, and leave it open while you use Ollama:

```sh
ssh -N -L 11434:127.0.0.1:11434 you@192.168.1.20
```

Your laptop now reaches the server's Ollama at `http://127.0.0.1:11434`.

### Reverse proxy with a login

This [Caddy](https://caddyserver.com/docs/caddyfile/directives/basic_auth) example adds a
password and HTTPS to Ollama. Run `caddy hash-password` and paste the result in place of
`HASH`:

```caddy
ollama.home.arpa {
	tls internal
	basic_auth {
		you HASH
	}
	reverse_proxy 127.0.0.1:11434 {
		header_up Host {upstream_hostport}
	}
}
```

Point `ollama.home.arpa` at the server in your local DNS. `tls internal` uses Caddy's own
certificate authority, so each device must trust its root certificate. Your client app
must support a user name and password.

## Is it open to the internet?

A check inside your network cannot answer this. Look in these places:

1. **Router:** find the port forwarding page and delete each rule that points to an AI
   service. Check the UPnP list too, because UPnP lets devices open ports themselves.
2. **IPv6:** confirm that the router's IPv6 firewall blocks incoming connections.
3. **Tunnels:** run `tailscale funnel status`. Look for `cloudflared` and `ngrok` in your
   running programs and containers. Tunnels need no port
   forwarding.
4. **Start commands:** search for `--share`, `--public-api` (text-generation-webui) and
   `--remotetunnel` (KoboldCpp).

Then turn off Wi-Fi on your phone and open `http://YOUR-PUBLIC-IP:11434`. Repeat for each
port you use. If a service answers, remove the rule or the tunnel.

## Keep checking

An update or a new container can open a port again. Repeat the quick check after a
change, or use the [full Photophore](QUICKSTART.md) to scan on a schedule.
