# Quick check

`check.py` answers one question: which AI services on this network answer
without a login? It is one Python file with nothing to install.

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

On Windows, in PowerShell:

```powershell
curl.exe -fsSLO https://photophore.dev/check.py; python check.py
```

It needs Python 3.9 or newer. The same file is in the repository as
[`scripts/check.py`](https://github.com/Phrourios/photophore/blob/master/scripts/check.py),
and on the release page with a checksum. Read it before you run it.

!!! warning "Scope"
    Only check a network that you own or have permission to test.

## Options

| Command | What it checks |
|---|---|
| `python3 check.py` | This device and the /24 network it is on |
| `python3 check.py 192.168.1.0/24` | Another private network, up to a /22, or one address |
| `python3 check.py --local` | This device only |
| `--skip 192.168.1.50` | Leaves out an address or network. Use it more than once |
| `--yes` | Starts without a question |
| `--json` | Prints JSON |

The exit code is 0 when nothing open was found, 1 when something is open and 2
when the check did not run.

## What it does

1. It opens a TCP connection to 26 ports that AI tools use, on each address.
2. It sends read-only HTTP GET requests to the ports that answer, with the same
   fingerprints as the [scanner](sensors/scanner.md).
3. It says which services answered without a login, and how to fix each one.

It knows Ollama, Open WebUI, llama.cpp, llama-swap, vLLM, LM Studio, LocalAI,
KoboldCpp, text-generation-webui, ComfyUI, MCP servers over HTTP and other
OpenAI-compatible APIs.

It never sends a password, changes a setting, loads a model, follows a redirect
or connects to a public address. It sends the result nowhere.

!!! note "Services that start on connection"
    If you use socket activation, a connection can start the service behind the
    port. Leave that machine out with `--skip`.

## What it misses

- It looks from inside your network. It cannot see what your router or a tunnel
  exposes to the internet.
- A service on a port that is not on its list.
- An MCP server that only takes POST is listed as `check`, because a read-only
  GET cannot show if its tools need a login.
- A service that refuses every request without a key cannot be recognised. It is
  counted as another web service.
- For the device it runs on, a firewall can still block others. Run it from a
  second device to be sure.
- A web interface can show a login page and have an open API on another port.

The [full tool](QUICKSTART.md) runs on a schedule, covers more ports, reads MCP
tool lists, and tells you when something changes.
