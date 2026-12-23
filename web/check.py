#!/usr/bin/env python3
"""Photophore quick check: which AI services on this network answer without a login?

    python3 check.py                      this device and the /24 network it is on
    python3 check.py 192.168.1.0/24       another private network, or one address
    python3 check.py --local              this device only

One file, Python 3.9 or newer, no packages to install. Read it before you run it.

What it does: opens TCP connections to a short list of ports that AI tools use,
then sends read-only HTTP GET requests to the ones that answer.
What it never does: send a password, change anything, load a model, follow a
redirect, connect to a public address, or send results anywhere.

Only check a network that you own or have permission to test.

Exit code: 0 nothing open was found, 1 something is open, 2 the check did not run.

Photophore, https://photophore.dev. Apache-2.0, Soteria Solutions LLC.
"""
import argparse
import errno
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

VERSION = "0.4.0"

PORTS = [
    80, 443, 1234, 1337, 3000, 3001, 4000, 5000, 5001, 7860, 7861, 8000, 8001, 8008,
    8080, 8081, 8082, 8090, 8188, 8443, 8888, 9000, 9090, 9292, 9931, 11434,
    30000,
]
MAX_ADDRESSES = 1024
WORKERS = 200            # macOS allows 256 open files per process by default
CONNECT_TIMEOUT = 1.5    # a lost first packet is sent again after 1 s
HTTP_TIMEOUT = 4.0       # for one whole request
PORT_BUDGET = 20.0       # seconds for all requests to one port
MAX_BODY = 512 * 1024

PRIVATE = [ipaddress.ip_network(n) for n in
           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

# The Photophore scanner's rules, sensors/scanner/checks/ai.toml, as JSON.
# scripts/sync_check_rules.py writes this block. Do not edit it by hand.
# BEGIN RULES
RULES = json.loads(r"""[
{"name": "llama-swap", "identify": {"path": "/running", "json_keys": ["running"]}, "version": {"path": "/api/version", "json_path": "version"}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/v1/models"}},
{"name": "open-webui", "identify": {"path": "/api/config", "json_equals": {"name": "Open WebUI"}}, "version": {"path": "/api/config", "json_path": "version"}},
{"name": "koboldcpp", "identify": {"path": "/api/extra/version", "json_equals": {"result": "KoboldCpp"}, "confirm": {"path": "/api/v1/info/version", "json_keys": ["result"], "statuses": [401, 403]}}, "version": {"path": "/api/extra/version", "json_path": "version"}, "auth": {"path": "/api/extra/version", "json_path": "protected"}},
{"name": "ollama", "identify": {"path": "/api/version", "json_keys": ["version"], "confirm": {"path": "/api/tags", "json_keys": ["models"], "statuses": [401, 403]}}, "version": {"path": "/api/version", "json_path": "version"}, "models": {"path": "/api/tags", "list": "models", "field": "name"}, "auth": {"path": "/api/tags"}},
{"name": "comfyui", "identify": {"path": "/system_stats", "json_keys": ["system", "devices"]}, "version": {"path": "/system_stats", "json_path": "system.comfyui_version"}, "auth": {"path": "/system_stats"}},
{"name": "lm-studio", "identify": {"path": "/api/v0/models", "json_keys": ["data", "object"]}, "models": {"path": "/api/v0/models", "list": "data", "field": "id"}, "auth": {"path": "/api/v0/models"}},
{"name": "localai", "identify": {"path": "/readyz", "content_type_contains": "text/plain", "confirm": {"path": "/v1/models", "json_keys": ["data", "object"], "statuses": [401, 403]}}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/v1/models"}},
{"name": "text-generation-webui", "identify": {"path": "/api/v1/model", "json_keys": ["model_name"]}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/api/v1/model"}},
{"name": "llama.cpp-server", "identify": {"path": "/props", "json_keys": ["default_generation_settings"]}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/v1/models"}},
{"name": "vllm", "identify": {"path": "/version", "json_keys": ["version"], "confirm": {"path": "/v1/models", "json_keys": ["data"], "statuses": [401, 403]}}, "version": {"path": "/version", "json_path": "version"}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/v1/models"}},
{"name": "mcp-http", "identify": {"path": "/mcp", "status": 405, "header_contains": {"allow": "POST"}}, "auth": {"path": "/mcp"}},
{"name": "mcp-http", "identify": {"path": "/sse", "status": 200, "content_type_contains": "text/event-stream"}, "auth": {"path": "/sse"}},
{"name": "mcp-http", "identify": {"path": "/sse", "status": [401, 403], "confirm": {"path": "/photophore-no-such-path", "statuses": [404, 405, 400]}}, "auth": {"path": "/sse"}},
{"name": "openai-compatible", "identify": {"path": "/props", "status": [401, 403], "confirm": {"path": "/v1/models", "json_keys": ["data", "object"]}}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/props"}},
{"name": "openai-compatible", "identify": {"path": "/v1/models", "json_keys": ["data", "object"]}, "models": {"path": "/v1/models", "list": "data", "field": "id"}, "auth": {"path": "/v1/models"}}
]""")
# END RULES

LABELS = {
    "llama-swap": "llama-swap", "open-webui": "Open WebUI", "ollama": "Ollama",
    "comfyui": "ComfyUI", "lm-studio": "LM Studio", "koboldcpp": "KoboldCpp",
    "localai": "LocalAI", "text-generation-webui": "text-generation-webui",
    "llama.cpp-server": "llama.cpp server", "vllm": "vLLM", "mcp-http": "MCP server",
    "openai-compatible": "OpenAI-compatible API",
}
# Only the services with a specific answer. The others get GENERAL_FIX.
FIXES = {
    "ollama": "Ollama has no login of its own. If only this machine needs it, set "
              "OLLAMA_HOST=127.0.0.1. Otherwise put a proxy with a login in front of it.",
    "open-webui": "Turn sign-in on (WEBUI_AUTH) and turn open sign-up off in the admin settings.",
    "vllm": "Bind vLLM to 127.0.0.1, or put a proxy with a login in front of it. Its --api-key "
            "does not cover every route.",
    "llama.cpp-server": "Start llama-server with --api-key, or bind it to 127.0.0.1.",
    "comfyui": "ComfyUI has no login of its own. Start it without --listen, or put a proxy "
               "with a login in front of it.",
}
GENERAL_FIX = ("Bind it to 127.0.0.1 if only that machine needs it. Otherwise turn on its API key "
               "or login, or allow only the devices that need it in the firewall.")
_MISSING = object()


def clean(value, limit=80):
    """Text from another device, safe to print anywhere: plain ASCII, no control characters."""
    return "".join(c for c in str(value) if " " <= c <= "~")[:limit]


# ---------------------------------------------------------------- what may be checked

def parse_target(text):
    """A private IPv4 network or address, or ValueError with a plain reason."""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"{clean(text)} is not an IP address or a network such as 192.168.1.0/24")
    if net.version != 4 or not any(net.subnet_of(p) for p in PRIVATE):
        raise ValueError(f"{net} is not a private IPv4 network. This check never touches public addresses")
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"{net} is too large. The limit is {MAX_ADDRESSES} addresses, a /22")
    return net


def own_address():
    """This device's address on its main network, or None. Connecting a UDP
    socket picks the route and sends no packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return None


# ---------------------------------------------------------------- network

def port_state(ip, port):
    """'open', 'closed' (the device is there) or '' (no answer)."""
    try:
        with socket.create_connection((ip, port), CONNECT_TIMEOUT):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise RuntimeError("too many open files; raise the limit with: ulimit -n 1024")
        return ""


class Reply:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        try:
            return json.loads(self.body)
        except (ValueError, RecursionError):
            return None


class Port:
    """GET requests to one address and port. Each path is asked for once."""

    def __init__(self, ip, port):
        self.ip, self.port = ip, port
        self.scheme = ""
        self.deadline = time.monotonic() + PORT_BUDGET
        self.seen = {}

    def open(self):
        refused = None
        for scheme in (("https", "http") if self.port in (443, 8443) else ("http", "https")):
            self.scheme = scheme
            self.seen = {}
            reply = self.get("/")
            # A TLS server answers plain HTTP with a 400: see if it speaks HTTPS.
            if reply is not None and not (scheme == "http" and reply.status == 400):
                return True
            refused = refused or reply
        if refused is None:
            return False
        self.scheme, self.seen = "http", {"/": refused}
        return True

    def get(self, path):
        if path not in self.seen:
            self.seen[path] = self._get(path)
        return self.seen[path]

    def _get(self, path):
        left = self.deadline - time.monotonic()
        if left <= 0:
            return None
        sock = timer = None
        try:
            sock = socket.create_connection((self.ip, self.port), min(HTTP_TIMEOUT, left))
            if self.scheme == "https":
                # Certificates on a home network are often self-signed. Nothing secret is sent.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, do_handshake_on_connect=False)
            # The socket timeout is per read. This ends a server that sends a byte now and then.
            timer = threading.Timer(min(HTTP_TIMEOUT, left), hang_up, [sock])
            timer.daemon = True
            timer.start()
            if self.scheme == "https":
                sock.do_handshake()
            conn = http.client.HTTPConnection(self.ip, self.port)
            conn.sock = sock
            conn.request("GET", path, headers={
                "User-Agent": f"photophore-check/{VERSION} (+https://photophore.dev)", "Accept": "*/*"})
            r = conn.getresponse()
            headers = {k.lower(): v for k, v in r.getheaders()}
            body = b""
            if "event-stream" not in headers.get("content-type", ""):  # a stream never ends
                body = self._body(r)
            return Reply(r.status, headers, body)
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            if timer:
                timer.cancel()
            if sock:
                sock.close()

    @staticmethod
    def _body(r):
        """Up to MAX_BODY. What arrived before an error still counts."""
        body = b""
        try:
            while len(body) < MAX_BODY:
                chunk = r.read1(8192)
                if not chunk:
                    break
                body += chunk
        except (OSError, http.client.HTTPException, ValueError):
            pass
        return body


def hang_up(sock):
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)  # also for TLS: no goodbye, just stop
    except OSError:
        pass


# ---------------------------------------------------------------- rules

def dig(data, dotted):
    for part in dotted.split("."):
        if not isinstance(data, dict) or part not in data:
            return _MISSING
        data = data[part]
    return data


def matches(rule, reply):
    if reply is None:
        return False
    status = rule.get("status", 200)
    if reply.status not in (status if isinstance(status, list) else [status]):
        return False
    for name, needle in rule.get("header_contains", {}).items():
        if needle.lower() not in reply.headers.get(name.lower(), "").lower():
            return False
    wanted_type = rule.get("content_type_contains")
    if wanted_type and wanted_type.lower() not in reply.headers.get("content-type", "").lower():
        return False
    if "json_keys" in rule:
        data = reply.json()
        return isinstance(data, dict) and all(k in data for k in rule["json_keys"])
    if "json_equals" in rule:
        data = reply.json()
        return all(dig(data, k) == v for k, v in rule["json_equals"].items())
    return "status" in rule or bool(wanted_type)


def identify(port, rules):
    for rule in rules:
        ident = rule["identify"]
        if not matches(ident, port.get(ident["path"])):
            continue
        confirm = ident.get("confirm")
        if confirm:
            reply = port.get(confirm["path"])
            if reply is None or not (reply.status in confirm.get("statuses", []) or matches(confirm, reply)):
                continue
        return rule
    return None


def login_state(port, rule):
    """'none', 'required' or 'unknown'."""
    if "auth" not in rule:
        return "unknown"
    reply = port.get(rule["auth"]["path"])
    if reply is not None and reply.status in (401, 403):
        return "required"
    if reply is None or reply.status != 200:
        return "unknown"
    if "json_path" in rule["auth"]:  # the service says itself whether it has a password
        return {"True": "required", "False": "none"}.get(str(dig(reply.json(), rule["auth"]["json_path"])), "unknown")
    return "none"


def inspect(ip, number, port=None):
    """A result dict for an AI service, 'web' for another web service, or None."""
    port = port or Port(ip, number)
    if not port.open():
        return None
    rule = identify(port, RULES)
    if rule is None:
        return "web"
    login, note = login_state(port, rule), ""
    if rule["name"] == "mcp-http" and login != "none":
        # The same port can also serve models to anyone. That matters more.
        other = identify(port, [r for r in RULES if r["name"] == "openai-compatible"])
        if other and login_state(port, other) == "none":
            rule, login = other, "none"
    if rule["name"] == "open-webui":
        config = port.get("/api/config").json()
        login = {"True": "required", "False": "none"}.get(str(dig(config, "features.auth")), "unknown")
        if login == "required" and dig(config, "features.enable_signup") is True:
            note = "anyone who can reach it can sign up for an account"
    version = ""
    if "version" in rule:
        reply = port.get(rule["version"]["path"])
        value = dig(reply.json(), rule["version"]["json_path"]) if reply else _MISSING
        version = clean(value, 24) if isinstance(value, (str, int, float)) else ""
    models = None
    if "models" in rule and login != "required":
        reply = port.get(rule["models"]["path"])
        items = dig(reply.json(), rule["models"]["list"]) if reply else _MISSING
        if isinstance(items, list):
            models = len(items)
    return {"address": ip, "port": number, "service": rule["name"], "version": version,
            "login": login, "models": models, "note": note}


# ---------------------------------------------------------------- run and report

def scan(targets, ports, progress=lambda done, total: None):
    """(results, number of other web services, devices that answered, open (address, port) pairs)."""
    jobs = [(ip, p) for p in ports for ip in targets]
    found, alive = [], set()
    with ThreadPoolExecutor(WORKERS) as pool:
        states = pool.map(lambda job: port_state(*job), jobs)
        for done, (job, state) in enumerate(zip(jobs, states), 1):
            if state:
                alive.add(job[0])
            if state == "open":
                found.append(job)
            if done % 200 == 0 or done == len(jobs):
                progress(done, len(jobs))
    with ThreadPoolExecutor(32) as pool:
        answers = list(pool.map(lambda job: inspect(*job), found))
    results = [a for a in answers if isinstance(a, dict)]
    results.sort(key=lambda r: (ipaddress.ip_address(r["address"]), r["port"]))
    return results, answers.count("web"), alive, set(found)


def mark_reach(results, own, own_checked, opened=frozenset()):
    """Where each service can be reached from. A service on this device that also
    answers on its network address is listed once, as reachable."""
    on_network = {r["port"] for r in results if r["address"] == own}
    kept = []
    for r in results:
        loopback = ipaddress.ip_address(r["address"]).is_loopback
        if loopback and r["port"] in on_network:
            continue
        r["reach"] = "network" if not loopback else "not checked"
        if loopback and own_checked and (own, r["port"]) not in opened:
            r["reach"] = "this device only"
        r["this_device"] = loopback or r["address"] == own
        r["open"] = r["reach"] == "network" and r["login"] == "none"
        kept.append(r)
    return kept


def describe(r):
    name = LABELS.get(r["service"], r["service"]) + (f" {r['version']}" if r["version"] else "")
    where = f"{r['address']}:{r['port']}" + ("  (this device)" if r["this_device"] else "")
    return f"{name}  at  {where}"


def grouped(opened):
    """One entry per service and device: a decoy or a proxy can answer on many ports."""
    groups = {}
    for r in opened:
        groups.setdefault((r["address"], r["service"], r["login"]), []).append(r)
    return list(groups.values())


def report(results, web, alive, own, seconds, color, local=False):
    def paint(code, text):
        return f"\033[{code}m{text}\033[0m" if color else text

    lines = []
    opened = [r for r in results if r["open"]]
    for r, *more in grouped(opened):
        lines.append(paint("1;31", "OPEN   ") + describe(r))
        if more:
            lines.append("       Also on port " + ", ".join(str(m["port"]) for m in more) + ".")
        detail = "It answers without a login."
        if r["models"]:
            detail += f" It lists {r['models']} model{'s' if r['models'] != 1 else ''}."
        lines += ["       " + detail, "       Fix: " + FIXES.get(r["service"], GENERAL_FIX), ""]
    for r in results:
        if r["open"]:
            continue
        if r["reach"] == "this device only":
            lines.append(paint("32", "ok     ") + describe(r) + f": does not answer on {own}")
        elif r["reach"] == "not checked":
            lines.append(paint("33", "check  ") + describe(r) + ": could not test if other devices reach it")
        elif r["note"]:
            lines.append(paint("33", "check  ") + describe(r) + ": asks for a login, but " + r["note"])
        elif r["login"] == "required":
            lines.append(paint("32", "ok     ") + describe(r) + ": asks for a login")
        else:
            lines.append(paint("33", "check  ") + describe(r) + ": could not tell if it needs a login")
    if results and not opened:
        lines.append("")
    others = len(alive - {own, "127.0.0.1"})
    count = len(grouped(opened))
    if count:
        lines.append(paint("1", f"{count} AI service{'s' if count != 1 else ''} on this network "
                                f"{'are' if count != 1 else 'is'} open to anyone who can reach "
                                f"{'them' if count != 1 else 'it'}."))
    else:
        lines.append(paint("1", "No open AI service found."))
    answered = "This device only; " if local else f"{others} other device{'s' if others != 1 else ''} answered; "
    lines.append(f"Checked {len(PORTS)} common AI ports in {seconds:.0f} s. {answered}"
                 f"{web} other web service{'s' if web != 1 else ''} not recognised as AI.")
    if any(r["this_device"] and r["open"] for r in results):
        lines.append("For this device, a firewall may still block others. Run the check from another device to be sure.")
    lines.append("This checks from inside your network. It cannot see what your router exposes to the "
                 "internet, and a service on an unusual port is missed.")
    if not others and not local and sys.platform == "darwin":
        lines.append("No other device answered. On a Mac, allow your terminal in System Settings, "
                     "Privacy & Security, Local Network, and run it again.")
    if count:
        lines += ["", "In Docker, publish the port on this machine only: -p 127.0.0.1:PORT:PORT",
                  "Steps for each service: https://docs.photophore.dev/SECURE-AI/"]
    lines += ["", "To watch for this all the time: https://github.com/Phrourios/photophore"]
    return "\n".join(lines)


def use_color():
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return False
    return sys.platform != "win32" or "WT_SESSION" in os.environ  # older consoles print the codes


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="check.py", description="Find AI services on your network that answer without a login.",
        epilog="Only check a network that you own or have permission to test.")
    parser.add_argument("target", nargs="?", help="a private network or address; default: the /24 this device is on")
    parser.add_argument("--local", action="store_true", help="check this device only")
    parser.add_argument("--skip", action="append", default=[], metavar="ADDRESS",
                        help="leave out an address or network; can be used more than once")
    parser.add_argument("--yes", "-y", action="store_true", help="do not ask before the check starts")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)

    own = own_address()
    try:
        skipped = [ipaddress.ip_network(s, strict=False) for s in args.skip]
        if args.local and args.target:
            raise ValueError("use --local or a target, not both")
        if args.target:
            nets = [parse_target(args.target)]
        elif own is None and not args.local:
            raise ValueError("this device has no network address. Use --local, or give a network")
        else:
            nets = [parse_target("127.0.0.1")]
            if own:
                try:
                    nets.append(parse_target(own if args.local else f"{own}/24"))
                except ValueError:
                    if not args.local:
                        raise ValueError(f"this device's main address, {own}, is not on a private network "
                                         "(a VPN can cause this). Give your network, such as 192.168.1.0/24")
    except ValueError as e:
        print(f"check.py: {e}", file=sys.stderr)
        return 2
    targets = [str(ip) for net in nets for ip in net.hosts()
               if not any(ip in s for s in skipped)]
    if not targets:
        print("check.py: nothing left to check", file=sys.stderr)
        return 2

    asks = any(n.num_addresses > 1 for n in nets) and not args.yes
    if asks:
        print(f"This checks {nets[-1]} for AI services that answer without a login. It only reads,\n"
              "and sends nothing outside your network. Only check a network you may test.", file=sys.stderr)
        if not sys.stdin.isatty():
            print("check.py: add --yes to start without a question", file=sys.stderr)
            return 2
        print("Start? [Y/n] ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().lower() not in ("\n", "y\n", "yes\n"):  # end of input is a no
            return 2

    live = sys.stderr.isatty()

    def progress(done, total):
        if live:
            print(f"\rChecking... {100 * done // total}%", end="" if done < total else "\r" + " " * 20 + "\r",
                  file=sys.stderr, flush=True)

    started = time.monotonic()
    try:
        results, web, alive, opened = scan(targets, PORTS, progress)
    except RuntimeError as e:
        print(f"check.py: {e}", file=sys.stderr)
        return 2
    results = mark_reach(results, own, own in targets, opened)
    seconds = time.monotonic() - started
    if args.json:
        print(json.dumps({"version": VERSION, "networks": [str(n) for n in nets], "seconds": round(seconds, 1),
                          "devices_answered": len(alive - {"127.0.0.1"}), "other_web_services": web,
                          "services": results}, indent=2))
    else:
        print(report(results, web, alive, own, seconds, use_color(), args.local))
    return 1 if any(r["open"] for r in results) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
