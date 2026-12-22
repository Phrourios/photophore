"""Read-only adapter for llama-swap's /api/events stream.

The stream carries model state changes and in-flight requests. It also carries
log text, which is dropped before it is parsed. The adapter sends one GET. It
never loads or unloads a model and never calls a generation endpoint.

Checked against llama-swap v257.
"""
import http.client
import json

MAX_LINE = 4 * 1024 * 1024
READ_TIMEOUT_S = 60.0
STATES = ("stopped", "starting", "ready", "stopping", "shutdown", "failed")
NAME = "llama-swap"


class AdapterError(Exception):
    pass


def parse(line: bytes):
    """("models", {id: state}) or ("inflight", {...}), or None for the rest.

    Raises AdapterError when a line that should be one of these is malformed:
    a gap in the evidence must show, not pass as quiet.
    """
    if not line.startswith(b"data:"):
        return None
    body = line[5:].strip()
    if b'"logData"' in body[:64]:
        return None
    try:
        outer = json.loads(body)
        kind = outer.get("type")
        if kind not in ("modelStatus", "inflight"):
            return None
        data = outer.get("data")
        if isinstance(data, str):
            data = json.loads(data)
        if kind == "modelStatus":
            # Peer models run on another machine and carry no state.
            return "models", {str(m["id"])[:128]: str(m.get("state") or "stopped")
                              for m in data if not m.get("peerID")}
        return "inflight", _inflight(data)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise AdapterError(f"malformed event ({type(exc).__name__})") from None


def _entry(raw: dict) -> dict:
    return {
        "id": str(raw["id"])[:128], "model": str(raw.get("model") or "")[:128],
        "path": str(raw.get("req_path") or "/"), "method": str(raw.get("method") or "POST"),
        "remote_ip": str(raw.get("remote_ip") or "")[:64],
        "headers": raw.get("req_headers") or {}, "timestamp": str(raw.get("timestamp") or "")[:40],
    }


def _inflight(data: dict) -> dict:
    op = data["operation"]
    if op == "snapshot":
        return {"op": op, "requests": [_entry(r) for r in data.get("requests") or []]}
    if op == "upsert":
        return {"op": op, "requests": [_entry(data["request"])]}
    if op == "remove":
        return {"op": op, "id": str(data["id"])[:128]}
    raise ValueError("operation")


def stream(service, timeout: float = READ_TIMEOUT_S):
    """Yield parsed items until the connection ends. Raises AdapterError."""
    conn = http.client.HTTPConnection(service.address, service.port, timeout=timeout)
    headers = {"Accept": "text/event-stream", "User-Agent": "photophore-ai-activity"}
    if service.api_key:
        headers["Authorization"] = f"Bearer {service.api_key}"
    try:
        conn.request("GET", "/api/events", headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raise AdapterError(f"/api/events answered {response.status}")
        if "text/event-stream" not in (response.getheader("content-type") or ""):
            raise AdapterError("/api/events is not an event stream")
        while True:
            line = response.readline(MAX_LINE + 1)
            if not line:
                raise AdapterError("stream ended")
            if len(line) > MAX_LINE:
                raise AdapterError("event line over the size cap")
            item = parse(line)
            if item:
                yield item
    except (OSError, http.client.HTTPException) as exc:
        raise AdapterError(type(exc).__name__) from None
    finally:
        conn.close()
