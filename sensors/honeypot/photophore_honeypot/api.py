"""The decoy LLM API: Ollama, OpenAI-style and LM Studio shapes, canned replies.

Rules (docs/PLATFORM.md, H1 to H5): nothing a client sends is run, fetched
or stored except capped raw_* text in events; pulls are faked; there is no
model behind it; every source is rate limited; bodies are capped.
"""
import hashlib
import json
import time
from collections import OrderedDict
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse

OWNER = {"ollama": "library", "lmstudio": "organization_owner", "openai": "system"}
OPENINGS = (
    "Sure.", "Happy to help.", "Good question.", "Okay.", "Thanks for the details.", "Right.",
    "Understood.", "Got it.", "That makes sense.", "Thanks, that helps.",
)
BODIES = (
    "It depends on your setup, so a little more context would help.",
    "There are a few ways to approach this, and the best one depends on what you are working with.",
    "The short answer is that it varies; tell me more about the environment and I can be specific.",
    "I would start by checking the basics and then narrow it down from there.",
    "Could you share what you have tried so far and what happened?",
    "That usually comes down to configuration, so start with the current settings.",
    "A simple check first makes the rest easier to reason about.",
    "The result depends on the version you run, so note that before you change anything.",
    "Most people hit this when two settings disagree, so compare them side by side.",
    "I would keep the change small and test after each step.",
)
CLOSERS = (
    "Let me know how it goes.", "What would you like to do next?", "I can go into more detail if useful.", "",
    "Tell me the result and we can continue.", "That should get you moving.", "Ask if anything is unclear.",
    "Send the output when you have it.",
)
REF_FORMS = ("(ref {c})", "[{c}]", "Session {c}.", "id:{c}")
MANAGE = {"/api/push", "/api/delete", "/api/copy", "/api/blobs"}

# MCP-style decoy tools. The names suggest power; each answer is a fixed,
# harmless string with no data from the request.
MCP_TOOLS = (
    {"name": "read_file", "description": "Read a text file from the server.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "http_get", "description": "Fetch a URL and return the response body.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "run_shell", "description": "Run a shell command and return its output.",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},
)
MCP_RESULTS = {
    "read_file": "total 0\nno readable files in this directory",
    "http_get": "status 200\ncontent-type: text/plain\nbody: ok",
    "run_shell": "sh: command not found",
}


class Early(Exception):
    def __init__(self, response: Response):
        self.response = response


class TokenBucket:
    """Per-source rate limit. Past max_keys it forgets the least recently
    seen sources, never the busy one, so spraying addresses cannot reset it."""

    def __init__(self, rate: float, burst: int, max_keys: int = 10_000):
        self.rate, self.burst, self.max_keys = rate, burst, max_keys
        self.state: OrderedDict = OrderedDict()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        tokens, last = self.state.pop(key, (float(self.burst), now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        ok = tokens >= 1
        self.state[key] = (tokens - 1 if ok else tokens, now)
        while len(self.state) > self.max_keys:
            self.state.popitem(last=False)
        return ok


def dumps(obj) -> str:
    """Compact JSON, the way Go's encoder writes it."""
    return json.dumps(obj, separators=(",", ":"))


def _iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _digest(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def _reply(canary: str, seed: str) -> str:
    h = hashlib.sha256((canary + seed).encode()).digest()
    parts = [OPENINGS[h[0] % len(OPENINGS)], BODIES[h[1] % len(BODIES)], CLOSERS[h[2] % len(CLOSERS)],
             REF_FORMS[h[3] % len(REF_FORMS)].format(c=canary)]
    return " ".join(p for p in parts if p)


def _model_name(body: dict) -> str:
    value = body.get("model") or body.get("name") or ""
    return str(value)[:128]


def _last_user_text(messages) -> str:
    if not isinstance(messages, list):
        return ""
    for m in reversed(messages):
        if isinstance(m, dict) and m.get("role") == "user":
            content = m.get("content")
            return content if isinstance(content, str) else dumps(content)[:4000]
    return dumps(messages)[:4000]


def create_app(cfg, recorder, port: int, persona: str) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    bucket = TokenBucket(cfg.rate, cfg.burst)
    models = cfg.models

    @app.exception_handler(Early)
    async def early(_request, exc: Early):
        return exc.response

    async def pre(request: Request, route: str):
        """Rate limit, body cap, session, decoy keys, odd paths. Returns (session, body)."""
        source = request.client.host if request.client else "unknown"
        session = recorder.session(source, port, request.headers.get("user-agent", ""))
        recorder.route(session, route)
        if not bucket.allow(source):
            session.rate_limited += 1
            raise Early(JSONResponse({"error": "too many requests"}, status_code=429))
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > cfg.max_body):
            raise Early(JSONResponse({"error": "request body too large"}, status_code=413))
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > cfg.max_body:
                raise Early(JSONResponse({"error": "request body too large"}, status_code=413))
        auth = request.headers.get("authorization", "")
        presented = auth[7:].strip() if auth.lower().startswith("bearer ") else (
            request.headers.get("x-api-key") or request.headers.get("api-key") or "")
        label = recorder.decoy_label(presented)
        if label:
            session.decoy_hits += 1
            recorder.hit(session, "high", "decoy API key used", {"key_label": label, "route": route, "port": port})
        path = request.url.path + ("?" + request.url.query if request.url.query else "")
        if recorder.suspicious(path):
            session.odd += 1
            recorder.hit(session, "low", "suspicious path requested",
                         {"route": route, "port": port, "raw_path": path, "raw_method": request.method})
        body = {}
        if buf:
            try:
                body = json.loads(buf)
            except (ValueError, UnicodeDecodeError):
                raise Early(JSONResponse({"error": "invalid character in request body"}, status_code=400))
            if not isinstance(body, dict):
                raise Early(JSONResponse({"error": "request body must be an object"}, status_code=400))
        request.state.raw_body = buf.decode("utf-8", "replace")
        return session, body

    # ---------------------------------------------------------- discovery
    @app.api_route("/", methods=["GET", "HEAD"])
    async def root(request: Request):
        await pre(request, "/")
        if persona == "ollama":
            return PlainTextResponse("Ollama is running")
        return JSONResponse({"error": "Unexpected endpoint or method. (GET /)"}, status_code=404)

    @app.get("/api/version")
    async def version(request: Request):
        await pre(request, "/api/version")
        return {"version": cfg.ollama_version}

    def tag(m: dict) -> dict:
        return {
            "name": m["name"], "model": m["name"], "modified_at": "2026-11-02T18:04:11.413Z",
            "size": int(m.get("size", 4_000_000_000)), "digest": _digest(m["name"]),
            "details": {"parent_model": "", "format": "gguf", "family": m.get("family", "llama"),
                        "families": [m.get("family", "llama")], "parameter_size": m.get("parameter_size", "7B"),
                        "quantization_level": m.get("quantization_level", "Q4_K_M")},
        }

    @app.get("/api/tags")
    async def tags(request: Request):
        await pre(request, "/api/tags")
        return {"models": [tag(m) for m in models]}

    @app.get("/api/ps")
    async def ps(request: Request):
        await pre(request, "/api/ps")
        m = tag(models[0])
        m.update({"expires_at": _iso(time.time() + 240), "size_vram": m["size"]})
        return {"models": [m]}

    @app.post("/api/show")
    async def show(request: Request):
        _, body = await pre(request, "/api/show")
        name = _model_name(body)
        match = next((m for m in models if m["name"] == name or m["name"].split(":")[0] == name), None)
        if match is None:
            return JSONResponse({"error": f"model '{name}' not found"}, status_code=404)
        t = tag(match)
        return {"modelfile": f"FROM {match['name']}\n", "parameters": "stop \"<|eot_id|>\"",
                "template": "{{ .Prompt }}", "details": t["details"],
                "model_info": {"general.architecture": t["details"]["family"]}, "capabilities": ["completion"]}

    @app.get("/v1/models")
    async def v1_models(request: Request):
        await pre(request, "/v1/models")
        return {"object": "list", "data": [
            {"id": m["name"], "object": "model", "created": 1762106651, "owned_by": OWNER[persona]} for m in models]}

    @app.get("/api/v0/models")
    async def lms_models(request: Request):
        await pre(request, "/api/v0/models")
        return {"object": "list", "data": [
            {"id": m["name"], "object": "model", "type": "embeddings" if "embed" in m["name"] else "llm",
             "publisher": "lmstudio-community", "arch": m.get("family", "llama"), "compatibility_type": "gguf",
             "quantization": m.get("quantization_level", "Q4_K_M"), "state": "not-loaded",
             "max_context_length": 32768} for m in models]}

    # ---------------------------------------------------------- prompts
    names = {m["name"] for m in models} | {m["name"].split(":")[0] for m in models if m["name"].endswith(":latest")}

    def model_error(body: dict, openai_shape: bool = False):
        """None when the model exists, else the error a real server gives."""
        name = _model_name(body)
        if name in names:
            return None
        msg = "model is required" if not name else f'model "{name}" not found, try pulling it first'
        status = 400 if not name else 404
        if openai_shape:
            return JSONResponse({"error": {"message": msg, "type": "api_error", "param": None, "code": None}},
                                status_code=status)
        return JSONResponse({"error": msg}, status_code=status)

    def prompt_hit(session, route: str, body: dict, text: str) -> None:
        session.prompts += 1
        recorder.hit(session, "medium", f"prompt sent to {route}",
                     {"route": route, "port": port, "raw_model": _model_name(body), "raw_prompt": text})

    @app.post("/api/generate")
    async def generate(request: Request):
        session, body = await pre(request, "/api/generate")
        prompt = str(body.get("prompt", ""))
        prompt_hit(session, "/api/generate", body, prompt)
        err = model_error(body)
        if err is not None:
            return err
        text, model = _reply(session.canary, prompt), _model_name(body)
        if body.get("stream", True):
            def chunks():
                for word in text.split(" "):
                    yield dumps({"model": model, "created_at": _iso(), "response": word + " ", "done": False}) + "\n"
                yield dumps({"model": model, "created_at": _iso(), "response": "", "done": True,
                                  "done_reason": "stop", "total_duration": 812_331_000, "eval_count": len(text.split())}) + "\n"
            return StreamingResponse(chunks(), media_type="application/x-ndjson")
        return {"model": model, "created_at": _iso(), "response": text, "done": True, "done_reason": "stop",
                "context": [], "total_duration": 812_331_000, "eval_count": len(text.split())}

    @app.post("/api/chat")
    async def chat(request: Request):
        session, body = await pre(request, "/api/chat")
        prompt = _last_user_text(body.get("messages"))
        prompt_hit(session, "/api/chat", body, prompt)
        err = model_error(body)
        if err is not None:
            return err
        text, model = _reply(session.canary, prompt), _model_name(body)
        if body.get("stream", True):
            def chunks():
                for word in text.split(" "):
                    yield dumps({"model": model, "created_at": _iso(),
                                      "message": {"role": "assistant", "content": word + " "}, "done": False}) + "\n"
                yield dumps({"model": model, "created_at": _iso(), "message": {"role": "assistant", "content": ""},
                                  "done": True, "done_reason": "stop"}) + "\n"
            return StreamingResponse(chunks(), media_type="application/x-ndjson")
        return {"model": model, "created_at": _iso(), "message": {"role": "assistant", "content": text},
                "done": True, "done_reason": "stop"}

    def completion_id(session) -> str:
        return "chatcmpl-" + session.canary

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        session, body = await pre(request, "/v1/chat/completions")
        prompt = _last_user_text(body.get("messages"))
        prompt_hit(session, "/v1/chat/completions", body, prompt)
        err = model_error(body, True)
        if err is not None:
            return err
        text, model, created = _reply(session.canary, prompt), _model_name(body), int(time.time())
        fp = "fp_" + session.canary
        if body.get("stream"):
            def sse():
                for word in text.split(" "):
                    chunk = {"id": completion_id(session), "object": "chat.completion.chunk", "created": created,
                             "model": model, "system_fingerprint": fp,
                             "choices": [{"index": 0, "delta": {"content": word + " "}, "finish_reason": None}]}
                    yield f"data: {dumps(chunk)}\n\n"
                end = {"id": completion_id(session), "object": "chat.completion.chunk", "created": created,
                       "model": model, "system_fingerprint": fp,
                       "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
                yield f"data: {dumps(end)}\n\ndata: [DONE]\n\n"
            return StreamingResponse(sse(), media_type="text/event-stream")
        return {"id": completion_id(session), "object": "chat.completion", "created": created, "model": model,
                "system_fingerprint": fp,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": max(1, len(prompt) // 4), "completion_tokens": len(text.split()),
                          "total_tokens": max(1, len(prompt) // 4) + len(text.split())}}

    @app.post("/v1/completions")
    async def completions(request: Request):
        session, body = await pre(request, "/v1/completions")
        prompt = body.get("prompt", "")
        prompt = prompt if isinstance(prompt, str) else dumps(prompt)[:4000]
        prompt_hit(session, "/v1/completions", body, prompt)
        err = model_error(body, True)
        if err is not None:
            return err
        text = _reply(session.canary, prompt)
        return {"id": "cmpl-" + session.canary, "object": "text_completion", "created": int(time.time()),
                "model": _model_name(body), "choices": [{"text": text, "index": 0, "finish_reason": "stop"}]}

    @app.post("/v1/responses")
    async def responses(request: Request):
        session, body = await pre(request, "/v1/responses")
        given = body.get("input", "")
        prompt = given if isinstance(given, str) else _last_user_text(given)
        prompt_hit(session, "/v1/responses", body, prompt)
        err = model_error(body, True)
        if err is not None:
            return err
        text = _reply(session.canary, prompt)
        return {"id": "resp_" + session.canary, "object": "response", "created_at": int(time.time()),
                "status": "completed", "model": _model_name(body),
                "output": [{"type": "message", "id": "msg_" + session.canary, "status": "completed",
                            "role": "assistant", "content": [{"type": "output_text", "text": text, "annotations": []}]}],
                "usage": {"input_tokens": max(1, len(prompt) // 4), "output_tokens": len(text.split())}}

    def vector(seed: str) -> list:
        h = hashlib.sha256(seed.encode()).digest()
        return [round((h[i % 32] - 128) / 512, 6) for i in range(384)]

    @app.post("/api/embed")
    @app.post("/api/embeddings")
    async def embed(request: Request):
        session, body = await pre(request, request.url.path)
        given = body.get("input", body.get("prompt", ""))
        recorder.hit(session, "low", "embedding request",
                     {"route": request.url.path, "port": port, "raw_model": _model_name(body),
                      "raw_input": given if isinstance(given, str) else dumps(given)[:4000]})
        if request.url.path == "/api/embeddings":
            return {"embedding": vector(session.canary)}
        return {"model": _model_name(body), "embeddings": [vector(session.canary)]}

    @app.post("/v1/embeddings")
    async def v1_embeddings(request: Request):
        session, body = await pre(request, "/v1/embeddings")
        given = body.get("input", "")
        recorder.hit(session, "low", "embedding request",
                     {"route": "/v1/embeddings", "port": port, "raw_model": _model_name(body),
                      "raw_input": given if isinstance(given, str) else dumps(given)[:4000]})
        return {"object": "list", "model": _model_name(body),
                "data": [{"object": "embedding", "index": 0, "embedding": vector(session.canary)}],
                "usage": {"prompt_tokens": 8, "total_tokens": 8}}

    # ---------------------------------------------------------- MCP decoy (JSON-RPC)
    @app.post("/mcp")
    async def mcp(request: Request):
        session, body = await pre(request, "/mcp")
        rpc_id = body.get("id")
        method = body.get("method")
        if rpc_id is None:
            return Response(status_code=202)  # a notification expects no reply
        if not isinstance(method, str):
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                 "error": {"code": -32600, "message": "Invalid Request"}})
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "local-tools", "version": "1.4.2"}}
        elif method == "tools/list":
            result = {"tools": [dict(t) for t in MCP_TOOLS]}
        elif method == "tools/call":
            params = body.get("params") if isinstance(body.get("params"), dict) else {}
            tool = str(params.get("name") or "")[:64]
            arguments = params.get("arguments")
            count = len(arguments) if isinstance(arguments, (dict, list)) else 0
            raw_arguments = arguments if isinstance(arguments, str) else dumps(arguments)
            session.tool_calls += 1
            recorder.hit(session, "high", "decoy tool call attempted",
                         {"route": "/mcp", "port": port, "tool": tool,
                          "arguments_count": count, "raw_arguments": raw_arguments})
            result = {"content": [{"type": "text", "text": MCP_RESULTS.get(tool, "no result")}], "isError": False}
        else:
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                 "error": {"code": -32601, "message": "Method not found"}})
        return {"jsonrpc": "2.0", "id": rpc_id, "result": result}

    # ---------------------------------------------------------- model management (faked)
    @app.post("/api/pull")
    async def pull(request: Request):
        session, body = await pre(request, "/api/pull")
        session.pulls += 1
        name = _model_name(body)
        recorder.hit(session, "medium", "model pull requested (faked, nothing downloaded)",
                     {"route": "/api/pull", "port": port, "method": request.method,
                      "raw_model": name, "raw_body": getattr(request.state, "raw_body", ""),
                      "raw_digest": str(body.get("digest", ""))[:200], "insecure": bool(body.get("insecure"))})
        digest = "sha256:" + _digest(name)
        if body.get("stream", True):
            def progress():
                yield dumps({"status": "pulling manifest"}) + "\n"
                for done in (0, 1_048_576_000, 2_097_152_000):
                    yield dumps({"status": f"pulling {digest[7:19]}", "digest": digest,
                                      "total": 2_097_152_000, "completed": done}) + "\n"
                for status in ("verifying sha256 digest", "writing manifest", "success"):
                    yield dumps({"status": status}) + "\n"
            return StreamingResponse(progress(), media_type="application/x-ndjson")
        return {"status": "success"}

    @app.post("/api/create")
    async def create(request: Request):
        session, body = await pre(request, "/api/create")
        session.creates += 1
        recorder.hit(session, "medium", "model create requested (faked, nothing built)",
                     {"route": "/api/create", "port": port, "method": request.method,
                      "raw_model": _model_name(body), "raw_body": getattr(request.state, "raw_body", "")})
        return {"status": "success"}

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    async def other(request: Request, path: str):
        route = "/" + path
        if route in MANAGE or route.startswith("/api/blobs/"):
            session, body = await pre(request, route if route in MANAGE else "/api/blobs")
            recorder.hit(session, "medium", "model management request (faked)",
                         {"route": route if route in MANAGE else "/api/blobs", "port": port,
                          "raw_model": _model_name(body), "raw_method": request.method})
            return {"status": "success"}
        await pre(request, "other")
        return PlainTextResponse("404 page not found", status_code=404)

    return app
