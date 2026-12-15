"""The ingest app: the only way sensor events reach Photophore.

It runs as its own process (scripts/run_ingest.py), apart from the hub UI.
It shares the database, but no routes, sessions, templates or auth code.
Four routes exist; every other path is a 404:

- POST /ingest/v1/events: one signed batch from one sensor.
- POST /ingest/v1/join: a fleet node trades a one-time join token for a
  key. The node stays pending, and its batches are refused, until an admin
  approves it on the Fleet page (added 2026-12-14).
- POST /ingest/v1/artifact: an approved code node pushes a declared
  inventory or a reach document, signed like a batch (fleet step 2,
  added 2026-12-14).
- GET /metrics: Prometheus text, behind a bearer token.

It never calls out and never connects to a sensor. See docs/PLATFORM.md.
"""
import json
import time
from collections import OrderedDict
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from . import db as dbmod
from . import platform_store as store
from . import signing


class TokenBucket:
    """In-memory rate limit: `rate` tokens per second, up to `burst`."""

    def __init__(self, rate: float, burst: int, max_keys: int = 10_000):
        self.rate, self.burst, self.max_keys = rate, burst, max_keys
        self._state: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        tokens, last = self._state.pop(key, (float(self.burst), now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        ok = tokens >= 1
        self._state[key] = (tokens - 1 if ok else tokens, now)
        # Bound memory under a spray of addresses: forget the least recently
        # seen keys, never clear all (that would reset a limited source).
        while len(self._state) > self.max_keys:
            self._state.popitem(last=False)
        return ok


class TooLarge(Exception):
    pass


async def _read_capped(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise TooLarge
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise TooLarge
    return bytes(buf)


def _deny(status: int = 401) -> JSONResponse:
    # One generic answer: the caller learns nothing about which check failed.
    # The admin sees the reason on the sensors page.
    return JSONResponse({"error": "unauthorized" if status == 401 else "rejected"}, status_code=status)


def create_ingest_app(source_rate: float = 2.0, source_burst: int = 120,
                      sensor_rate: float = 1.0, sensor_burst: int = 60) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        dbmod.init_schema()
        yield

    app = FastAPI(title="Photophore ingest", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    per_source = TokenBucket(source_rate, source_burst)
    per_sensor = TokenBucket(sensor_rate, sensor_burst)
    # Join attempts: a few per minute per address, so a token cannot be
    # guessed online. Tokens carry 192 bits anyway.
    per_join = TokenBucket(0.05, 5)
    # Artifact pushes: one declared inventory plus a reach document per repo
    # each sync. Up to 70 at once (the per-node cap is 64), then one per 10 s.
    per_artifact = TokenBucket(0.1, 70)

    @app.post("/ingest/v1/join")
    async def join(request: Request):
        address = request.client.host if request.client else ""
        if not per_join.allow(address):
            return JSONResponse({"error": "rate limited"}, status_code=429)
        try:
            body = await _read_capped(request, 4096)
            payload = json.loads(body)
        except TooLarge:
            return JSONResponse({"error": "body too large"}, status_code=413)
        except (ValueError, UnicodeDecodeError):
            return JSONResponse({"error": "body is not JSON"}, status_code=400)
        if not isinstance(payload, dict):
            return JSONResponse({"error": "body is not an object"}, status_code=400)
        conn = dbmod.get_conn()
        try:
            result = store.redeem_join_token(
                conn, payload.get("token"), str(payload.get("name") or ""),
                payload.get("hostname") or "", address)
        except ValueError as exc:
            reason = str(exc)
            if reason.startswith("name:") or reason == "a sensor with that name exists":
                # The caller holds a valid token; tell it to pick another name.
                return JSONResponse({"error": reason}, status_code=409)
            return _deny()
        return JSONResponse(result, status_code=201)

    async def signed(request: Request, limit: int):
        """Run the sensor gate: (conn, sensor, body), or a refusal response.

        Size cap, known active sensor, source allow list, signature with any
        key still in its overlap window, single-use nonce, node approval and
        the per-sensor rate limit, in that order. Both signed routes use it.
        """
        address = request.client.host if request.client else ""
        if not per_source.allow(address):
            return JSONResponse({"error": "rate limited"}, status_code=429)
        try:
            body = await _read_capped(request, limit)
        except TooLarge:
            return JSONResponse({"error": "body too large"}, status_code=413)

        conn = dbmod.get_conn()
        sensor = store.active_sensor(conn, request.headers.get(signing.HEADER_SENSOR, ""))
        if sensor is None:
            return _deny()
        if not store.source_allowed(sensor, address):
            store.record_reject(conn, sensor["id"], f"source address {address[:45]} is not on the allow list")
            return _deny()
        nonce = request.headers.get(signing.HEADER_NONCE, "")
        # Try the active keys in order: the current key, then any retired key
        # still inside its rotation overlap window. The timestamp and nonce
        # checks below are unchanged.
        reason = "bad signature"
        for candidate in store.key_candidates(conn, sensor):
            reason = signing.check(
                candidate, request.headers.get(signing.HEADER_TS, ""), nonce,
                request.headers.get(signing.HEADER_SIG, ""), body,
            )
            if reason is None:
                break
        if reason:
            store.record_reject(conn, sensor["id"], reason)
            return _deny()
        if not store.use_nonce(conn, sensor["id"], nonce):
            store.record_reject(conn, sensor["id"], "nonce reused")
            return _deny()
        if sensor["kind"] == store.NODE_SENSOR_KIND and store.node_status(conn, sensor["id"]) != "approved":
            store.record_reject(conn, sensor["id"], "node is waiting for approval")
            return _deny(403)
        if not per_sensor.allow(sensor["name"]):
            return JSONResponse({"error": "rate limited"}, status_code=429)
        return conn, sensor, body

    @app.post("/ingest/v1/artifact")
    async def ingest_artifact(request: Request):
        # Only fleet nodes push artifacts. The per-node bucket keeps large
        # uploads rare: a code node pushes a few documents per sync.
        gate = await signed(request, store.MAX_ARTIFACT_BODY_BYTES)
        if isinstance(gate, Response):
            return gate
        conn, sensor, body = gate
        if sensor["kind"] != store.NODE_SENSOR_KIND:
            store.record_reject(conn, sensor["id"], "only fleet nodes push artifacts")
            return _deny(403)
        if not per_artifact.allow(sensor["name"]):
            return JSONResponse({"error": "rate limited"}, status_code=429)
        try:
            envelope = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            store.record_reject(conn, sensor["id"], "body is not JSON")
            return JSONResponse({"error": "body is not JSON"}, status_code=400)
        result, reason = store.store_artifact(conn, sensor, envelope)
        if reason:
            store.record_reject(conn, sensor["id"], reason[:200])
            return JSONResponse({"error": reason}, status_code=422)
        return JSONResponse(result, status_code=201 if result["changed"] else 200)

    @app.post("/ingest/v1/events")
    async def ingest_events(request: Request):
        gate = await signed(request, store.MAX_BODY_BYTES)
        if isinstance(gate, Response):
            return gate
        conn, sensor, body = gate

        try:
            payload = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            store.record_reject(conn, sensor["id"], "body is not JSON")
            return JSONResponse({"error": "body is not JSON"}, status_code=400)
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list):
            store.record_reject(conn, sensor["id"], "body needs an events list")
            return JSONResponse({"error": "body needs an events list"}, status_code=400)
        if len(events) > store.MAX_BATCH:
            store.record_reject(conn, sensor["id"], f"batch over {store.MAX_BATCH} events")
            return JSONResponse({"error": f"at most {store.MAX_BATCH} events per batch"}, status_code=413)
        result = store.ingest_batch(conn, sensor, events)
        if result["accepted"]:
            # Fold new events into findings now, so the board is current even
            # when nobody has the page open. derive() is watermark-based.
            from . import findings
            findings.derive(conn)
        return result

    @app.get("/metrics")
    def metrics(request: Request):
        conn = dbmod.get_conn()
        if not store.metrics_enabled(conn):
            return Response(status_code=404)
        header = request.headers.get("authorization", "")
        token = header[7:] if header.lower().startswith("bearer ") else ""
        if not store.metrics_token_ok(conn, token):
            return Response(status_code=401)
        return PlainTextResponse(store.metrics_text(conn), media_type="text/plain; version=0.0.4")

    return app
