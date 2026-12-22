"""Join requests, model state changes and origins into events.

Pure state: no clock, network or /proc access of its own. The caller passes
the time and a resolve function, so every rule has a test.
"""
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from . import llamaswap
from .origin import label

GRACE_S = 2.0         # how long a load waits for the request that caused it
QUEUED_S = 2.0        # a request waiting longer than this is queued
DISPLACED_S = 30.0    # an unload this recent can belong to the next load
WINDOW_S = 3600
MAX_ACTIVE = 4096
MAX_SEEN = 4096
UP = ("starting", "ready")

_OPERATIONS = (
    ("/chat/completions", "chat"), ("/v1/messages", "chat"), ("/responses", "chat"),
    ("/completions", "completion"), ("/completion", "completion"), ("/infill", "completion"),
    ("/embeddings", "embedding"), ("/embedding", "embedding"), ("/rerank", "rerank"),
    ("/reranking", "rerank"), ("/images/generations", "image"), ("/images/edits", "image"),
    ("/audio/speech", "audio"), ("/audio/transcriptions", "audio"), ("/audio/voices", "audio"),
)
_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")


def iso(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def operation(path: str) -> str:
    return next((op for suffix, op in _OPERATIONS if path.endswith(suffix)), "other")


def clean_path(path: str) -> str:
    path = path.split("?")[0].split("#")[0]
    path = "".join(c for c in path if c.isprintable() and not c.isspace())
    return (path if path.startswith("/") else "/" + path)[:256]


def _correlation() -> str:
    return str(uuid.uuid4())


class Engine:
    def __init__(self, sensor: str, service, host: str, resolve, blank, top_n: int = 20):
        self.sensor, self.service, self.host = sensor, service, host
        self.resolve, self.blank, self.top_n = resolve, blank, top_n
        self.active: OrderedDict[str, dict] = OrderedDict()
        self.models: dict[str, str] | None = None
        self.since: dict[str, float] = {}
        self.displaced: dict | None = None
        self.pending: list[dict] = []
        self.seen: OrderedDict[tuple, float] = OrderedDict()
        self.rollups: dict[tuple, dict] = {}
        self.window = 0.0
        self.dropped = 0
        self.out: list[dict] = []

    # ---------------------------------------------------------- output

    def take(self) -> list[dict]:
        out, self.out = self.out, []
        return out

    def _event(self, kind: str, now: float, summary: str, data: dict) -> str:
        event_id = str(uuid.uuid4())
        self.out.append({
            "v": 1, "sensor_id": self.sensor, "event_id": event_id, "ts": iso(now),
            "kind": kind, "severity": "info", "target": f"{self.host}:{self.service.port}"[:256],
            "summary": summary[:512], "data": data,
        })
        return event_id

    def _service(self) -> dict:
        return {"id": self.service.id, "kind": self.service.kind, "host": self.host,
                "port": self.service.port}

    # ---------------------------------------------------------- requests

    def inflight(self, item: dict, now: float) -> None:
        if item["op"] == "remove":
            self._finish(item["id"], now)
            return
        listed = {r["id"] for r in item["requests"]}
        if item["op"] == "snapshot":
            for gone in [rid for rid in self.active if rid not in listed]:
                self._finish(gone, now)
        for raw in item["requests"]:
            if raw["id"] not in self.active:
                self._start(raw, now)

    def _start(self, raw: dict, now: float) -> None:
        if len(self.active) >= MAX_ACTIVE:
            self.active.popitem(last=False)
            self.dropped += 1
        model = raw["model"]
        others = [r for r in self.active.values() if r["model"] != model]
        request = {
            "id": raw["id"], "model": model, "path": clean_path(raw["path"]),
            "method": raw["method"] if raw["method"] in _METHODS else "POST",
            "runtime_ts": self._runtime_ts(raw["timestamp"]), "started": now,
            "origin": self.resolve(raw["remote_ip"], raw["headers"], self._sockets(),
                                   self._age(raw["timestamp"], now)), "correlation": _correlation(),
            "cold": self.models is not None and self.models.get(model, "") not in ("", "ready"),
            "contended": self._busy(others), "caused": "", "queued": False, "served": None,
        }
        self.active[raw["id"]] = request
        for load in [p for p in self.pending if p["model"] == model]:
            self.pending.remove(load)
            self._load_started(load, request)

    @staticmethod
    def _age(value: str, now: float) -> float:
        """Seconds since the runtime took the request. Same host, same clock."""
        try:
            age = now - datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
        return age if 0 <= age <= 60 else 0.0

    def _sockets(self) -> frozenset:
        """Client sockets that a request in flight is known to hold."""
        held = (r["origin"]["socket"] for r in self.active.values())
        return frozenset((s["src_addr"], s["src_port"]) for s in held if s)

    @staticmethod
    def _runtime_ts(value: str) -> str:
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            return ""
        return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + f"{stamp.microsecond // 1000:03d}Z"

    def _busy(self, others: list[dict]) -> dict | None:
        """The loaded model another caller is using at this moment."""
        for request in reversed(others):
            if (self.models or {}).get(request["model"]) in UP:
                return {
                    "model": request["model"],
                    "active_requests": sum(r["model"] == request["model"] for r in others),
                    "origin": request["origin"], "correlation": request["correlation"],
                }
        return None

    def _finish(self, rid: str, now: float) -> None:
        request = self.active.pop(rid, None)
        if request is None:
            return
        origin, op = request["origin"], operation(request["path"])
        duration = max(0, int((now - request["started"]) * 1000))
        key = (origin["key"] or "unattributed", request["model"], op)
        self._roll(key, now, duration)
        last = self.seen.pop(key, None)
        self.seen[key] = last if last is not None and now - last < WINDOW_S else now
        while len(self.seen) > MAX_SEEN:
            self.seen.popitem(last=False)
        # Raw rows: the first of each origin, model and operation per hour, and
        # every request that waited for or caused a model change.
        if self.seen[key] != now and not request["caused"] and not request["queued"]:
            return
        result = {"duration_ms": duration}
        if request["served"] is not None:
            result["queue_wait_ms"] = max(0, int((request["served"] - request["started"]) * 1000))
        self._event("ai.request", now, f"{op} on {request['model'] or 'no model'} from {label(origin)}", {
            "schema": "photophore.ai.request/1", "service": self._service(),
            "endpoint": {"method": request["method"], "path": request["path"], "operation": op,
                         "stream": False},
            "model": {"requested": request["model"], "resolved": request["model"],
                      "previous": (request["contended"] or {}).get("model", ""), "digest": ""},
            "result": result, "origin": origin,
            "correlation": {
                "id": request["correlation"], "runtime_request_id": request["id"],
                "request_ref": "", "session_id": (origin["claimed"] or {}).get("session", ""),
                "call_id": "", "caused_model_event": request["caused"]},
            "evidence": {"adapter": llamaswap.NAME, "source": "runtime_api+proc",
                         "observed_at": iso(now), "runtime_ts": request["runtime_ts"],
                         "client_port_known": False},
            "not_checked": ["runtime_status", "stream", "tokens"],
        })

    # ---------------------------------------------------------- models

    def model_states(self, states: dict[str, str], now: float) -> None:
        before = self.models
        self.models = dict(states)
        if before is None:
            # The state when the sensor connected is where evidence starts. It
            # is not a change the sensor saw.
            self.since = {m: now for m, s in states.items() if s in UP}
            return
        # Stops first: a swap can arrive as one list with both changes.
        changes = [(m, before.get(m, "stopped"), s) for m, s in states.items()
                   if before.get(m, "stopped") != s]
        changes += [(m, s, "stopped") for m, s in before.items() if m not in states and s != "stopped"]
        for model, old, new in sorted(changes, key=lambda c: c[2] in UP):
            self._change(model, old, new, now)

    def _waiting(self, model: str) -> dict | None:
        """The oldest request for a model that has not been served yet."""
        return next((r for r in self.active.values()
                     if r["model"] == model and r["served"] is None and r["cold"]), None)

    def _change(self, model: str, old: str, new: str, now: float) -> None:
        if new == "starting" or (new == "ready" and old != "starting"):
            load = {"model": model, "at": now, "displaced": self._take_displaced(model, now)}
            self.since[model] = now
            request = self._waiting(model)
            if request:
                self._load_started(load, request)
            else:
                self.pending.append(load)
        if new == "ready":
            self._flush(model)
            for request in self.active.values():
                if request["model"] == model and request["served"] is None:
                    request["served"] = now
            if old == "starting":
                request = next((r for r in self.active.values() if r["model"] == model and r["caused"]), None)
                self._model("loaded", model, now, request,
                            elapsed={"load_ms": int((now - self.since.get(model, now)) * 1000)})
            return
        if new in UP:
            return
        if old == "starting":
            self._flush(model)
            self._model("failed", model, now, self._waiting(model),
                        elapsed={"load_ms": int((now - self.since.get(model, now)) * 1000)})
        elif old == "ready":
            cause = next((r for r in self.active.values()
                          if r["model"] != model and r["served"] is None and r["cold"]), None)
            users = [r for r in self.active.values() if r["model"] == model]
            contended = (cause or {}).get("contended") or {}
            count, holder = len(users), users[-1] if users else None
            if contended.get("model") == model:
                count = max(count, contended["active_requests"])
            self.displaced = {
                "model": model, "at": now, "active_requests": count if cause else len(users),
                "origin": holder["origin"] if holder else contended.get("origin"),
                "correlation": holder["correlation"] if holder else contended.get("correlation", ""),
            }
            self._model("unload_started" if new == "stopping" else "unloaded", model, now, cause,
                        skipped=() if cause else ("runtime_idle_timeout", "runtime_unload_call"))
        elif old == "stopping":
            self._model("unloaded", model, now, None, skipped=("see_unload_started",))

    def _take_displaced(self, model: str, now: float) -> dict | None:
        gone, self.displaced = self.displaced, None
        if gone and gone["model"] != model and now - gone["at"] <= DISPLACED_S:
            return gone
        return None

    def _flush(self, model: str = "") -> None:
        for load in [p for p in self.pending if not model or p["model"] == model]:
            self.pending.remove(load)
            self._load_started(load, None)

    def _load_started(self, load: dict, request: dict | None) -> None:
        # Only a request that was waiting for the swap makes it a displacement.
        # Without one, the earlier unload may have been an idle timeout.
        event_id = self._model("load_started", load["model"], load["at"], request,
                               previous=load["displaced"] if request else None,
                               skipped=() if request else ("request_in_window",))
        if request:
            request["caused"] = event_id

    def _model(self, op: str, model: str, now: float, request: dict | None, previous=None,
               elapsed=None, skipped=()) -> str:
        origin = request["origin"] if request else self.blank(None, list(skipped))
        data = {
            "schema": "photophore.ai.model_event/1", "service": self._service(), "op": op,
            "model": {"id": model, "requested_as": request["model"] if request else "", "digest": ""},
            "previous": None, "elapsed": elapsed or {},
            "trigger": {"kind": "request" if request else "unknown",
                        "correlation_id": request["correlation"] if request else "",
                        "request_runtime_id": request["id"] if request else "", "request_event_id": ""},
            "origin": origin,
            "evidence": {"adapter": llamaswap.NAME, "source": "runtime_api+proc",
                         "observed_at": iso(now), "runtime_ts": ""},
            "not_checked": sorted(set(skipped)),
        }
        who = f" for {label(origin)}" if request else " with no request seen" if op == "load_started" else ""
        summary = f"{model}: {op.replace('_', ' ')}{who}"
        if previous:
            old = previous["origin"]
            data["previous"] = {
                "model": previous["model"], "active_requests": previous["active_requests"],
                "origin_key": (old or {}).get("key") or "", "correlation_id": previous["correlation"],
                "origin": old}
            summary += f", displaced {previous['model']}"
            if previous["active_requests"]:
                summary += f" in use by {label(old) if old else 'unknown origin'}"
        return self._event("ai.model_event", now, summary, data)

    # ---------------------------------------------------------- time

    def tick(self, now: float) -> None:
        for load in [p for p in self.pending if now - p["at"] >= GRACE_S]:
            self.pending.remove(load)
            self._load_started(load, None)
        for request in self.active.values():
            if (request["cold"] and request["served"] is None and not request["queued"]
                    and not request["caused"] and request["contended"]
                    and now - request["started"] >= QUEUED_S
                    and (self.models or {}).get(request["model"]) not in UP):
                request["queued"] = True
                self._model("queued", request["model"], now, request, previous=dict(
                    request["contended"], at=now), elapsed={
                        "queue_wait_ms": int((now - request["started"]) * 1000)})
        if self.window and now - self.window >= WINDOW_S:
            self.flush_rollups(now)

    def lost(self, now: float) -> None:
        """The stream broke. Forget state: what happened meanwhile is unknown."""
        self._flush()
        self.flush_rollups(now)
        self.active.clear()
        self.models, self.displaced = None, None

    def _roll(self, key: tuple, now: float, duration: int) -> None:
        self.window = self.window or now - now % WINDOW_S
        if now - self.window >= WINDOW_S:
            self.flush_rollups(now)
            self.window = now - now % WINDOW_S
        if key not in self.rollups and len(self.rollups) >= MAX_SEEN:
            key = ("other", key[1], key[2])
        row = self.rollups.setdefault(key, {"count": 0, "sum": 0, "max": 0, "first": now, "last": now})
        row["count"] += 1
        row["sum"] += duration
        row["max"] = max(row["max"], duration)
        row["last"] = now

    def flush_rollups(self, now: float) -> None:
        groups: dict[tuple, list] = {}
        for (origin_key, model, op), row in self.rollups.items():
            groups.setdefault((model, op), []).append((origin_key, row))
        for (model, op), rows in sorted(groups.items()):
            rows.sort(key=lambda r: (r[0] != "other", r[1]["count"]), reverse=True)
            top = [r for r in rows if r[0] != "other"][: self.top_n]
            rest = [r for r in rows if r not in top]
            if rest:
                top.append(("other", {
                    "count": sum(r["count"] for _, r in rest), "sum": sum(r["sum"] for _, r in rest),
                    "max": max(r["max"] for _, r in rest), "first": min(r["first"] for _, r in rest),
                    "last": max(r["last"] for _, r in rest)}))
            for origin_key, row in top:
                self._event("ai.request.rollup", now, f"{row['count']} {op} requests on {model or 'no model'}", {
                    "schema": "photophore.ai.request.rollup/1",
                    "window": {"seconds": WINDOW_S, "start": iso(self.window),
                               "end": iso(self.window + WINDOW_S - 1)},
                    "dim": {"service_id": self.service.id, "origin_key": origin_key, "operation": op,
                            "model": model, "status_class": "unknown",
                            "bucket": "other" if origin_key == "other" else "top"},
                    "count": row["count"], "errors": 0, "duration_ms_sum": row["sum"],
                    "duration_ms_max": row["max"], "first_seen": iso(row["first"]),
                    "last_seen": iso(row["last"]),
                    "provenance": {"source": "ai-activity", "method": "rollup"},
                    "not_checked": ["runtime_status", "tokens"],
                })
        self.rollups.clear()
        self.window = 0.0
