"""A small client for external Photophore plugins.

The client builds events, keeps them in a local outbox file, and pushes them
to the hub's ingest app in signed batches. A hub outage loses nothing: events
stay in the outbox until a later `send()` succeeds.

Standard library only.
"""
import json
import os
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import signing, tlsclient

PUSH_BATCH = 200
MAX_BODY = 900_000  # under the ingest app's 1 MiB cap


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _http_send(url: str, body: bytes, headers: dict, timeout: float = 20.0,
               context=None):
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={**headers, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
        return r.status, json.loads(r.read() or b"{}")


class Client:
    """Sign, queue and send ext.finding / ext.clear events.

    The outbox defaults to `<key_file dir>/<sensor>.outbox.jsonl`, so a plugin
    can call `send()` on every run and never lose an event to a hub outage.
    """

    def __init__(self, hub_url: str, sensor: str, key_file, outbox_file=None,
                 ca_file=None, allow_plaintext: bool = False):
        self.hub_url = hub_url.rstrip("/")
        self.sensor = sensor
        self.key_file = Path(key_file)
        self.ca_file = ca_file
        self.allow_plaintext = bool(allow_plaintext)
        tlsclient.check_hub_url(self.hub_url, self.allow_plaintext)
        self.outbox_file = (Path(outbox_file) if outbox_file
                            else self.key_file.parent / f"{sensor}.outbox.jsonl")
        self.outbox_file.parent.mkdir(parents=True, exist_ok=True)
        self.context = tlsclient.context_for(self.hub_url, ca_file)

    # ------------------------------------------------------------- events

    def _key(self) -> str:
        return self.key_file.read_text(encoding="utf-8").strip()

    def _event(self, kind: str, target: str, summary: str, severity: str, data: dict) -> dict:
        return {
            "v": 1,
            "sensor_id": self.sensor,
            "event_id": str(uuid.uuid4()),
            "ts": now_iso(),
            "kind": kind,
            "severity": severity,
            "target": target,
            "summary": summary,
            "data": data,
        }

    def finding(self, target: str, code: str, title: str, fix: str,
                severity: str = "medium") -> dict:
        """Queue an ext.finding; the hub tracks it until a matching clear."""
        ev = self._event("ext.finding", target, title, severity,
                         {"code": code, "title": title, "fix": fix})
        self._enqueue(ev)
        return ev

    def clear(self, target: str, code: str) -> dict:
        """Queue an ext.clear; the hub resolves that code for the target."""
        ev = self._event("ext.clear", target, f"cleared {code}", "info", {"code": code})
        self._enqueue(ev)
        return ev

    def health(self) -> dict:
        """Queue a sensor.health event, so the hub can show the plugin is up."""
        ev = self._event("sensor.health", self.sensor, "plugin health", "info",
                         {"sdk": "photophore_sdk"})
        self._enqueue(ev)
        return ev

    def node_heartbeat(self, data: dict) -> dict:
        """Queue a node.heartbeat (fleet nodes only; the hub refuses it from
        other sensor kinds and from a node that is not approved yet)."""
        ev = self._event("node.heartbeat", self.sensor, "node heartbeat", "info", data)
        self._enqueue(ev)
        return ev

    # ------------------------------------------------------------- outbox

    def _enqueue(self, ev: dict) -> None:
        with open(self.outbox_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, separators=(",", ":")) + "\n")

    def pending(self, limit: int = PUSH_BATCH) -> list[dict]:
        if not self.outbox_file.exists():
            return []
        out: list[dict] = []
        with open(self.outbox_file, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
                if len(out) >= limit:
                    break
        return out

    def size(self) -> int:
        if not self.outbox_file.exists():
            return 0
        n = 0
        with open(self.outbox_file, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    n += 1
        return n

    def _drop(self, event_ids: set) -> None:
        if not self.outbox_file.exists():
            return
        keep: list[str] = []
        with open(self.outbox_file, encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    eid = json.loads(stripped).get("event_id")
                except ValueError:
                    continue
                if eid not in event_ids:
                    keep.append(stripped)
        tmp = self.outbox_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            for line in keep:
                f.write(line + "\n")
        os.replace(tmp, self.outbox_file)

    # ------------------------------------------------------------- send

    def send(self, sender=None) -> dict:
        """Push the outbox in signed batches. Stops at the first failure.

        `sender(url, body, headers)` returns `(status, result)`; tests pass a
        stub. Returns counts and what still waits in the outbox.
        """
        if sender is None:
            context = self.context

            def sender(url, body, headers):
                return _http_send(url, body, headers, context=context)

        url = f"{self.hub_url}/ingest/v1/events"
        sent = 0
        rejected = 0
        batch = self.pending(PUSH_BATCH)
        while batch:
            body = json.dumps({"events": batch}).encode()
            while len(body) > MAX_BODY and len(batch) > 1:
                batch = batch[: len(batch) // 2]
                body = json.dumps({"events": batch}).encode()
            headers = signing.signed_headers(self.sensor, self._key(), body)
            try:
                status, result = sender(url, body, headers)
            except (OSError, urllib.error.URLError) as exc:
                return {"sent": sent, "rejected": rejected,
                        "error": str(exc), "pending": self.size()}
            if status != 200:
                return {"sent": sent, "rejected": rejected, "status": status,
                        "pending": self.size()}
            rejected += len(result.get("rejected", []))
            sent += result.get("accepted", 0) + result.get("duplicates", 0)
            # The hub saw this batch; drop it even when items were rejected,
            # so an invalid event cannot block the outbox forever.
            self._drop({e.get("event_id") for e in batch})
            batch = self.pending(PUSH_BATCH)
        return {"sent": sent, "rejected": rejected, "pending": self.size()}
