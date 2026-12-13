"""Local outbox and signed push to the hub.

This is the only module in the sensor that opens an outbound connection, and
it connects only to the hub's ingest app. Signing uses the Photophore SDK, so
the wire contract has one implementation.
"""
import json
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    from photophore_sdk import signing, tlsclient
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import signing, tlsclient

PUSH_BATCH = 200
MAX_BODY = 900_000  # under the ingest app's 1 MiB cap


class Outbox:
    def __init__(self, state_dir: Path, max_rows: int = 20_000):
        self.max_rows = max(1, int(max_rows))
        Path(state_dir).mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(Path(state_dir) / "unifi-sensor.db", check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "event TEXT NOT NULL, created_at REAL NOT NULL)"
        )
        self.conn.commit()

    def enqueue(self, event: dict) -> None:
        self.conn.execute("INSERT INTO outbox (event, created_at) VALUES (?,?)",
                          (json.dumps(event), time.time()))
        self.conn.execute("DELETE FROM outbox WHERE id <= (SELECT MAX(id) FROM outbox) - ?",
                          (self.max_rows,))
        self.conn.commit()

    def pending(self, limit: int):
        rows = self.conn.execute("SELECT id, event FROM outbox ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(row[0], json.loads(row[1])) for row in rows]

    def drop(self, ids) -> None:
        self.conn.executemany("DELETE FROM outbox WHERE id=?", [(i,) for i in ids])
        self.conn.commit()

    def size(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]


def http_send(url: str, body: bytes, headers: dict, timeout: float = 20.0,
              context=None):
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={**headers, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def push(cfg, outbox: Outbox, sender=None, log=print) -> int:
    """Send the outbox in signed batches; stop at the first failure."""
    if sender is None:
        context = tlsclient.context_for(cfg.hub_url, getattr(cfg, "hub_ca_file", None))

        def sender(url, body, headers):
            return http_send(url, body, headers, context=context)
    url = f"{cfg.hub_url}/ingest/v1/events"
    sent = 0
    while True:
        batch = outbox.pending(PUSH_BATCH)
        if not batch:
            return sent
        body = json.dumps({"events": [event for _, event in batch]}).encode()
        while len(body) > MAX_BODY and len(batch) > 1:
            batch = batch[: len(batch) // 2]
            body = json.dumps({"events": [event for _, event in batch]}).encode()
        try:
            status, result = sender(url, body, signing.signed_headers(cfg.sensor_name, cfg.key, body))
        except (OSError, urllib.error.URLError) as exc:
            log(f"push: hub unreachable ({exc}); {outbox.size()} events wait")
            return sent
        if status != 200:
            log(f"push: hub answered {status}; {outbox.size()} events wait")
            return sent
        for rejected in result.get("rejected", []):
            log(f"push: hub rejected {rejected.get('event_id')}: {rejected.get('reason')}")
        outbox.drop([row_id for row_id, _ in batch])
        sent += result.get("accepted", 0) + result.get("duplicates", 0)
