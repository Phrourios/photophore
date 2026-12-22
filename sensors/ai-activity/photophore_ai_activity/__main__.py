"""photophore-ai-activity: who called the local model, and what it displaced.

  python3 -m photophore_ai_activity --config /etc/photophore-ai-activity/ai-activity.toml loop
  python3 -m photophore_ai_activity --config ... watch   # print events, send nothing
"""
import argparse
import json
import queue
import sys
import threading
import time
import uuid

from . import __version__, llamaswap
from . import config as configmod
from .engine import Engine, iso
from .origin import Resolver, pseudonym_key
from .outbox import Outbox, push

QUEUE_MAX = 10_000
RETRY_S = (1, 2, 5, 15, 30, 60)


def reader(service, items: queue.Queue, stop: threading.Event) -> None:
    """Feed one service's stream into the queue; reconnect with a growing wait."""
    failures = 0
    while not stop.is_set():
        try:
            for item in llamaswap.stream(service):
                failures = 0
                items.put((service.id, *item))
        except llamaswap.AdapterError as exc:
            items.put((service.id, "lost", str(exc)))
        stop.wait(RETRY_S[min(failures, len(RETRY_S) - 1)])
        failures += 1


class Runner:
    def __init__(self, cfg, emit):
        self.cfg, self.emit = cfg, emit
        resolver = Resolver(cfg.host_label, pseudonym_key(cfg.state_dir), cfg.proc_root, cfg.hash_paths)
        self.engines = {
            s.id: Engine(cfg.sensor_name, s, cfg.host_label,
                         lambda ip, headers, busy, age, s=s: resolver.resolve(s, ip, headers, busy, age),
                         resolver.blank, cfg.top_n)
            for s in cfg.services}
        self.status = {s.id: "connecting" for s in cfg.services}
        self.gaps = dict.fromkeys(self.status, 0)
        self.next_health = 0.0

    def handle(self, item, now: float) -> bool:
        """Apply one item. True when it made a model event worth sending now."""
        sid, kind, payload = item
        engine = self.engines[sid]
        if kind == "lost":
            if self.status[sid] == "ok":
                self.gaps[sid] += 1
                self.next_health = 0.0  # a gap is reported now, not in 15 minutes
            self.status[sid] = payload
            engine.lost(now)
        else:
            if self.status[sid] != "ok":
                self.next_health = 0.0
            self.status[sid] = "ok"
            if kind == "models":
                engine.model_states(payload, now)
            else:
                engine.inflight(payload, now)
        return self.drain(engine)

    def drain(self, engine) -> bool:
        events = engine.take()
        for event in events:
            self.emit(event)
        return any(e["kind"] == "ai.model_event" for e in events)

    def tick(self, now: float) -> bool:
        urgent = False
        for engine in self.engines.values():
            engine.tick(now)
            urgent = self.drain(engine) or urgent
        if now >= self.next_health:
            self.next_health = now + self.cfg.health_s
            down = sorted(sid for sid, state in self.status.items() if state != "ok")
            self.emit({
                "v": 1, "sensor_id": self.cfg.sensor_name, "event_id": str(uuid.uuid4()),
                "ts": iso(now), "kind": "sensor.health", "severity": "low" if down else "info",
                "target": self.cfg.sensor_name,
                "summary": f"activity degraded: {', '.join(down)[:300]}" if down else "activity ok",
                "data": {"status": "degraded" if down else "ok", "version": __version__,
                         "services": dict(self.status), "gaps": dict(self.gaps),
                         "dropped": sum(e.dropped for e in self.engines.values())},
            })
        return urgent


def loop(cfg, emit, flush, stop=None, clock=time.time) -> None:
    stop = stop or threading.Event()
    items: queue.Queue = queue.Queue(QUEUE_MAX)
    runner = Runner(cfg, emit)
    for service in cfg.services:
        threading.Thread(target=reader, args=(service, items, stop), daemon=True).start()
    next_push = next_tick = 0.0
    while not stop.is_set():
        urgent = False
        try:
            urgent = runner.handle(items.get(timeout=1.0), clock())
        except queue.Empty:
            pass
        now = clock()
        if now >= next_tick:
            next_tick = now + 1.0
            urgent = runner.tick(now) or urgent
        if urgent or now >= next_push:
            next_push = now + cfg.push_s
            flush()


def pusher(cfg, wake: threading.Event) -> None:
    """Push on its own thread and database handle. A slow hub must not delay
    the socket lookup of the next request: a short call would be gone."""
    outbox = Outbox(cfg.state_dir, max_rows=cfg.max_outbox)
    while True:
        wake.wait()
        wake.clear()
        try:
            push(cfg, outbox)
        except Exception as exc:  # keep pushing; the outbox holds the events
            print(f"push failed ({type(exc).__name__})", file=sys.stderr, flush=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-ai-activity")
    ap.add_argument("--config", default="/etc/photophore-ai-activity/ai-activity.toml")
    ap.add_argument("command", nargs="?", default="loop", choices=("loop", "watch", "push"))
    args = ap.parse_args(argv)
    cfg = configmod.load(args.config)
    if args.command == "watch":
        loop(cfg, lambda e: print(json.dumps(e), flush=True), lambda: None)
        return 0
    outbox = Outbox(cfg.state_dir, max_rows=cfg.max_outbox)
    if args.command == "push":
        print(f"photophore-ai-activity: pushed {push(cfg, outbox)}")
        return 0
    wake = threading.Event()
    threading.Thread(target=pusher, args=(cfg, wake), daemon=True).start()
    loop(cfg, outbox.enqueue, wake.set)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
