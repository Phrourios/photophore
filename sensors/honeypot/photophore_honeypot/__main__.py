"""photophore-honeypot: serve the decoy API on each configured port.

  python3 -m photophore_honeypot --config /etc/photophore-honeypot/honeypot.toml
"""
import argparse
import asyncio
import contextlib
import signal
import sys

from . import config as configmod
from .api import create_app
from .outbox import Outbox, push
from .recorder import Recorder


HEALTH_EVERY_S = 600


async def _background(cfg, recorder, outbox, stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    last_health = 0.0
    while not stop.is_set():
        if loop.time() - last_health >= HEALTH_EVERY_S:
            recorder.health()
            last_health = loop.time()
        try:
            await asyncio.wait_for(stop.wait(), timeout=cfg.push_interval_s)
        except asyncio.TimeoutError:
            pass
        recorder.expire()
        await asyncio.to_thread(push, cfg, outbox)


async def serve(cfg) -> None:
    import uvicorn

    outbox = Outbox(cfg.state_dir, max_rows=cfg.max_outbox)
    recorder = Recorder(cfg, outbox)
    servers = []
    for port, persona in sorted(cfg.ports.items()):
        server = uvicorn.Server(uvicorn.Config(
            create_app(cfg, recorder, port, persona), host=cfg.bind, port=port,
            log_level="warning", access_log=False, proxy_headers=False, server_header=False,
        ))
        # One handler below stops every port; uvicorn's own would fight over SIGTERM.
        server.install_signal_handlers = lambda: None  # uvicorn before 0.29
        server.capture_signals = contextlib.nullcontext  # uvicorn 0.29 and later
        servers.append(server)
    stop = asyncio.Event()

    def shutdown(*_):
        stop.set()
        for s in servers:
            s.should_exit = True

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, shutdown)
    print(f"photophore-honeypot: {cfg.bind} ports {', '.join(f'{p}={n}' for p, n in sorted(cfg.ports.items()))}",
          flush=True)
    await asyncio.gather(*(s.serve() for s in servers), _background(cfg, recorder, outbox, stop))
    recorder.close_all()
    await asyncio.to_thread(push, cfg, outbox)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="photophore-honeypot")
    ap.add_argument("--config", default="/etc/photophore-honeypot/honeypot.toml")
    args = ap.parse_args(argv)
    asyncio.run(serve(configmod.load(args.config)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
