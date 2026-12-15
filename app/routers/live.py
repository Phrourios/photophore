"""Live center: the SSE stream, the poll fallback and the Live page.

All routes are admin only, like the other platform pages. The stream reads
the outbox table and wakes on the in-process publisher; it also polls the
table on a short idle timeout because the ingest app is a separate process.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.sse import EventSourceResponse, format_sse_event

from .. import db as dbmod
from .. import findings as findings_mod
from .. import outbox
from .. import platform_store as store
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()

POLL_LIMIT = 200
MAX_POLL_LIMIT = 500


def _filters(site: str, severity: str, topic: str) -> tuple[int | None, str, str]:
    site_id: int | None = None
    text = (site or "").strip()
    if text.isdigit() and int(text) > 0:
        site_id = int(text)
    sev = severity if severity in store.SEVERITIES else ""
    top = topic if topic in outbox.TOPICS else ""
    return site_id, sev, top


def _int_param(value: str, default: int = 0) -> int:
    text = (value or "").strip()
    if text.isdigit():
        return int(text)
    return default


def _header_cursor(request: Request) -> int | None:
    raw = (request.headers.get("last-event-id") or "").strip()
    if raw.isdigit():
        return int(raw)
    return None


STREAM_MAX_S = 900
SESSION_RECHECK_S = 30


async def _stream(request: Request, *, site_id: int | None, severity: str, topic: str,
                  after: int | None) -> AsyncIterator[bytes]:
    conn = dbmod.get_conn()
    header = _header_cursor(request)
    if header is not None:
        cursor = header
    elif after is not None and after >= 0:
        cursor = after
    else:
        cursor = outbox.max_id(conn)
    loop = asyncio.get_running_loop()
    wake = asyncio.Event()
    token = outbox.PUBLISHER.register(loop, wake)
    last_sent = time.monotonic()
    started = last_checked = time.monotonic()
    try:
        while True:
            if await request.is_disconnected():
                return
            now = time.monotonic()
            # A stream must not outlive its session. Re-check it often, and end
            # every stream after STREAM_MAX_S; EventSource reconnects with
            # Last-Event-ID, and that request passes the auth check again.
            if now - started >= STREAM_MAX_S:
                return
            if now - last_checked >= SESSION_RECHECK_S:
                last_checked = now
                _auth, deny = _admin(request)
                if deny:
                    return
            rows, scanned, raw_count = outbox.fetch_after(
                conn, cursor, site=site_id, severity=severity, topic=topic, limit=POLL_LIMIT)
            if scanned > cursor:
                cursor = scanned
            if rows:
                for row in rows:
                    data = json.dumps(row, separators=(",", ":"), sort_keys=True)
                    yield format_sse_event(data_str=data, id=str(row["id"]))
                    last_sent = time.monotonic()
                if raw_count >= POLL_LIMIT:
                    continue
            elif raw_count >= POLL_LIMIT:
                continue
            wake.clear()
            now = time.monotonic()
            remaining = outbox.KEEPALIVE_S - (now - last_sent)
            if remaining <= 0:
                yield format_sse_event(comment="keep-alive")
                last_sent = time.monotonic()
                continue
            timeout = max(0.0, min(outbox.POLL_INTERVAL, remaining))
            try:
                await asyncio.wait_for(wake.wait(), timeout=timeout)
            except TimeoutError:
                pass
            if time.monotonic() - last_sent >= outbox.KEEPALIVE_S:
                yield format_sse_event(comment="keep-alive")
                last_sent = time.monotonic()
    finally:
        outbox.PUBLISHER.unregister(token)


@router.get("/live", response_class=HTMLResponse)
def live_page(request: Request, site: str = "", severity: str = "", topic: str = ""):
    auth, deny = _admin(request)
    if deny:
        return deny
    site_id, sev, top = _filters(site, severity, topic)
    conn = auth.conn
    findings_mod.derive(conn)
    rows = outbox.recent(conn, site=site_id, severity=sev, topic=top, limit=100)
    cursor = outbox.max_id(conn)
    sites = conn.execute("SELECT id, name FROM sites ORDER BY id").fetchall()
    return TEMPLATES.TemplateResponse(request, "live.html", {
        "auth": auth, "csrf": auth.csrf(), "rows": rows, "sites": sites,
        "severities": store.SEVERITIES, "topics": outbox.TOPICS,
        "selected_site": str(site_id or ""), "selected_severity": sev,
        "selected_topic": top, "cursor": cursor,
    })


@router.get("/live/poll")
def live_poll(request: Request, after: str = "", site: str = "", severity: str = "",
              topic: str = "", limit: int = POLL_LIMIT):
    auth, deny = _admin(request)
    if deny:
        return deny
    site_id, sev, top = _filters(site, severity, topic)
    cursor = max(0, _int_param(after, 0))
    cap = max(1, min(int(limit), MAX_POLL_LIMIT))
    rows, scanned, raw_count = outbox.fetch_after(
        auth.conn, cursor, site=site_id, severity=sev, topic=top, limit=cap)
    return JSONResponse({
        "rows": rows,
        "next": scanned if raw_count else cursor,
        "more": raw_count >= cap,
    })


@router.get("/live/stream")
async def live_stream(request: Request, site: str = "", severity: str = "",
                      topic: str = "", after: str = ""):
    # Return EventSourceResponse directly so the auth check can send a
    # redirect or 404 before the stream starts.
    auth, deny = _admin(request)
    if deny:
        return deny
    site_id, sev, top = _filters(site, severity, topic)
    after_id = _int_param(after, 0) if (after or "").strip().isdigit() else None
    stream = _stream(request, site_id=site_id, severity=sev, topic=top, after=after_id)
    return EventSourceResponse(stream, headers={
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    })

