# Live center

Status: 2026-12-15. Phase A, part 1: the outbox table, the transport and the
first two views (pulse strip and live feed).

## Outbox

Migration 3 adds `outbox`:

| Column | Meaning |
|---|---|
| `id` | Monotonic row id. It is the SSE event id and the resume cursor. |
| `ts` | UTC timestamp of the row. |
| `topic` | `event`, `finding` or `alert`. |
| `entity` | Stable id such as `event:42`, `finding:7` or `alert:3`. |
| `site_id` | Site of the row. The schema keeps it for multi-site. |
| `payload` | JSON object with the fields the live views need. |

The hub writes one row in the same transaction as each stored event
(`app/platform_store.py`), each finding create or state change
(`app/findings.py`) and each alert (`app/alerts.py`). A finding rebuild
replays findings without writing outbox rows.

The outbox keeps at most 2000 rows (`outbox.MAX_ROWS`). `outbox.prune` drops
the oldest rows; `outbox.write` runs it every 100 rows and the hourly prune
path runs it too.

## Transport

`GET /live/stream` returns a server-sent event stream with
`fastapi.sse.EventSourceResponse`. FastAPI 0.168.0 has `fastapi.sse`; the
hub uses its `EventSourceResponse` and `format_sse_event`. Every `data:` line
is one outbox row as JSON, and its `id:` is the outbox id.

- Auth is the same check as the other platform pages: admin only. A signed
  out request goes to `/login`; a non-admin gets 404.
- `Last-Event-ID` resumes from the exact outbox id, exclusive. Without the
  header, `after` sets the first cursor; without either, the stream starts
  at the current newest row.
- Query filters: `site`, `severity`, `topic`.
- A `: keep-alive` comment is sent every 15 s (`outbox.KEEPALIVE_S`).

`GET /live/poll?after=<id>` is the JSON fallback for the same rows and
filters. It returns `{"rows": [...], "next": <cursor>, "more": <bool>}`.
`next` moves past filtered rows, so a filtered client does not scan them
again. The page uses the stream first and switches to a 10 s poll when the
stream fails.

The hub runs as one uvicorn process. `outbox.PUBLISHER` wakes stream waiters
in that process from any thread. The ingest app runs as a separate process,
so the stream also polls the table at `outbox.POLL_INTERVAL` (1 s) while it
waits.

## Views

`GET /live` (template `templates/live.html`, script `static/js/live.js`) is
the live feed. It shows the newest matching rows and appends new rows as
they arrive, with filters for site, severity and topic. The script builds
rows with `textContent`, so attacker text stays text.

`templates/_pulse.html` is included in `templates/base.html` for every admin
page. It lists each active sensor with its last contact time, data age and
state. A stale or never-seen sensor is grey. On a new event row from the
stream or poll, `static/js/live.js` updates that sensor's last contact and
state; a 15 s timer refreshes ages.

## Scope not built yet

No agent activity view and no live graph. Cases and timeline exports are in
[CASES.md](CASES.md). The hub has one site today, so `site_id` filters the
single row value 1.
