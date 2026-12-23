# Live feed

The live feed shows new events, findings and alerts as the hub records them.
Open `/live` during a scan, a test or an investigation. Only an admin can open
it.

## Use the feed

The page adds new rows at the top as they arrive. Filter them by site, severity
or topic (`event`, `finding` or `alert`). The page prints text from your network
as plain text, so a hostile banner cannot run as HTML.

The sensor pulse strip on each admin page lists the active sensors with their
last contact, data age and state. A grey sensor is stale or has yet to report.

## Read the feed from a script

Both routes need an admin session. The hub sends a signed-out request to
`/login` and answers 404 to a user who is not an admin. API tokens do not work
here; use the [`/api/v1` routes](MCP.md#using-the-hub-from-an-agent) with a
token.

| Route | Returns |
|---|---|
| `GET /live/stream` | Server-sent events. Each `data:` line is one row as JSON, and `id:` is the row id |
| `GET /live/poll?after=<id>` | `{"rows": [...], "next": <cursor>, "more": <bool>}` |

| Option | Applies to | Meaning |
|---|---|---|
| `site`, `severity`, `topic` | Both | Filter the rows |
| `after` | Both | Start after this row id |
| `Last-Event-ID` header | Stream | Resume after this row id. It wins over `after` |

Without a cursor, the stream starts at the newest row. The hub sends a
`: keep-alive` comment every 15 seconds and closes each stream after 15 minutes.
The browser then reconnects from the last id. If the stream fails, the page polls
every 10 seconds.

## Row format

The hub writes each row in the same transaction as the event, finding or alert.

| Field | Meaning |
|---|---|
| `id` | Row id, in ascending order. Use it as the resume cursor |
| `ts` | UTC time |
| `topic` | `event`, `finding` or `alert` |
| `entity` | Stable id such as `event:42`, `finding:7` or `alert:3` |
| `site_id` | 1. One hub serves one site |
| `payload` | The fields the page shows |

## Limits

- The feed keeps about 2000 rows. Older events, findings and alerts stay on
  their own pages.
- A findings rebuild adds no rows to the feed.

## Next steps

- [Open a case from a finding](CASES.md)
- [Send alerts to a channel](ALERTS.md)
