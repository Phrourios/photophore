# Cases and entity ids

A case groups findings, events, alerts and other platform rows under one
investigation. It has a state, notes, tagged items, and a deterministic
timeline that exports to Timesketch JSONL and Markdown.

## Entity ids

`app/entities.py` gives every row a stable string id. The id is the kind and
the SQLite row id:

| Kind | Example | Table |
|---|---|---|
| asset | `asset:4` | `assets` |
| finding | `finding:7` | `findings` |
| event | `event:12` | `events` |
| alert | `alert:3` | `alerts` |
| case | `case:1` | `cases` |
| sensor | `sensor:2` | `sensors` |

`make_id` builds an id. `parse_id` checks the shape. `resolve` returns the
row as a dict, or `None` when the row is missing.

The `assets` table is keyed by `site_id` and `address`. It holds `first_seen`
and `last_seen`. The ingest app fills it in `platform_store.ingest_batch`
through `entities.record_asset_event` when it accepts a `scan.host` or
`host.inventory` event. The address is the event target (an IP for
`scan.host`; the sensor host name for `host.inventory`, because that event
carries no address). A repeat sighting widens `first_seen` and `last_seen`
and never adds a second row.

## Tables (migration 0004)

`cases` holds `id`, `site_id`, `title`, `state`, `created_by`, `created_at`
and `updated_at`. `case_items` holds one row per tagged entity id, with
`added_by`, `added_at` and `note`; the pair `(case_id, entity_id)` is unique.
`case_notes` holds `case_id`, `author`, `ts` and `body`.

## State machine

States are `open`, `investigating`, `contained` and `closed`.

| From | Allowed next states |
|---|---|
| `open` | `investigating`, `contained`, `closed` |
| `investigating` | `contained`, `closed` |
| `contained` | `closed` |
| `closed` | `open` |

`app/cases.set_state` refuses every other move with `ValueError`. Each case
change writes one row to `audit_log`: `case.created`, `case.state_changed`,
`case.item_added` or `case.note_added`.

## Pages and routes

All case routes are admin only and use the session CSRF token.

- `GET /cases` lists cases and opens a new one. `POST /cases` creates a case.
- `GET /cases/{id}` shows state buttons, items, notes, timeline and
  indicators.
- `POST /cases/{id}/state` changes the state. `POST /cases/{id}/items` tags
  an entity. `POST /cases/{id}/notes` adds a note.
- `POST /cases/tag` is the tag form on the findings, events and alerts pages.
  It adds the entity to an existing case or opens a new case first.

### API routes

The `/api/v1` routes use a bearer token with `read:cases` or `write:cases`
(see docs/SECURITY.md). Their inputs use the same limits and state machine
as the pages.

- `GET /api/v1/cases` and `GET /api/v1/cases/{id}` list cases and read one
  case with its notes and linked items. `GET /api/v1/cases?entity=finding:<id>`
  lists the cases that link that entity, so an agent can find an open case
  before opening another.
- `POST /api/v1/cases` takes `title`, optional `finding_id` (tagged as an
  item) and optional `note`. With `finding_id` the note belongs to the item;
  without it the note is added as a case note.
- `POST /api/v1/cases/{id}/state` takes `state` and an optional `note`.
- `POST /api/v1/cases/{id}/notes` takes `text`.
- `POST /api/v1/cases/{id}/items` takes `kind` (`finding` or `event`),
  `ref_id` (the row id) and optional `note`.
- Unknown cases answer 404, bad input answers 400, and a token without the
  scope answers 403. Each change writes the same `case.*` audit row as the
  page route.

An item stores the entity id, `finding:<id>` or `event:<id>`. Rebuilding
findings keeps the row id of every finding whose key still derives, and
moves its case items and alerts to the new row, so a rebuild does not break
a case link. A finding whose key no longer derives leaves its item visible
as a missing entity.

## Timeline and exports

`app/cases.timeline` builds one list from the case items and their related
events: finding and alert evidence events, events for an asset address or
prefix, events for a tagged sensor, and the item rows themselves. It sorts by
timestamp, timestamp description, entity id and message, and removes
duplicate entity ids. The same input gives the same list.

- `GET /cases/{id}/timeline.jsonl` returns one JSON object per line with
  exactly `message`, `datetime` and `timestamp_desc` (the Timesketch import
  shape).
- `GET /cases/{id}/timeline.md` returns Markdown with the timeline and an
  indicator list of validated IPs and domains. Known file suffixes are
  excluded from domains.

## Limits

The timeline does not build a DuckDB evidence store yet. Related event
queries for assets and sensors stop at 500 rows per case item. Indicators
come from event text and rows on the timeline, not from raw packet data.
