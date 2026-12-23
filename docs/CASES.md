# Cases

A case keeps one investigation in one place: the findings, events and alerts
you tag, your notes, and a timeline you can export. Open a case when a finding
needs more than one step to resolve.

## Work a case

1. On the Findings, Events or Alerts page, use the tag form to add a row to a
   new or existing case. You can also open an empty case on `/cases`.
2. Add notes as you work, and tag related rows.
3. Move the case through its states.
4. Export the timeline if you need a record outside the hub, then close the
   case.

| State | Next states |
|---|---|
| `open` | `investigating`, `contained`, `closed` |
| `investigating` | `contained`, `closed` |
| `contained` | `closed` |
| `closed` | `open` |

The hub refuses any other move. It writes an audit row for each change:
`case.created`, `case.state_changed`, `case.item_added` or `case.note_added`.
Only an admin can open the case pages.

## Entity ids

A case points at rows by a stable id: the kind and the row number.

| Kind | Example |
|---|---|
| asset | `asset:4` |
| finding | `finding:7` |
| event | `event:12` |
| alert | `alert:3` |
| case | `case:1` |
| sensor | `sensor:2` |

An asset is a host that the scanner or the host sensor reported, with its first
and last sighting. The scanner supplies an IP address; the host sensor supplies
a host name.

A findings rebuild keeps the id of each finding that the current rules still
produce, so your case links survive. If the rules no longer produce a finding,
the case shows its item as a missing entity.

## Export the timeline

The case page shows a timeline and a list of indicators (IP addresses and
domains). The timeline holds the tagged rows, the evidence events behind each
finding and alert, and the events of a tagged asset or sensor. The same case
data gives the same export.

| Route | Format |
|---|---|
| `GET /cases/{id}/timeline.jsonl` | One JSON object per line with `message`, `datetime` and `timestamp_desc`, ready for Timesketch import |
| `GET /cases/{id}/timeline.md` | Markdown with the timeline and the indicators |

## API routes

Scripts and agents use `/api/v1` with a bearer token that has `read:cases` or
`write:cases`. Create one on `/security`; see [API tokens](SECURITY.md#api-tokens).

| Route | Input or result |
|---|---|
| `GET /api/v1/cases` | Lists cases. Add `?entity=finding:<id>` to find a case that already holds a finding |
| `GET /api/v1/cases/{id}` | One case with its notes and items |
| `POST /api/v1/cases` | `title`, optional `finding_id` and `note`. With `finding_id`, the note goes on the item |
| `POST /api/v1/cases/{id}/state` | `state` and optional `note` |
| `POST /api/v1/cases/{id}/notes` | `text` |
| `POST /api/v1/cases/{id}/items` | `kind` (`finding` or `event`), `ref_id` (the row id) and optional `note` |

The API answers 404 for an unknown case, 400 for bad input and 403 for a token
without the scope.

## Limits

- The timeline takes at most 500 related events for each tagged asset or sensor.
- Indicators come from event text and timeline rows. Photophore does not capture
  packets.

## Next steps

- [Let an agent record its work in a case](MCP.md#using-the-hub-from-an-agent)
- [Follow new rows in the live feed](LIVE.md)
