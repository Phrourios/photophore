# Decisions

A finding that needs a person waits on the **Decisions** page until you decide.
You decide once. The hub keeps your answer through new sightings and findings
rebuilds, and asks again only when something changed or your decision ended.

## Decide on a finding

Press **Decide** on the finding, choose an answer and give a reason.

| Decision | Effect |
|---|---|
| Reviewed | The finding stays open and leaves the queue |
| Accepted | The finding is suppressed: you want this, or you take the risk |
| Known device | The finding is suppressed: you know this device |
| Known device, all on an address | The same for every open finding of that address |

**Ask again** sets an end date. When it passes, the finding opens again and says
which decision ended. The page shows the author and the reason, and the audit
log gets a row for each change.

A finding also returns to the queue when:

- a new medium or high advisory joins it
- its severity rises after you marked it reviewed
- you press **Unsuppress** or **Reopen**

An accepted finding whose severity rises stays suppressed and alerts once.
Findings suppressed before 0.4.1 stay suppressed and show "no reason on record".

### Known device for an address

The decision covers what is open now. Later low and medium findings of the same
address are suppressed too. A later high finding still opens, and so does a class
that is [never normal](LEARNING.md), such as a service without a login. To know
a device is not to approve every port it opens. End the decision on the Decisions
page, and the findings it covered open again.

## The queue

The queue holds open medium and high findings that have no decision. High comes
first, then the longest wait. Low and information findings do not wait.

| Severity | Overdue after | Alert |
|---|---|---|
| High | 24 hours | One, then one every 7 days while it waits |
| Medium | 7 days | None |

You can change both times on the page. All overdue high findings share one alert,
and the hub sends at most one a day. A hub with 100 old findings sends one digest
after the upgrade. The digest has the kind `hub.decisions`. If a channel filters
by `kinds`, add it there. The learning period does not hold these alerts back.

## Proposals from your notes

A knowledge ledger can say that a target is a decoy, a known device or
intentional. The hub shows this as a proposal on the finding and on the Decisions
page. It never suppresses by itself, so a changed file cannot silence it.

- The target can be an IP address, a MAC address or a host name. A MAC address
  matches through the hosts of the last scan.
- Accept one proposal on its finding, or all that the page lists for a ledger. If
  a record changed after the page loaded, the hub does not accept that one.
- When a record expires, the finding opens again with "Context expired". When
  the record is gone, the note says "Context withdrawn".
- A later end date in the file does not extend what you accepted.
- When two ledgers disagree, the newer record is proposed and the page says so.
- Your own decision wins over a ledger.

## Authorised tests

Put a scope file in `engagements/` in the hub's data folder:

    {
      "schema": "photophore.engagement",
      "schema_version": "1.0",
      "slug": "lab-2026-12",
      "title": "Lab test",
      "starts_at": "2026-12-10T08:00:00Z",
      "ends_at": "2026-12-12T18:00:00Z",
      "targets": ["192.168.1.0/28", "192.168.1.40"]
    }

Times need a time zone. `ends_at` can be empty. Open **Decisions**, then
**Authorised tests**, to see the test and its findings. **Export observed hosts as
a scope** gives you a file with the hosts of the last scan. Set the window and
remove what is out of scope. The hub refuses the file until `starts_at` is set.

A finding inside the targets and the window gets a label. It stays in the list and
in the queue. The label means "at this address, at this time". It does not prove
that the test caused the finding. A decoy hit is labelled by the address in the
finding.

## Export one finding

**Export as Markdown** on the finding page, or the command, writes the summary,
fix, decision and evidence:

    python3 scripts/export_finding.py 12 --out finding-12.md

Each event has its time, sensor, event id and SHA-256. The hash covers the stored
event as JSON with sorted keys and no spaces. The file lists the fields. Events
that passed the retention window are counted and not shown.

## Agents

The [MCP server](MCP.md) has the read-only tool `decision_queue`, and
`list_findings` and `get_finding` return the `decision` of each finding. An
agent can see what you decided and cannot decide for you. The `observer` profile
returns counts only.
