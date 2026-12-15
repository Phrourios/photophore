# Vulnerability feed design

Status: design only, 2026-12-15. No feed code is built today. Phase 0,
because stale advisory data causes missed findings (decision 2026-12-15).
The public safety page is [FEED-SAFETY.md](../FEED-SAFETY.md).
Every numbered rule below is a decision dated 2026-12-15. Sources were
checked with `web_search` and `web_scrape` on 2026-12-15; unconfirmed items
are marked.

## What exists today (checked in the repository, 2026-12-15)

- Photophore has a manual "Update OSV snapshot" action in
  `app/integrations/exploitgraph.py` (`update_osv`) that queries
  `api.osv.dev` per observed package version through the egress ledger.
  It is per-package query mode, not a bulk feed.
- ExploitGraph reads an offline OSV file (`--osv`) and makes no network
  call.
- PhrourRepograph has no feed and no network fetch for advisories.

## Modes and opt-in

- Off by default in all three tools. Turning it on shows one plain sentence
  of what leaves the machine, to which host and how often. Example:
  "Photophore downloads the public OSV and CVE archives for the ecosystems
  you choose from GitHub and NIST once a day. It sends nothing about your
  systems." The sentence links to [FEED-SAFETY.md](../FEED-SAFETY.md).
- Bulk mode (default and recommended): download whole archives and
  per-ecosystem files, so no inventory leaves the machine.
- Query mode (separate opt-in): send package names and versions to
  `api.osv.dev` for a smaller, faster update. The opt-in text says plainly
  that the advisory service then learns which packages you run. Never send
  paths, hostnames, repository names or addresses.
- Optional extra feeds, each its own opt-in: CISA KEV, FIRST EPSS, and the
  package mapping layer (GHSA through OSV or the GitHub advisory database).

## Sources and authority

Authoritative set (the only sources that can make a finding by themselves):

- NIST NVD API 2.0: CVSS, CWE, CPE configurations, NVD status.
- CVE Program CVE List (cvelistV5): the CNA records.
- CISA KEV: known exploited.
- ENISA EUVD: authoritative for EU users next to NVD (EU parity decision).

Optional:

- FIRST EPSS: a score only, never a source of a finding.
- Package mapping layer, separate opt-in: GitHub-reviewed advisories (GHSA,
  through OSV or the GitHub advisory database) only as a mapping. Rule: a
  mapped record counts only if it carries a CVE ID that resolves in the NVD
  or CVE List snapshot; the finding then cites the CVE source. A mapped
  record without a CVE ID, or whose CVE is rejected or reserved, is shown as
  "unconfirmed advisory", low confidence, and never alerts by itself.

A record counts as authoritative when its CVE ID resolves in the CVE List.
NVD and EUVD add scores and enrichment. If NVD and EUVD disagree on a score,
show both with their sources; do not pick one silently. Every finding names
its source and snapshot date. Its confidence field says `authoritative`,
`mapped-and-confirmed` or `unconfirmed`.

### Checked availability (2026-12-15)

All default sources below are public, free, need no account, and were
reachable in this check. None was found blocked in a named country. Users
under sanctions that block US-hosted services may not reach GitHub, NIST or
CISA; the fallback is a hub mirror or the air-gapped import. Exact export
limits are unverified.

| Source | Address and format | Update rate | Licence | Lag to expect |
|---|---|---|---|---|
| CVE List v5 | `github.com/CVEProject/cvelistV5`; git or release zips; daily baseline `Year-Month-Day_all_CVEs_at_midnight.zip`, hourly delta `Year-Month-Day_delta_CVEs_at_Hour 00Z.zip`; JSON 5 | Git updated about every 7 minutes; releases daily and hourly | CVE Program Terms of Use | Minutes after a CNA publishes (fastest authoritative source) |
| NIST NVD API 2.0 | `services.nvd.nist.gov`; JSON; CVE API 2.0 | Rate limit: 5 requests per 30 s without a key, 50 with a key | Public US government data (terms unverified) | Enrichment can lag days (see below) |
| ENISA EUVD | `euvd.enisa.europa.eu`; API doc at `/apidoc` | Update rate unverified; API page failed to load in this check | Unverified | Unverified; planned every 2 hours |
| CISA KEV | `www.cisa.gov` known exploited vulnerabilities catalog; JSON, CSV and JSON schema (schema noted updated 2026-09-02) | Daily check by CISA | Public catalog; exact licence text unverified | Daily |
| FIRST EPSS | `epss.empiricalsecurity.com/epss_scores-current.csv.gz` (gzip CSV: cve, epss, percentile); history at `github.com/empiricalsec/epss_scores`; API for single lookups only | Daily; model v5 since 2026-06-15 | Published freely; licence text unverified | Daily |

Facts behind the table (found 2026-12-15):

- NVD rate limits: "5 requests in a rolling 30 second window" without a
  key, "50 requests in a rolling 30 second window" with a key (nvd.nist.gov
  start-here page).
- NVD enrichment backlog: NIST news "Updates NVD Operations to Address
  Record CVE Growth" (April 2026) says the NVD has had a significant backlog
  of unenriched CVEs since early 2024. A CSA research note dated 29 April
  2026 says about 29,000 backlogged CVEs were reclassified "Not Scheduled".
  A moraph.com analysis says 57 percent of 2026 CVEs are not yet enriched.
  NVD enrichment, scores and CPE can therefore lag days.
- CVE List: the repository README says records are updated about every 7
  minutes from the official CVE Services API, and describes the daily
  midnight UTC baseline zip and hourly delta zips.
- EPSS: FIRST's data page lists the daily CSV URL, daily publication, free
  of charge with no registration, and says the API is for lookup, not bulk.

## Freshness and schedule

- New CVE records come from CVE List deltas. Scores and CPE come from NVD
  or EUVD when they arrive. The finding updates in place and says "not yet
  enriched" until then.
- Default schedule: CVE List deltas every hour; NVD and EUVD deltas every 2
  hours; KEV and EPSS daily. All configurable, with a floor that respects
  each source's published rate limit. The expected lag per source is on the
  feed safety page.
- NVD API pipeline rules: use an NVD API key if the operator sets one (keep
  it in a 0600 file). Respect the published rate limits. Page by
  `lastModStartDate` and `lastModEndDate` with a maximum 120-day window.
  Check `len(vulnerabilities) == totalResults` for each page and re-request
  if not (a short page was measured on 2026-11-28). Use the bulk CVE List
  v5 git or release archive for the first full load, then NVD deltas.
- The hub fetches once and serves its snapshot to nodes over the existing
  signed channel, so a large team makes one set of calls, not one per
  laptop, and code nodes need no internet access.

## Safety rules

1. No injections. Advisory content (titles, descriptions, references,
   version strings) is untrusted data. Validate against the JSON schema;
   keep only the fields we use; cap lengths; strip control and bidi
   characters; HTML-escape in pages; never render it as Markdown with live
   links; never follow a reference URL automatically. In MCP responses,
   return advisory text in a field marked as untrusted third-party text so
   an agent does not read it as an instruction. Advisories reach agents
   through MCP: this is a prompt-injection path and is named in the threat
   model. IDs (CVE, GHSA, CWE, CPE) must match strict patterns or the record
   is dropped and counted.
2. No changes. The pipeline only reads and reports. It never edits a
   repository, never bumps a dependency, never opens a pull request, never
   runs a package manager, and never executes anything it downloads. Fixes
   stay a human or agent decision through the normal pull request path.
3. Transport and caps. TLS with system CAs; size cap and time cap; JSON
   schema validation. No code is ever downloaded, data only.
4. Atomic swap. Validate the new snapshot, then swap it in atomically and
   keep the previous snapshot for rollback. Record SHA-256, source URL and
   fetch time. A failed update keeps the old snapshot and raises a "feed
   stale" coverage item, never a silent gap.
5. Egress ledger. Every Photophore fetch goes through the egress ledger.
6. Air-gapped import. An import command takes an archive copied in by hand
   and checks it against a published hash. No network call when feeds are
   off or an import file is used.

## Staleness in output

All three tools show "advisory data is N days old" in text and JSON output,
in MCP responses and in the Photophore hub. Findings carry the snapshot date
and confidence in their coverage field. The hub can raise a coverage finding
when a feed stays stale.

## Shared local feed cache

One local feed cache that all three tools can use, so one download serves
all on the same machine. Each tool still works alone with its own cache.

Proposed paths (proposals, not decisions):

| OS | Default cache path |
|---|---|
| Linux | `${XDG_CACHE_HOME:-~/.cache}/photophore/feeds` |
| macOS | `~/Library/Caches/photophore/feeds` |
| Windows | `%LOCALAPPDATA%\Photophore\Cache\feeds` |

An environment variable (`PHOTOPHORE_FEED_CACHE`) on all three overrides the
path. Layout: `<cache>/<source>/<snapshot>/` plus a `current.json` pointer
with hashes, source, fetch time and format version; a lock file prevents
two writers; readers use the pointer's atomic swap. `photophore` in the path
is the shared name because Photophore is the hub.

On a fleet the hub serves its snapshot to nodes over the existing signed
channel, with the snapshot hash checked at the node.

## Value to state

Teams get current vulnerabilities matched against the code bases they work
on every day. Code nodes match their own repositories against the snapshot
the hub serves, so developers see new advisories for their dependencies
within a day without their machines calling out.

## Ticket list per repo and exit tests

### All three

- Off by default. Exit test: with the feed off, the tool makes zero network
  calls (a test client that fails on any request).
- Staleness string. Exit test: output and MCP text include "advisory data is
  N days old" with a fixed test clock.
- Adversarial record. Exit test: an advisory with a `<script>` tag, a
  Markdown link and an instruction-like sentence renders inert in HTML and
  is marked untrusted in MCP output.
- Malformed ID. Exit test: a record with a malformed CVE ID is dropped and
  the drop counter increments.
- No writes inside a repo. Exit test: the feed job has no code path that
  writes inside a repository (test asserts every write path is under the
  cache directory).
- Corrupt archive. Exit test: a truncated or schema-invalid archive keeps
  the old snapshot and raises a "feed stale" coverage item.
- Air-gapped import. Exit test: import of a copied archive passes with the
  published hash and fails with a wrong hash, with no network call.

### Photophore (hub)

- Bulk fetch job with schedule and rate floor. Exit test: a fixture NVD
  page with a short page (fewer records than `totalResults`) is re-requested
  and the final snapshot holds all records.
- Egress ledger row per fetch. Exit test: one fetch writes one ledger row
  with host, bytes and reason.
- Hub snapshot served to nodes. Exit test: an approved node receives the
  snapshot over the signed channel and verifies its hash; an unapproved node
  is refused.
- Findings carry source, snapshot date and confidence. Exit test: a seeded
  mapped GHSA record without a CVE ID is `unconfirmed` and raises no alert;
  one with a resolved CVE ID is `mapped-and-confirmed` and cites the CVE.
- NVD versus EUVD disagreement shows both scores. Exit test: two fixture
  records with different scores both appear with their sources.

### PhrourRepograph

- Feed read for package matching. Exit test: a seeded repository dependency
  matches a snapshot record and names source and snapshot date.
- Code node uses the hub snapshot. Exit test: with the feed off locally and
  a snapshot from the hub, the node matches advisories with zero outbound
  calls.
- Staleness in MCP. Exit test: MCP advisory result has the untrusted text
  field and the age string.

### ExploitGraph

- Bulk snapshot replaces the manual OSV file as one option. Exit test: the
  same assessment with the old offline OSV file and the new snapshot gives
  the same findings on the fixture.
- Query mode opt-in text and never sends paths. Exit test: a query request
  captures the payload and asserts only ecosystem, package name and version
  appear; no path, hostname or repository name.
- Staleness in `assess`, `up` and MCP output. Exit test: a fixed clock shows
  the age and a stale snapshot opens a coverage item.
