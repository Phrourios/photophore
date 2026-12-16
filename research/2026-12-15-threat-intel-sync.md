# Threat intelligence and news sync

Status: design only, 2026-12-15. This note extends
`../docs/design/vuln-feeds.md` and `../docs/FEED-SAFETY.md`. No feed code is
built today. Sources checked on 2026-12-15.

## Goal

Photophore should pick up new supply-chain and AI-malware reports, match
them against what it already knows about the local network and repositories,
and open a finding or an item to review without an operator reading feeds
by hand.

The existing vulnerability feed design covers CVE records (CVE List, NVD,
EUVD), CISA KEV and FIRST EPSS. This note adds the second lane:

- malicious package records from OSV (`MAL-*`) and the GitHub Advisory
  Database (`type=malware`);
- research and news feeds from vendor and independent researchers.

Both lanes use one feed watcher, one local cache and one snapshot store.
Do not build two pipelines.

## Sources checked on 2026-12-15

The good machine-first fits for a self-hosted hub with an egress allowlist:

| Source | Endpoint | Format | Auth and limits | Role |
|---|---|---|---|---|
| OSV.dev | `https://api.osv.dev/v1/vulns/{id}`, POST `/v1/query` and `/v1/querybatch`; bulk `https://storage.googleapis.com/osv-vulnerabilities/all.zip` | JSON API, zip bulk | No auth; no stated rate limit; 32 MiB HTTP/1.1 cap; CC-BY 4.0 per source | Primary malicious package index (`MAL-*`, GHSA) |
| GitHub advisories API | `https://api.github.com/advisories?type=malware&per_page=100` | JSON REST | No auth 60 requests per hour per IP; token 5,000 per hour; CC-BY 4.0. `type=malware` is required: the default excludes malware | Primary malware advisory database |
| GitHub Advisory Database | `https://github.com/github/advisory-database` | Git repository of OSV JSON | No auth; GitHub limits; CC-BY 4.0 | Mirror or bulk seed |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON | No auth; CC0 1.0; updates on additions | Primary exploited list, already in vuln-feeds |
| FIRST EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | gzip CSV | No auth; daily; attribution requested | Score only, already in vuln-feeds |
| Socket | `https://socket.dev/api/feed.atom`, `https://socket.dev/api/feed.json` | Atom, JSON Feed | No auth; about 5 posts a week; all rights reserved | Primary research on malicious packages and worms |
| ReversingLabs | `https://www.reversinglabs.com/blog/rss.xml` | RSS | No auth; frequent; all rights reserved | Vendor research and news |
| Embrace The Red | `https://embracethered.com/blog/index.xml` | Atom | No auth; low cadence | Primary AI agent research |
| Trail of Bits | `https://blog.trailofbits.com/feed/` | RSS | No auth; frequent; all rights reserved | Primary research |
| Wiz Research | `https://www.wiz.io/blog/rss.xml` | RSS | No auth; all blog posts | Vendor research and news |
| Orca Security | `https://orca.security/resources/blog/feed/` | RSS | No auth; all blog posts | Vendor research and news |
| BleepingComputer | `https://www.bleepingcomputer.com/feed/` | RSS | No auth; high volume; all rights reserved | Fast news, noisy |
| The Hacker News | `https://thehackernews.com/feeds/posts/default` | Atom | No auth; hourly; all rights reserved | Fast news, noisy |
| tl;dr sec | `https://tldrsec.com/feed.xml` | RSS | No auth; weekly | Curated research |
| Risky Business | `https://risky.biz/feeds/risky-business-news` | RSS | No auth; three times a week | Analysis and context |
| GitHub Security Blog | `https://github.blog/security/feed/` | RSS | No auth; frequent; all rights reserved | Vendor news |
| CISA Vulnrichment | `https://github.com/cisagov/vulnrichment` | Git CVE JSON | No auth; GitHub limits; CC0 1.0 | Enrichment; git only, no feed |

All returned HTTP 200 on 2026-12-15 or 2026-12-16 UTC except the items
below.

Not usable for the hub:

- Phylum Research. `blog.phylum.io` no longer resolves, and `phylum.io/blog`
  points at Veracode whose feeds return empty. Use Socket instead.
- X lists. API v2 reads need a paid account and OAuth. There is no free
  read tier.
- Google Alerts. No official API; the RSS workaround depends on a Google
  session and breaks.
- Talkwalker. Enterprise contract only.
- Bluesky public list feeds work without a token
  (`https://public.api.bsky.app/xrpc/app.bsky.feed.getListFeed?list=<at-uri>`),
  but need a curated list to maintain. Optional later.

Rights: blog posts and newsletters are all rights reserved. Store the
title, source, date, link, a capped excerpt and derived signals for local
use. Do not republish full text. Fetch only sources listed in code or the
operator environment, not from a web form.

## Pipeline

### One watcher for all feeds

Add a hub module (for example `app/advisory_feeds.py` with
`app/advisory_store.py`) and run it from a timer and an admin action. A
sensor cannot read the hub inventory and would bypass the egress ledger.
An extension cannot add event kinds. Hub code is the fit under the rules
in `AGENTS.md` and `docs/PLATFORM.md`.

- Feed endpoints and hosts are a fixed registry in code. Add each host to
  `config.EGRESS_ALLOWLIST` with a reason.
- Every fetch goes through `app/egress.py` `fetch()`, which writes the
  ledger row before and after. The call sets `If-None-Match` and
  `If-Modified-Since` from the last good fetch. Keep a size cap and a time
  cap.
- Keep per-feed state: ETag, Last-Modified, content SHA-256, last fetch and
  last success, HTTP status, failure count, backoff, next fetch, record
  count and snapshot hash. On 304 or an unchanged hash, do no parse work.
- On 429, 503, a network error or a schema failure, back off and keep the
  last good snapshot. Honour a capped `Retry-After`. Show error and age.
- Reject a malformed or oversized record, count the drop, and keep the
  rest. Keep raw snapshots under `data/feeds/<source>/<sha256>` with an
  expiry. Store normalized rows in SQLite.
- Use one numbered migration (`app/migrations/0007_advisory_feeds.sql`,
  after `0006_admin_auth.sql`) for `feed_state`, `advisories` and
  `advisory_matches`. Add a `triage` field to findings in the same
  migration if the findings model does not already carry it.
- Reuse the shared cache layout in `docs/design/vuln-feeds.md`. Default
  schedule: CVE and malicious package feeds hourly, KEV and research feeds
  every few hours or daily, per source rate limit. Respect the GitHub
  unauthenticated limit (60 requests per hour per IP) by paging and using
  ETags. OSV bulk or query mode follows the same opt-in text as
  `docs/FEED-SAFETY.md`.

### Normalise

One advisory record carries:

- id and aliases (CVE, GHSA, MAL-*), source, source URL, title and summary;
- published and updated times, severity, CVSS, EPSS and KEV date;
- affected ecosystems, packages and version ranges;
- indicators from research reports, such as repository names, branch names,
  file paths, domains and package names, stored as data fields;
- confidence class: `authoritative`, `mapped-and-confirmed`, `unconfirmed`
  or `report-only`;
- snapshot date and feed hash.

Advisory text is untrusted data, following `docs/FEED-SAFETY.md` rule 1.
Validate ids against strict patterns, cap lengths, strip control and bidi
characters, escape in HTML, never render as Markdown with live links and
never follow a reference URL. In MCP responses, mark the text as untrusted.
An analyst digest, if added later, quotes the text as data and returns a
fixed verdict.

### Match

The matcher reads the existing inventory, not a second copy:
`platform_store.current_inventory()`, host sensor inventory, code-node
artifacts through `artifact_documents()` and existing MCP and agent config
findings.

- Exact package and version from a purl, then product or CPE mapping, then
  a banner or fingerprint at lower confidence.
- A product that is present with an unknown version is
  `needs investigation`, never clean.
- A research item without a local match is an item on the feed page, not a
  finding.
- A research item that names a package, repository, branch or domain that
  exists in the local inventory or a code-node artifact can raise a
  low-confidence match for review. Report text alone never confirms a
  finding.

### Triage, findings and alerts

Use the tri-state model from `research/2026-12-12-rapid-exposure.md`:

- `confirmed`: an authorized check or a named local fact proved it.
- `needs investigation`: a version match, an unknown version, a fingerprint
  match or a blocked check.
- `not affected`: a local version or configuration fact proves the range is
  absent.

Persist one match per advisory and asset, with the basis (inventory field,
observed version, advisory range, source and feed date). Emit
`advisory.match` only when a match is new or its evidence changes. A feed
refresh does not re-alert. Escalate an alert only when triage or severity
rises, for example when KEV adds the CVE or CVSS is 9.0 or higher. Decoy
targets stay `info`. Cap alerts per day.

Add `advisory.match` to `INTEGRATION_EVENT_KINDS` in
`app/platform_store.py` and to `INTEGRATION_EVENTS` in
`sdk/photophore_sdk/contract.py`, with docs in `docs/SDK.md` and tests for
parity. Keep the nine-key envelope frozen and put all fields in `data`.
Hub modules write it through `record_integration_events()` on a keyless
`integ-feeds` sensor row. Do not add it to `KINDS_BY_SENSOR` or the ingest
routes.

### Show and trigger

- `scripts/run_feeds.py` runs the due feeds, matches and calls
  `findings.derive()`, then prints one JSON summary. Exit codes: 0 success,
  1 one feed failed, 2 usage error.
- `deploy/appliance/photophore-feeds.service` and `.timer` run it every
  two to five minutes. Per-feed intervals and backoff decide the work.
- `GET /feeds` shows each source: last success age, hash, error, backoff,
  record count, match count and a stale banner. It shows the last complete
  check time.
- `POST /feeds/sync` (admin, CSRF, audit row) runs the same function now.
  This is the sync now button. It does not open an inbound listener.
- `GET /metrics` adds per-feed freshness and stale counts without source
  text in labels.
- Findings show triage, source, snapshot date and confidence. If the
  snapshot is old, say so.

What "live" means here: the hub pulls on a schedule, typically within
minutes for KEV and package feeds and within a day for research feeds. It
never promises to be first; it shows feed age and latency. The hub fetches
once for a team and serves its snapshot to nodes over the signed channel,
as `docs/design/vuln-feeds.md` plans. It updates advisory data and
findings, not the Photophore software; hub upgrades stay explicit in
`docs/DEPLOY.md`.

## Phased work

1. Phase A, shared watcher: migration 0007, source registry, conditional
   GET, cache, hash, backoff, last-good snapshot, feed health page, CLI and
   timer, egress ledger. Feeds: CISA KEV, OSV bulk or query, GitHub
   advisories `type=malware`.
2. Phase B, matching: inventory and artifact matcher, `advisory.match`,
   findings triage, dedupe, escalation, coverage for code nodes.
3. Phase C, research feeds: RSS and Atom sources with untrusted text
   handling, info items, local indicator matching and a daily item cap.
   Add package versions to code-node declared inventory first, or matches
   stay at `needs investigation`.
4. Phase D, node snapshot sync and optional air-gapped import, shared with
   the vulnerability feed design.

## What not to build

- No out-of-process feed sensor or connector.
- No feed URL or host edited from the web.
- No scraping a paid vendor or a source without a machine feed.
- No single feed as the truth.
- No automatic exploit scanner, package install or dependency bump from a
  feed record.
- No "patched" or "not affected" claim without local evidence.
- No automatic LLM action on feed text.
- No promise to be first.

## Exit checks

- With feeds off, the hub makes zero outbound calls (test client fails on
  any request).
- One fetch writes one ledger row with host, bytes and reason. A host not
  on the allowlist is refused and ledgered.
- A 304 or unchanged hash produces no new work or events.
- A malformed or oversized record is dropped and counted; the last good
  snapshot stays.
- A 429 or 503 sets backoff, capped; the next run skips the feed until due.
- The GitHub advisories request carries `type=malware`.
- A malicious package advisory matching local inventory raises one finding;
  a refresh does not re-alert; a decoy target stays info; an unknown
  version gives `needs investigation`.
- A research item with script text or an instruction sentence renders
  inert, never creates a finding without a local match, and never triggers
  a URL fetch.
- `POST /feeds/sync` requires admin and CSRF and writes an audit row.
- A stale feed raises a coverage or stale item and never clears findings.
- The SDK contract parity test covers `advisory.match`.

Related: `docs/design/vuln-feeds.md`, `docs/FEED-SAFETY.md`,
`research/2026-12-12-rapid-exposure.md`,
`research/2026-12-15-ai-hulud-agent-config-poisoning.md`.
