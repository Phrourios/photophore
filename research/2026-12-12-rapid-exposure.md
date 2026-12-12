# Rapid exposure watch

Status: design note, 2026-12-12. Not a guarantee and not a release promise.

## Goal

Photophore should know about a new exploited CVE, check it against the local
stack, and raise an evidence-backed alert before the operator has to go
looking. No tool can guarantee it is first. The product can make its latency
measurable and keep it low.

The outcome is a tri-state finding:

- **confirmed**: an authorized check proved the vulnerable condition.
- **needs investigation**: the asset matches the affected product or version,
  or the check cannot confirm or deny it.
- **not affected**: the local evidence proves the version or configuration is
  outside the affected range, with the basis shown.

A missing result is never reported as clean.

## Local intelligence

The ecosystem feeds the matcher with local facts. It does not upload a copy
of the network.

- **MalCap**: endpoint inventory, scan verdicts, detections and quarantine
  actions. MalCap is still a Phase 1 scanner, so the first feed is inventory
  and scan findings, not real-time EDR. It is opt-in per device. The hub
  stores a signed event, not a credential or a file.
- **Honeypot**: attacker attempts, MCP tool calls, canary hits and decoy keys.
  These show what is being tried now and which local exposures attract
  attention. The text is attacker-controlled, capped and escaped. A hit is
  evidence, not an automatic block.
- **TelemetryTrust**: whether the local telemetry that feeds the matcher
  arrived intact, once and in order. It is a trust input, not a detector.
- **Repograph and ExploitGraph**: code, package and reachability evidence.
  Each stays in its own lane and is optional.

A local signal can raise confidence or create a needs-investigation finding.
It cannot mark a CVE confirmed without an authorized check or a named local
fact.

## Feed ladder

Use several sources. One feed is never the truth.

| Source | What it gives | Fetch shape | Latency and limit | Terms |
|---|---|---|---|---|
| CISA KEV JSON | Exploited-in-the-wild CVEs, date added, required action | Static JSON, about 1.9 MB | Fastest authoritative signal; poll every 5 to 15 min with ETag | Public US government data; keep attribution |
| NVD CVE API 2.0 | CVSS, CPE, description, references | JSON API; use `lastModStartDate` and `lastModEndDate` | Rate limited; can lag. Check `totalResults` and retry short pages | Public API; respect rate limits |
| OSV | Package and ecosystem advisories, distro ranges | JSON query and batch | Fast for ecosystems; query by inventory package | Public API; already in the egress allowlist |
| GitHub Advisory Database | Open-source package advisories, GHSA and CVE aliases | REST or GraphQL | Fast for GitHub-hosted projects; unauthenticated limits | Public API; respect limits |
| CISA Vulnrichment | CVE enrichment: SSVC, CVSS, known exploitation | GitHub JSON | Complements NVD | Public repository |
| FIRST EPSS | Exploit prediction score | JSON API | Daily; use for ranking, not confirmation | Public API; cite FIRST |
| Vendor advisories | Exact fixed versions and workarounds | RSS, JSON, HTML | Varies; often faster than NVD for the vendor's own product | Per vendor; do not scrape against terms |
| Nuclei templates, Exploit-DB, Metasploit modules | Public detection and exploit availability | Git or CSV, signed or pinned | Use as **signal only**; never auto-run | Per project; review licence and safety |

The fastest useful chain is usually:

1. A vendor or KEV entry says a product is affected.
2. The inventory matcher finds the product locally.
3. A safe evidence check narrows the version or configuration.
4. The operator gets one finding with a source date and a next action.

## Pipeline

```
feed watcher (conditional GET, cache, hash)
        |
normalise to advisory records
  cve, aliases, cvss, epss, kev date, affected products, fixed versions,
  exploit status, source, first_seen, updated_at, feed_hash
        |
match against local inventory
  package/version, CPE/purl, service banner, agent/MCP inventory
        |
triage
  confirmed | needs investigation | not affected | unknown
        |
alerts and evidence
  local inbox, optional webhook, one finding per asset and CVE
```

### Feed watcher

- One first-class process, or a small service in the hub, with no third-party
  package.
- Conditional GET with ETag and Last-Modified. Store the feed hash and fetch
  time. A feed that has not changed produces no new work.
- Per-feed schedule and backoff. A 429 or 503 backs off; it does not spin.
- Every fetch goes through `app/egress.py` and appears in the ledger.
- Parse into normalized records before storage. Keep the raw snapshot only
  when it is needed for evidence, with a hash and an expiry.
- Reject a record with a bad schema, an oversized field or an unparseable date.
  A bad feed never blocks the last good snapshot.

### Inventory matcher

The matcher reads the existing inventory, not a second one:

- scanner service and version evidence;
- host package and process inventory;
- MCP server and agent configuration hashes;
- ExploitGraph OSV results;
- optional imported assets from a tie-in.

Matching order:

1. Exact package and version range, when a purl or distro package is known.
2. CPE or vendor product mapping, with a confidence.
3. Service banner or product fingerprint, marked lower confidence.
4. No match, but the product is known to be present with an unknown version.
   This becomes **needs investigation**, not clean.

Every match stores the basis: which inventory field, which version, which
advisory range and which feed date.

### Triage

- **confirmed** requires an authorized check with a positive evidence record.
- **needs investigation** covers a version match, an unknown version, a
  fingerprint match, or a check that could not reach the target.
- **not affected** requires a local version or configuration fact that proves
  the affected range is absent. Show the range and the observed version.
- **unknown** is allowed when no reliable local fact exists.

A check that cannot run is not a pass. Authentication failure, timeout and a
blocked port each produce a reason.

### Emergency checks

Fast public scanners such as the Nemesis IIS gist and PHP2Shell class are
**active tools**, not banner checks. The Nemesis gist states that it drives
the vulnerable carrier to prove execution. Do not bundle it, do not run it
automatically, and do not call it harmless.

Photophore handles this class in three ways:

1. **Passive match first.** Alert on a local product/version match even when no
   active check exists.
2. **Safe check pack.** A signed, expiring, scoped pack with a fixed read-only
   probe grammar. It runs only when the operator approves that target and the
   scope file includes it.
3. **External tool handoff.** A public scanner runs in an isolated lab or under
   the operator's own authorization. Its output is imported as evidence. The
   hub never executes it.

No emergency check runs on a schedule by default. Each active run has an
authorization record, a start and end time, a target list and a result hash.

### Alerts

- KEV entry plus local match: high, immediately.
- New CVSS 9.0 or higher plus local match: high, immediately.
- Match with unknown version or a blocked check: medium, "needs
  investigation".
- Confirmed: high, with the evidence link.
- Not affected: no alert, but the result stays in the record.
- Deduplicate by CVE, asset and state. A feed refresh does not re-alert.

## Latency budget

Targets, not measurements yet:

| Step | Target |
|---|---|
| KEV file change to local advisory record | 5 minutes |
| New advisory to inventory match | 1 minute after the next inventory refresh |
| Match to local alert | 1 minute |
| Confirmed check to alert | 1 minute |
| Feed health visible on the page | Always, with last fetch and age |

Publish p50 and p95 for each step. Measure feed publication time where the
source exposes it; otherwise measure from the first fetch that carries the
new record and say so.

## First slice

Weeks 1 and 2:

- Add normalized advisory and match tables.
- Add a KEV watcher with ETag, hash, backoff and a feed health row.
- Match KEV entries against the current scanner and host inventory.
- Create one finding per asset and CVE, with the basis and source date.
- Add local inbox and webhook alerts for confirmed and needs-investigation.
- No active checks yet.

Weeks 3 and 4:

- Add OSV and EPSS. Use OSV for package ranges and EPSS for ranking.
- Add NVD delta fetch and GitHub Advisory. Handle short pages and rate limits.
- Add a feed health page and a "last complete check" timestamp.
- Add a check-pack contract with authorization, scope, expiry and a result
  hash. Ship one safe check, or none if no safe check exists.

## What not to build

- No exploit feed that runs automatically.
- No bundled Nemesis, PHP2Shell, Metasploit or Nuclei template that executes
  against a target without an explicit approval.
- No "patched" claim from a missing banner or a blocked port.
- No single-feed dependency. No scraping a paid vendor against its terms.
- No promise to be first. Publish latency and coverage instead.

## Metrics

- Feed freshness per source.
- Time from first local fetch to advisory record.
- Time from advisory to asset match and alert.
- Confirmed, needs-investigation, not-affected and unknown counts.
- False-positive rate on a seeded set.
- Alerts per operator per day, with a cap.
- Coverage of local assets in the inventory.

## Sources checked

- CISA KEV JSON: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (200, about 1.9 MB, 2026-12-12)
- NVD API 2.0: `https://services.nvd.nist.gov/rest/json/cves/2.0` (200, 2026-12-12)
- OSV API: `https://api.osv.dev/v1/query` (405 on GET, API is live, 2026-12-12)
- FIRST EPSS: `https://api.first.org/data/v1/epss` (200, 2026-12-12)
- CISA Vulnrichment: `https://github.com/cisagov/vulnrichment` (public repository)
- The user-provided Nemesis gist, read as untrusted input. It describes an
  active IIS/ASP.NET check and is not copied or executed.
