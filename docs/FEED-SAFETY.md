# Vulnerability feed safety

Status: 2026-12-15. This page describes the opt-in vulnerability feed update
planned for all three products (Photophore, PhrourRepograph and
ExploitGraph); the design is in [docs/design/vuln-feeds.md](design/vuln-feeds.md).
The feed is off by default. This page is the plain list of what it does when
an operator turns it on.

## What it fetches, from where and how often

| Source | What | Address | Default schedule | What leaves the machine |
|---|---|---|---|---|
| CVE List v5 (CVE Program) | New and updated CVE records | `github.com/CVEProject/cvelistV5` releases and git | Hourly deltas | Nothing. Bulk download only |
| NIST NVD API 2.0 | Scores (CVSS), CWE, CPE configurations, status | `services.nvd.nist.gov` | Every 2 hours | Nothing in bulk mode. An NVD API key file if set (the key goes to NVD only) |
| ENISA EUVD (EU users) | EU vulnerability records and scores | `euvd.enisa.europa.eu` | Every 2 hours | Nothing |
| CISA KEV | Known exploited vulnerabilities | `www.cisa.gov` known exploited vulnerabilities catalog | Daily | Nothing |
| FIRST EPSS (optional) | Exploit prediction score, score only | `epss.empiricalsecurity.com` daily CSV | Daily | Nothing |
| GitHub-reviewed advisories (optional package mapping) | Package version ranges, through OSV or the GitHub advisory database | `api.osv.dev` or the GitHub advisory database | On demand | In query mode only: package names and versions for the ecosystems you choose |

Bulk mode is the default: the tool downloads whole archives or per-ecosystem
files, so no inventory leaves the machine. Query mode sends package names
and versions to the advisory service for a smaller, faster update, and the
opt-in text says plainly that the advisory service then learns which
packages you run. Paths, hostnames, repository names and addresses are never
sent in either mode.

The hub fetches once and serves its snapshot to its nodes over the signed
channel. A large team makes one set of calls, not one per laptop.

## What a record must pass before it can make a finding

1. JSON schema validation against the source schema.
2. Only the fields we use are kept; lengths are capped; control characters
   and bidi characters are stripped.
3. IDs (CVE, GHSA, CWE, CPE) must match strict patterns. A record with a
   malformed ID is dropped and counted.
4. Advisory text is untrusted third-party data. Pages HTML-escape it and
   never render it as Markdown with live links. Reference URLs are never
   fetched automatically. MCP responses mark advisory text as untrusted so
   an agent does not read it as an instruction.
5. Sources and confidence: a CVE from the CVE List is authoritative. NVD and
   EUVD add scores and enrichment; when they disagree on a score, both are
   shown with their source. A mapped package record (GHSA through OSV) counts
   only when its CVE ID resolves in the NVD or CVE List snapshot and is not
   rejected or reserved. A mapped record without a confirmed CVE ID is shown
   as an unconfirmed advisory, low confidence, and never alerts by itself.
6. Every finding names its source and snapshot date. If the snapshot is old,
   the output says "advisory data is N days old" and the coverage item says
   the data is stale. That is never a silent gap.

## How a bad update is handled

- Downloads use TLS with the system CA store, with a size cap and a time cap.
- Every download records its SHA-256, source URL and fetch time.
- The new snapshot is validated, then swapped into place atomically. The
  previous snapshot is kept for rollback.
- A failed or corrupt update keeps the old snapshot and raises a "feed
  stale" coverage item. It does not replace good data with bad data.
- The pipeline only reads and reports. It downloads data only, never code,
  and never executes anything it downloads. It never edits a repository,
  never bumps a dependency, never opens a pull request and never runs a
  package manager. Fixes stay a human or agent decision through the normal
  pull request path.
- In Photophore, every fetch goes through the egress ledger.

## Air-gapped use

An operator can copy a snapshot archive in by hand and import it with the
import command, checked against a published hash. The update job makes no
network call when feeds are off or when an import file is used.

## How to turn it off

The feed is off by default. Turning it off again stops all scheduled
fetches; the current snapshot stays usable and the output shows its age.
The exact command and setting name will be in each tool's release notes
when the feed ships. Tests prove that with the feed off the tool makes zero
network calls.

## What it gives a team

Teams get current vulnerabilities matched against the code bases they work
on every day. Code nodes match their own repositories against the snapshot
the hub serves, so developers see new advisories for their dependencies
within a day without their machines calling out.
