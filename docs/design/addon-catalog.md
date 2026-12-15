# Add-on catalog design

Status: design only, 2026-12-15. No code is built beyond what exists today.
All decisions here are dated 2026-12-15.

## Shape

Two layers on the product site and in the hub:

1. The main stack, shown first: Photophore, PhrourRepograph, ExploitGraph.
2. Add-ons. The first catalog entries are the add-ons that exist today:
   scanner, honeypot, Strix import, and the hypervisor integrations
   (Proxmox VE, PBS, libvirt, Incus). Later entries are the AI usage add-ons
   (browser extension and Linux, macOS and Windows desktop agents, design in
   [endpoint-ai-activity.md](endpoint-ai-activity.md)) and third-party
   add-ons.

Reason: the agentic supply chain is an attack path. OWASP ASI04 (Agentic
Supply Chain Vulnerabilities in the OWASP Top 10 for Agentic Applications)
names compromised tools, plugins and packages as a top agentic risk. An open
upload page would put that risk in the hub. The catalog does not have one.

## Publishers

- Official: Phrourios only at first.
- Verified: reviewed third parties, after review. Never unreviewed uploads.

## Trust model

Every add-on has:

- A signed manifest: name, publisher, version, event kinds it emits,
  permissions, data it collects, licence, minimum hub version, homepage,
  release hash. The manifest format reuses the add-on contract in
  [endpoint-ai-activity.md](endpoint-ai-activity.md).
- A signed release artifact, with a pinned SHA-256 per version in the
  signed index.
- A signature from the publisher key (Ed25519 now; hybrid Ed25519 plus
  ML-DSA-65 in the roadmapped Phase 2 work).

The hub verifies the manifest signature and the pinned hash before
enrolment. It refuses an unsigned manifest, a signature that does not
verify, or a manifest or release whose hash differs from the signed index.
The enrolment screen shows permissions and the data the add-on collects
before the admin confirms. This reuses the approval pattern from MCP tool
drift: an approved baseline is pinned, and any change needs a new approval.

## Distribution

- A static, signed index on photophore.dev: one JSON document plus a
  signature file. No login, no tracking.
- A read-only catalog page in the hub that reads the index or a local
  mirror. The hub works fully offline and can point at a local mirror path
  or URL.
- No install button that fetches code from the internet by itself. The hub
  shows the source URL, version and hash; the admin installs the package
  with the normal system tool and enrols it. In the advanced tier an
  operator may configure a local package source.

## Manifest example (shape)

```json
{
  "schema": "photophore.addon/1",
  "name": "photophore-scanner",
  "publisher": "Phrourios",
  "publisher_key_id": "phrourios-2026",
  "version": "0.4.0",
  "min_hub_version": "0.4.0",
  "licence": "Apache-2.0",
  "event_kinds": ["scan.run", "scan.host", "scan.diff", "ai.exposure", "web.exposure", "sensor.health"],
  "permissions": ["network.scope_scan", "local.outbox"],
  "data_collected": ["service banners", "model names and digests", "web check results"],
  "release_sha256": "<hex>",
  "signature": "<detached signature over the canonical manifest>"
}
```

## Payment

The first version lists free and official add-ons only. Paid add-ons and
revenue share come after 1.0, as a separate business decision linked to the
DR-029 business-model study.

## Timing

- Phase 0 hardening, now: manifest format and trust rules. Today's sensors
  and integrations get manifests so every existing component speaks the
  same format.
- Phase 5: the public catalog page, the signed index at photophore.dev and
  third-party publishing.
- The hub-side read-only catalog page and verification can ship earlier,
  once the manifest format is stable.

## Ticket list and exit tests

1. Manifest schema and signer. Exit test: a valid manifest verifies; one
   changed byte fails verification.
2. Hub: manifest signature required. Exit test: the hub refuses an add-on
   whose manifest signature fails, with a plain error, and writes an audit
   row.
3. Hub: pinned hash check. Exit test: a release whose hash differs from the
   signed index is refused.
4. Hub: enrolment screen shows permissions and collected data. Exit test:
   the screen lists every permission and collected data line from the
   manifest before enrolment, and no event kind is accepted before the
   admin confirms.
5. Manifests for today's add-ons. Exit test: scanner, honeypot, Strix import
   and each hypervisor integration have a manifest in the repository and a
   test that they verify.
6. Read-only catalog page. Exit test: the hub shows the local mirror entries
   offline, with publisher, version, permissions and licence.
7. Signed static index. Exit test: the index signature verifies; a modified
   entry fails.
8. Changed manifest needs re-approval. Exit test: an enrolled add-on that
   changes permissions opens a finding and its new event kinds are refused
   until re-approved.
9. Third-party publisher review checklist (Phase 5). Exit test: an unsigned
   or unreviewed add-on cannot appear in the index.
