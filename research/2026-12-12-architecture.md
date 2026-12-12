# Photophore modular connections, SDK and expert domain

Status: staff architecture note. Date: 2026-12-12. Read only: no repository file was changed.
Repository: `/home/tcrypt/Work/phrourios/security/Photophore` at `3bb2836`.

Operator constraints applied (2026-12-12 14:24): Repograph and ExploitGraph stay first class and keep
working as they do now. The generic path is for other tools. Nothing that exists may break: `ext`
sensors, HMAC signing, event kinds, settings keys, CLI output, tests. No SIEM, no cloud, no agent
runtime, no packet engine, no new language. Each connector keeps one job. This note adds inline
features, a 30-day shippable slice, and an explicit no-flag-day migration.

## 0. Method and what was verified

Repo read: `README.md`, `docs/SDK.md`, `sdk/README.md`, `docs/integrations/*`, `docs/PLATFORM.md`,
`docs/ROADMAP.md`, `docs/BLUEPRINT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `app/ingest.py`,
`app/signing.py`, `app/platform_store.py`, `app/integrations/*`, `app/routers/integrations.py`,
`app/routers/platform.py`, `sdk/photophore_sdk/*`, `sdk/examples/arr/arr_guard.py`,
`sensors/scanner/photophore_scanner/checks.py`, `sensors/scanner/checks/ai.toml`, the three example
TOML configs, `templates/integrations.html`, `templates/sensors.html`, and the relevant tests
(`test_sdk.py`, `test_integrations.py`, `test_integration_modularity.py`, `test_platform_pages.py`,
`test_docs_links.py`, `test_packaging.py`, `test_isolation.py`). Test functions counted: 290 in 34
files. The collected count (README says 506) was not re-run, because the repository is read only.

External standards checked on 2026-12-12 (fetches, not memory):

- OWASP Top 10 for LLM Applications 2026, LLM01 to LLM10 (genai.owasp.org/top-10-for-llm-applications-2026/).
  The 2026 list changed names and order (LLM03 is now Excessive Agency, LLM08 Hidden Context Exposure).
  Do not cite the 2025 names.
- OWASP Top 10 for Agentic Applications 2026, ASI01 Agent Goal Hijack to ASI10 Rogue Agents
  (genai.owasp.org/top-10-for-agentic-applications-2026/).
- MITRE ATLAS v2026.11, released 2026-11-27: 16 tactics, 137 techniques, 44 mitigations, 85 case
  studies. Technique IDs used below were read from the release YAML (`ATLAS-2026.11.yaml`).
- NIST AI RMF 1.0 with the Generative AI Profile (NIST AI 600-1). NIST published a draft
  Superintelligence RMF on 2026-12-09; it is a draft and is not a baseline.
- CISA: "Careful Adoption of Agentic AI Services" and "AI Cybersecurity Collaboration Playbook" are
  listed on cisa.gov/ai; "AI Data Security" is an NSA/CISA CSI dated 2025-05-22. No CISA guidance
  specific to local or household AI was found on cisa.gov/ai or the site search on 2026-12-12.
- OWASP Machine Learning Security Top 10 is still a lab project and its current version is marked
  in draft on owasp.org. For this product's domain the LLM and Agentic 2026 lists carry more weight.

Not verified: the SDK CLI against a live hub in this session, the collected test count, and the AI 600-1 document number and date (the NIST profile page exists, but the fetched HTML did not state them).

## 1. Current surface

| Capability | Entry point | Extension point | Gap |
|---|---|---|---|
| Scanner sensor | `sensors/scanner/photophore_scanner/run.py`, CLI `__main__.py` | `sensors/scanner/checks/*.toml` loaded by glob at `checks.py:45-52`; scope file in `scanner.toml` | Recipes are unsigned and unversioned; one file only (`checks/ai.toml`); rule grammar is a fixed key set (`checks.py:55-85`) and finding codes are built in Python, so a third party cannot add a check that raises a finding without editing code |
| Host sensor | `sensors/host/photophore_host/collect.py`, `__main__.py` | `host.toml` (`ai_ports`, `agent_homes`, `docker`, `ufw`) | No extension point for new collectors; `ai_ports` is a literal list (`host.example.toml:17`) |
| Honeypot sensor | `sensors/honeypot/photophore_honeypot/api.py` | `honeypot.toml` (personas, decoy keys, models) | Personas are closed inside code; no recipe file |
| Ingest | `app/ingest.py:79` `POST /ingest/v1/events`, `:130` `GET /metrics` | None; exactly two routes (`app/ingest.py:1-10`) | No capability or version route, so a connector cannot negotiate |
| Event contract | `app/signing.py`, `app/platform_store.py:268-305` | Fixed envelope keys (`EVENT_KEYS`, `:130`), `v` must be 1 (`:276`), kinds per sensor kind (`:116-126`) | Closed by design, but never published as a machine-readable schema, so third parties test against prose |
| Hub console | `app/main.py`, `app/routers/pages.py`; admin pages `routers/platform.py`, `routers/integrations.py` | Templates only; no hook | No view of connector identity, version or declared permissions |
| Evidence and findings | `app/findings.py` (fold at `:245-345`), `app/platform_store.py` events and scan ledger (`:76-88`) | New event kinds, which needs hub code | Findings from `ext` are one row per target and code; no evidence link field, unlike scanner findings |
| Egress ledger | `app/egress.py`, `app/db.py:26-38`, page `app/routers/ledger.py` | Every outbound hub call must go through `egress.fetch` | Out-of-process connectors are outside the ledger, and nothing tells the user that |
| In-hub integrations | `app/integrations/__init__.py:22` static `REGISTRY` | A new module plus an import line, `SETTINGS`, `HOST_SETTINGS`, `status()`, `sync()` | No manifest, no version, no declared events; adding one also breaks `tests/test_integration_modularity.py:13`, which asserts the registry is exactly two |
| Integrations page | `app/routers/integrations.py:27-41`, `templates/integrations.html` | None | Per-name branches in the template (`:15-30`) and a hard-coded file allow list (`routers/integrations.py:16-22`) |
| External connector SDK | `sdk/photophore_sdk/client.py:36`, CLI `__main__.py` | `Client` methods; tests inject `sender` (`client.py:146`) | Not installable (`pyproject.toml:56-59` `packages = []`), no `--version`, no manifest, no conformance kit; `send()` drops a batch after any 200 even when every event was rejected (`client.py:171-175`) |
| Built-in bridges | `app/integrations/repograph.py`, `exploitgraph.py`; docs `docs/integrations/*` | Files, one subprocess with a fixed argv (`exploitgraph.py:215-220`) | Product-to-package map is a literal (`exploitgraph.py:43-75`); `command` is split on spaces (`:172`), so a quoted path breaks |

### Modular today

- Sensors never run in the hub, and the hub never imports sensor code (`docs/SDK.md:9-12`).
- The signed batch contract is small and copies cleanly (`sdk/photophore_sdk/signing.py` equals
  `app/signing.py`; parity test `tests/test_sdk.py:58-65`).
- Kinds are gated per sensor kind (`platform_store.py:116-126`), so a leaked scanner key cannot forge
  a plugin finding. The test proves it (`tests/test_sdk.py:97-111`).
- Built-in integrations meet only through files and one shell-free subprocess
  (`docs/integrations/index.md:24-35`), and each can run alone.
- Scanner checks are data, not code (`checks.py:45-52`).

### Hard-coded

- Sensor kinds (`app/platform_store.py:103`), the kind map (`:116-126`), integration-only kinds
  (`:128`), the event key set (`:130`) and severity set (`:129`) are Python literals. A new kind is a
  hub release, not a connector release.
- The in-hub registry is an import list with module attributes (`app/integrations/__init__.py:22`),
  and the page hard-codes file names per integration (`routers/integrations.py:16-22`).
- The scanner's product-to-package table and ecosystems are literals (`exploitgraph.py:43-75`).

### What a third party cannot do safely today

1. Prove a connector matches the contract before installing it. There is no manifest and no vectors.
2. Declare what it reads, what it writes and which kinds it emits. The hub only discovers this by
   rejecting events at runtime.
3. Get a version answer from the hub, so a connector cannot say "this hub is too old".
4. Install as a package. The SDK is a directory copied by hand; `pyproject.toml` ships no packages.
5. Tell a user that its code sits outside the egress ledger. Nothing says so.

The biggest single gap: there is no declarative connector contract. The runtime contract exists and
is tested, but it is only discoverable by reading hub code or the prose in `docs/SDK.md`.

## 2. Modular connection design

One contract, two execution modes, no new process model.

- Mode A, out of process: kind `ext` sensor plus SDK. This is the only mode for third-party code.
  It already works and does not change.
- Mode B, in process: first-party modules under `app/integrations/`. They stay as they are. The same
  manifest shape describes them through an adapter, so one page and one kit cover both.

The hub still never imports third-party code. This is the safe execution boundary, and it needs no
sandbox framework: the OS and the ingest checks do the enforcing.

### 2.1 Manifest and capability declaration

A connector ships `connector.json` next to its code. The example shows every field. `permissions` and
`deprecated` are optional. `sensor_kind` appears only for out-of-process connectors and must be `ext`.
Angle brackets stand for values the kit resolves from the connector config.

```json
{
  "manifest_version": 1,
  "id": "arr-guard",
  "name": "Arr guard",
  "version": "0.2.0",
  "api": "ingest.v1",
  "execution": "out-of-process",
  "sensor_kind": "ext",
  "events": ["ext.finding", "ext.clear", "sensor.health"],
  "requires_hub": ">=0.1.0 <0.4.0",
  "entry": ["python3", "arr_guard.py", "config.json"],
  "settings_schema": {
    "type": "object",
    "required": ["hub", "sensor", "key_file", "apps"],
    "properties": {
      "hub": {"type": "string", "pattern": "^https?://"},
      "sensor": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{2,31}$"},
      "key_file": {"type": "string"},
      "apps": {"type": "object", "additionalProperties": {"type": "string"}}
    }
  },
  "permissions": {
    "methods": ["GET"],
    "network": ["192.168.1.0/24"],
    "reads": ["config.json", "<key_file>"],
    "writes": []
  },
  "files": [{"path": "arr_guard.py", "sha256": "<hex>", "size": 4096}],
  "license": "Apache-2.0",
  "deprecated": null
}
```

Rules the kit enforces offline:

- `events` must be a subset of the set the hub allows for that mode: for `ext`, a subset of
  `("ext.finding", "ext.clear", "sensor.health")` from `app/platform_store.py:124`; for in-process,
  a subset of `INTEGRATION_EVENT_KINDS` (`:128`).
- `sensor_kind` must be `ext` for out-of-process. Nothing else is installable.
- `settings_schema` uses a small JSON Schema subset: `type`, `required`, `properties`, `pattern`,
  `enum`, `maxLength`. No `$ref`, no remote fetch.
- `permissions` is a declaration for the admin, not a sandbox. The kit prints it; the hub cannot
  enforce network scope for code it does not run. Say this in the manifest docs, in one sentence.

Built-in descriptors, without rewriting the modules. New file `app/integrations/manifest.py`:

```python
def describe(name: str) -> dict:
    """Manifest-shaped dict from a module's existing attributes."""
```

It reads `NAME`, `TITLE`, `DESCRIPTION`, `SETTINGS`, `HOST_SETTINGS` and adds
`api: "integration.v1"`, `execution: "in-process"`, `first_party: true`, `version` from
`app/version.py`. It emits `events` from a constant list per module (for repograph:
`asset.down`, `asset.unlisted`, `vuln.match`; for exploitgraph: `vuln.match`, `integ.sync`). No module
file changes, no behaviour change, and `status()`/`sync()` are untouched. The page gains two chips
(`api`, `execution`) and keeps all current text and forms.

Why not a hub-side install: installing means copying third-party code into the hub's trust domain.
The product's claim is that this never happens. Out-of-process connectors are "installed" by the
operator on the sensor host, and the hub sees only a sensor row, which already exists.

### 2.2 Version negotiation and compatibility rule

Three identifiers, each an integer:

- `events.v1`: the envelope and its keys. Fixes `v: 1` (`platform_store.py:276`).
- `ingest.v1`: the route and headers (`app/ingest.py:79`, `app/signing.py:16-22`).
- `manifest.v1`: the file above.

Rule, written in `docs/COMPATIBILITY.md` and tested:

1. Inside v1, only additive changes: new event kinds (hub opt-in by sensor kind), new optional `data`
   keys, new manifest optional fields. A connector that ignores unknown `data` keys keeps working.
2. A breaking change needs a new route (`POST /ingest/v2/events`) and a new envelope (`v: 2`). Both
   paths write the same tables and stay live for 12 months. No flag day.
3. A connector declares `api` and `requires_hub`. It must start and work when the hub is inside the
   range. Outside the range it may warn, and must still send, because the hub is the enforcement point.
4. No event kind is removed inside v1. Removing one requires v2 and the 12-month overlap.

Negotiation surface, Next lane: `GET /ingest/v1/hello`, rate limited by the existing per-source
bucket, no key:

```json
{"contract": {"events": 1, "ingest": 1, "manifest": 1},
 "hub": "0.1.0",
 "limits": {"max_body": 1048576, "max_batch": 500, "max_data": 65536},
 "sensor_kinds": {"ext": ["ext.finding", "ext.clear", "sensor.health"]}}
```

`Client.probe()` reads it, warns on a range mismatch, and falls back to v1 on 404 so old hubs work.
Risk accepted: a LAN host learns the product version. The ingest is LAN or loopback bound and the
version is already public.

### 2.3 Authentication and least privilege

No change to HMAC (`app/signing.py:45-60`), nonce storage, or source allow lists
(`platform_store.py:217-226`). The kind gate is the authority for what a connector may write.

Additions, all small:

- SDK refuses a key file with group or other permission bits (`mode & 0o077`) by default, and names
  the file and the `chmod 600` command. Opt out with `strict_key=False`.
- `permissions` in the manifest is shown before install, and the kit prints "declared, not enforced".
- The connector docs gain one paragraph: run it as its own user, no capabilities, and egress limited
  to the hub. The decoy already shows the pattern (`sensors/honeypot/deploy/`).

Out of scope: hashing sensor keys. It cannot work for HMAC and is documented
(`docs/PLATFORM.md:154-156`).

### 2.4 Event schema

Keep the envelope frozen. Publish the contract instead of changing it:

- `sdk/contract/events.v1.json`: JSON Schema draft 2020-12 for the envelope and the three `ext` kinds.
- `sdk/contract/vectors.v1.json`: golden vectors: signature bytes for fixed key, ts, nonce and body;
  one valid batch; mutants (bad signature, stale ts, reused nonce, wrong kind, oversized `data`).
- Hub keeps code-first validation. A test asserts the schema accepts every fixture the hub accepts and
  rejects each mutant with the same reason string.

No new kinds. `ext.finding` data stays `{code, title, fix}`; `ext.clear` stays `{code}`.

### 2.5 Signed recipes

Recipes are data, not code: scanner check packs today, rule packs later. They are not a way to ship
third-party code.

- `sensors/scanner/checks.lock`: one line per file, `sha256  name  version`.
- `checks.py` gains `verify_checks(path, lock) -> list[str]`, called by the scanner CLI command
  `verify-checks`. It does not change `load_checks` unless asked.
- Signature, later: `checks.lock.sig` with Ed25519 by a publisher key the operator pins. The hub
  already depends on `cryptography`, so verification adds no dependency.
- Default in the Later lane: warn on mismatch, refuse only when `--strict` is set. That keeps every
  current check file working.

### 2.6 Conformance test kit

`python3 -m photophore_sdk conformance --manifest connector.json --offline`

Stdlib only, no hub checkout, no network beyond loopback. Steps, one line each:

1. Load and validate the manifest.
2. Verify every file hash.
3. Run the golden vectors through `photophore_sdk.signing`.
4. Start a local fake ingest on `127.0.0.1:0` that applies the hub's rules: ts window, nonce reuse,
   kind allow list, body and batch caps, per-event rejection messages.
5. Run the declared `entry` once against a scratch config and a loopback target.
6. Assert only declared kinds arrived, the outbox is empty, and nothing was written outside the
   scratch directory.

Exit codes match the repo convention: 0 pass, 1 non-conformance, 2 usage. Repo test
`tests/test_conformance_kit.py` runs the kit on `sdk/examples/arr` (pass) and on four mutants (fail).

### 2.7 Compatibility matrix

`docs/COMPATIBILITY.md`, one table, generated values checked by test:

| Contract | Hub min | Hub max tested | SDK | Python |
|---|---|---|---|---|
| `events.v1`, `ingest.v1`, `manifest.v1` | 0.1.0 | 0.1.0 | 0.2.0 | 3.12, 3.13 |

`tests/test_compat_matrix.py` parses the table and compares it to `sdk/photophore_sdk/contract.py`
and `app/version.py`. A release that forgets the matrix fails CI.

### 2.8 Offline install

- `pip install ./sdk`, or copy `sdk/photophore_sdk/` (stdlib, no dependencies).
- Connector bundle is a directory or zip: `connector.json`, code, `README.md`.
- `python3 -m photophore_sdk verify ./bundle` checks hashes and manifest rules. No fetch, no update.
- Register an `ext` sensor on the Sensors page, store the key, run the connector as its own user.

### 2.9 Upgrade and deprecation

- Connector `version` is semver; the kit refuses a malformed one.
- `requires_hub` is a range; `probe()` warns outside it.
- `deprecated` carries `{since, remove_after, replacement}`. The kit prints a warning; the hub does
  not track out-of-process connectors, so there is nothing to enforce there.
- Hub upgrades keep v1 routes and all kind names. A v0.1 connector runs against every 0.x hub.

## 3. SDK improvements

Six changes, ordered by value per line. Each is a few dozen lines and stdlib only, so one maintainer
can ship them in a month.

1. Per-event results from `send()`.
   Shape: `{"sent": n, "rejected": n, "pending": n, "dropped": n, "results": [{"event_id", "ok",
   "reason"}]}`. The hub already returns per-event `rejected` (`platform_store.py:341-345`); the SDK
   currently keeps only the count (`client.py:171`). Test `tests/test_sdk_results.py`: mixed batch,
   reason text passes through, existing keys unchanged.
2. Outbox cap with an explicit loss count.
   Shape: `Client(..., max_outbox=10_000)`; when full, drop the oldest and report `dropped`. Today the
   outbox is unbounded (`client.py:92-94`), which is a disk fill on a long outage. Test: cap 3,
   enqueue 5, assert 2 dropped and the newest 3 sent (`tests/test_sdk_results.py`).
3. Installable package and version flag.
   New `sdk/pyproject.toml` (`name = "photophore-sdk"`, `version = "0.2.0"`, no dependencies).
   `python3 -m photophore_sdk --version`. Test in `tests/test_packaging.py`: parse the TOML with
   `tomllib`, assert it equals `photophore_sdk.__version__`. Root `pyproject.toml` is unchanged.
4. Manifest module.
   Shape: `manifest.load(path)`, `manifest.validate(m) -> list[str]`,
   `manifest.verify_files(root, m)`; `ManifestError` carries the path and the next command. Test
   `tests/test_sdk_manifest.py`: valid example, bad kind, missing file, hash mismatch, bad range.
5. Conformance CLI.
   Shape: `python3 -m photophore_sdk conformance --manifest ... --offline`, the six steps above.
   Test `tests/test_conformance_kit.py` with the passing example and four mutants.
6. Key hygiene and config loading.
   Shape: `Client.from_config(path)` reads `hub`, `sensor`, `key_file`; the constructor checks key file
   mode and names the fix. Test `tests/test_sdk_keys.py`: `chmod 644` fails with the path in the
   message; `strict_key=False` passes; `from_config` equals the explicit constructor.

Lane mapping: all six ship in the Now lane. None needs a hub route, a schema change or a
built-in module edit.

Not proposed: async client, retries with backoff (the outbox already survives outages), TLS pinning,
schema validation inside the hub for `data` (the hub caps size and control characters already,
`platform_store.py:296-303`).

## 4. Expert domain area: Hearthlight

Working name: **Hearthlight**, the local AI operations security program. Working name only: no
trademark, PyPI or GitHub clearance has been run, and the repo rule requires that check before any
public use.

Hearthlight is not a new product. It is the named capability hub around what Photophore already is:
the smallest verifiable security loop for a network that runs local AI. Five parts.

### 4.1 Reference architecture

```
one hub + one ingest (loopback or one LAN address, SQLite, ledger)
  ├── scanner sensor   (own host, no caps, scope file, signed events)
  ├── host sensor      (own host, sockets, processes, Docker, UFW, agent config hashes)
  ├── decoy sensor     (own address, no egress except the hub, canaries, decoy keys)
  ├── ext connectors   (own user, out-of-process, declared events, conformance kit)
  └── in-hub bridges   (first party: files in, subprocess out, no shell)
```

Invariants: one direction of trust; no plugin code in the hub; every hub egress in the ledger; no
telemetry; local model only when the operator asks for the analyst.

### 4.2 Threat model

Assets: household data, sensor keys, the ledger, the decoy's integrity, operator attention.
Adversaries: internet scanner, opportunistic LLM API abuse, malicious or careless connector, agent
tool poisoning, insider with a browser.

| Threat | ATLAS v2026.11 | OWASP 2026 | Control in Photophore | Evidence artifact |
|---|---|---|---|---|
| Exposed local AI service found by a scanner | AML.T0007 Discover AI Artifacts | LLM02, ASI04 | Scanner checks, auth probe, findings | `ai.exposure` event, finding row |
| Model or tool artifact swapped | AML.T0018, AML.T0109 | LLM04, LLM05, ASI04 | Digest drift, tool list diff | `scan.diff` digest change |
| Connector supply chain | AML.T0010, AML.T0109 | LLM04 | Manifest hash, conformance kit, kind gate | Kit report, sensor rejects |
| Agent config changed after approval | AML.T0081, AML.T0084 | ASI01, ASI03 | Host agent config hash watch | `host.exposure` finding |
| Credentials in agent config read | AML.T0083 | LLM02, ASI03 | Secret names only, never values | host finding |
| Tool call against a decoy | AML.T0053, AML.T0110 | ASI02 | Decoy MCP logging, canaries | `pot.hit`, `pot.session` |
| Prompt-driven exfiltration via a tool | AML.T0024, ASI01 | LLM01, ASI02 | Decoy egress rule, ledger | egress ledger row |
| Forged sensor event | n/a | n/a | HMAC, nonce, source allow list | `record_reject` reason |
| Silent outbound call | n/a | LLM03 excessive agency | `egress.fetch` only | ledger row |
| Operator overload | n/a | n/a | Severity cap, one fix per finding | finding page |

Map to NIST AI RMF functions: Govern is the manifest and ledger, Map is the inventory and drift,
Measure is the benchmark and evidence, Manage is findings and fixes.

### 4.3 Compatibility matrix

`docs/HEARTHLIGHT.md` table, one row per service and version, with a provenance column: "checked live",
"documented API", "test fixture". The seed exists: `sensors/scanner/checks/ai.toml:26-31` already says
llama-swap v257 and Open WebUI 0.13.3 were checked live and the others were not. Fields per row:
service, version, check name, evidence fields, finding codes, fixture sha256.

Services covered by `checks/ai.toml`: llama-swap, Open WebUI, Ollama, ComfyUI, LM Studio, KoboldCpp,
LocalAI, text-generation-webui, llama.cpp server, vLLM, MCP HTTP, generic OpenAI-compatible.

### 4.4 Benchmark

Hearthlight Bench, a scenario pack under `bench/scenarios/`, run by `scripts/bench.py` on a 1-core,
512 MB LXC with no network:

- six seeded exposures (the `scripts/smoke.py` set) found, with zero false criticals;
- MCP rug pull: tool list changes after approval, must raise one medium and no high;
- decoy efficacy: tool call and decoy key each produce exactly one event;
- connector supply chain: a tampered bundle fails verification and sends nothing;
- cost: idle RSS, run time, ledger completeness (outbound calls with no ledger row must be 0).

Metrics are numbers with dates, not adjectives. The 41 MB idle figure (`README.md:28`) is the first
entry.

### 4.5 Evidence library

`docs/evidence/` with an index and hash-checked records: SEF records from ExploitGraph, kit reports,
ledger extracts, fixture hashes, and per-release benchmark results. Each record carries the engine and
version, what was not tested, and a reproduction command. This is the artifact a buyer or a reviewer
reads.

### 4.6 Why rivals cannot copy it quickly

- The moat is measured evidence per version, not prose. A competitor can copy a page in a day; it
  cannot copy a fixture corpus and its provenance without running the same loop for months.
- Cloud AI security vendors cannot offer "no telemetry, household hardware, ledger of every call"
  without changing their architecture and business model.
- SIEM stacks assume agents, a log lake and a server room; Photophore's unit is one box under a desk
  (`docs/WHY.md`). Copying the contract into a SIEM does not produce the deployment story.
- A published contract plus a conformance kit creates a connector network effect: the first tool with
  a kit and vectors becomes the reference others test against.
- The two first-party bridges make files the interface. Others can consume the files, but the
  observed-inventory schema and its determinism rule (`docs/integrations/repograph.md:31-37`) belong
  here.

What is copyable, stated plainly: the event kinds, the HMAC scheme, the manifest fields, the page
copy. None of it is defensible alone. The defensible parts are the evidence, the fixtures, the
conformance kit's adoption, and the trust posture.

## 5. Three lanes

Dates assume one maintainer, part time. Every lane keeps `pytest -q` green and `scripts/smoke.py`
passing. No lane changes `SENSOR_KINDS`, `KINDS_BY_SENSOR`, `INTEGRATION_EVENT_KINDS`, any settings
key, the `send` CLI output, or either built-in module.

### Now, 0 to 30 days (by 2027-01-11): the contract exists and is testable offline

User-visible outcome: a third party can download the SDK, write a connector, run one command offline,
and know it will be accepted. The Integrations page shows what each built-in speaks (`api`,
`execution`). Nothing else on the page changes.

Files, new:

- `app/version.py` (6 lines, `VERSION = "0.1.0"`).
- `app/integrations/manifest.py` (`describe(name)` for the two built-ins).
- `sdk/pyproject.toml`.
- `sdk/photophore_sdk/contract.py` (the three contract integers, allowed `ext` events, limits).
- `sdk/photophore_sdk/manifest.py`.
- `sdk/photophore_sdk/conformance.py`.
- `sdk/contract/vectors.v1.json` (signature and reject vectors; the schema stays for Next).
- `sdk/examples/arr/connector.json`.
- `tests/test_version.py`, `tests/test_sdk_manifest.py`, `tests/test_sdk_results.py`,
  `tests/test_sdk_keys.py`, `tests/test_conformance_kit.py`, `tests/test_integration_manifest.py`.

Files, edited:

- `sdk/photophore_sdk/__main__.py`: add `verify`, `conformance`, `--version`. `send` untouched.
- `sdk/photophore_sdk/__init__.py`: bump to 0.2.0, export `manifest` and `contract`.
- `app/routers/integrations.py`: add `manifest=integ_manifest.describe(name)` to each card.
- `templates/integrations.html`: two chips per card. No other change.
- `sdk/README.md`, `docs/SDK.md:66-68` (the manifest is no longer "planned"),
  `docs/integrations/index.md` (one row for third-party connectors), `docs/PLATFORM.md:147-148`
  (the kind list is stale and omits `host.*` and `ext.*`), `CHANGELOG.md`.

Tests:

- `describe("repograph")` and `describe("exploitgraph")` return valid manifests; `status()` and
  `sync()` behave as before (reuse `tests/test_integrations.py` fixtures).
- Kit passes `sdk/examples/arr`; four mutants fail with the expected reason.
- Golden vectors equal `app/signing.sign` output.
- `python3 -m photophore_sdk send ...` prints the same keys as today.
- `tests/test_integration_modularity.py` passes without edits; registry still exactly two.

Backward-compatibility checks (explicit):

1. `python3 -m pytest -q` with no test file edited except new ones.
2. `python3 scripts/smoke.py` passes 6 of 6.
3. `tests/test_sdk.py`, `tests/test_integrations.py`, `tests/test_platform_pages.py` pass unchanged.
4. `git diff --stat` touches neither `app/integrations/repograph.py` nor `exploitgraph.py`.
5. Event kinds, settings keys, `FILES` map and `SENSOR_KINDS` unchanged (a test greps for the
   constants).

Risk: the manifest becomes a spec project. Mitigation: one page of docs, a small JSON Schema subset, no
`$ref`. Kill criterion: if validation needs more than about 150 lines or the kit needs a dependency
outside the standard library, ship the manifest and docs only and stop.

### Next, 30 to 60 days (by 2027-02-10): negotiation and recipe integrity

User-visible outcome: a connector warns "hub 0.1.0 is outside my tested range" instead of failing at
runtime, and the scanner can prove its check file was not edited.

Files:

- `app/ingest.py`: add `GET /ingest/v1/hello`, same rate bucket, no key.
- `sdk/photophore_sdk/client.py`: `probe()`, used by the kit and by `Client.send()` once per process.
- `sdk/contract/events.v1.json` plus a schema test.
- `docs/COMPATIBILITY.md`; `tests/test_compat_matrix.py`; `tests/test_ingest_hello.py`.
- `sensors/scanner/checks.lock`; `checks.py`: `verify_checks()`; scanner CLI `verify-checks`;
  `tests/test_checks_lock.py`.
- `exploitgraph.py`: pass `env=` (PATH and HOME only) and `cwd=` to the fixed subprocess. The test
  runner accepts `**kw` (`tests/test_integrations.py:196`), so this is safe.
- Deprecation fields in manifest validation and one policy paragraph in `docs/COMPATIBILITY.md`.

Risk: `/hello` becomes a fingerprint for the ingest port. Mitigation: no secrets, existing source
rate limit, and a note in `docs/PLATFORM.md`. Kill criterion: if it cannot be added without changing
`POST /ingest/v1/events` or an existing ingest test, drop it and keep only manifest range checks.

Recipe risk: a lock file breaks local check edits. Mitigation: warn by default, refuse only with
`--strict`. Kill criterion: if check loading changes shape in a way `scripts/smoke.py` notices, revert
to warn-only output and keep the lock file as documentation.

### Later, 60 to 90 days (by 2027-03-12): Hearthlight bench and evidence

User-visible outcome: one page of numbers a buyer can check: what is caught, what it costs, what was
not tested.

Files:

- `bench/scenarios/*.json`, `scripts/bench.py`, `tests/test_bench.py` (dry run, no network).
- `docs/HEARTHLIGHT.md` (architecture, threat model table, compatibility matrix, benchmark, evidence
  index) and `docs/evidence/INDEX.md` with the first records.
- Optional `checks.lock.sig` verification in the scanner CLI (`cryptography` is already a hub
  dependency; the scanner is stdlib plus nmap, so signature checking goes in the kit or the hub, not
  the sensor, unless a pure-Python verifier is acceptable).
- `docs/WHY.md`: one paragraph on what Hearthlight measures.

Risk: benchmark scope creep into a second product. Mitigation: five scenarios, one box, no new
runtime. Kill criterion: if a run cannot finish in 10 minutes on a 1-core, 512 MB LXC with no
network, cut to three scenarios and a checklist.

## 6. Research-backed differentiators

Use these where a claim needs a source. Keep the list short in public copy.

- The event and kind gate answers a real, named class: connector and tool supply chain
  (OWASP LLM04 2026; ATLAS AML.T0010, AML.T0109, AML.T0110). Photophore's answer is small and
  testable: declared events, file hashes, kind gate, revocation.
- The decoy and tool-call logging answer agent tool misuse and goal hijack (OWASP ASI01, ASI02;
  ATLAS AML.T0053). The evidence is a `pot.hit` with the tool name, not a heuristic.
- Agent config hash watch and MCP tool-list diff answer configuration discovery and change
  (ATLAS AML.T0081, AML.T0084; OWASP ASI03). This is already built (ROADMAP v0.3 items marked done).
- The egress ledger answers unbounded consumption and silent agency (OWASP LLM06 and LLM03 2026; CISA "AI Data
  Security", 2025-05-22) in a way a cloud service cannot: the ledger is local and complete.
- NIST AI RMF 1.0 gives the program its shape: Govern (manifest, ledger), Map (inventory, drift),
  Measure (bench), Manage (findings). The 2026 draft Superintelligence RMF is a draft and is not
  cited as a requirement.
- The OWASP ML Top 10 is a draft lab project; do not build a claim on it. Cite the LLM and Agentic
  2026 lists, and ATLAS for technique IDs.

## 7. Non-goals and open questions

Non-goals, per the operator: no hub-side third-party code, no connector marketplace service, no cloud
telemetry, no new event bus, no SIEM features, no packet capture, no agent runtime, no new language.
In-hub integrations stay first party and few.

Open questions for the operator:

1. Does `docs/PLATFORM.md` keep the event contract, or does `sdk/contract/` become the single source
   with the doc linking to it? Recommendation: the doc keeps the prose, the schema is generated from
   constants and tested against the doc example.
2. Is an Ed25519 publisher signature worth the key management in the first 90 days, or is a hash lock
   enough until a second connector author exists? Recommendation: hash lock now, signature later.
3. Name clearance for Hearthlight before any public page.
4. Does the SDK get its own version line (0.2.0) or track the hub (0.1.0)? Recommendation: own line,
   `requires_hub` range, because connectors will outlive hub minors.
