# Critique triage, 2026-12-15

The operator's critical review of Photophore (2026-12-15) read public `master`
and tag `v0.3.0`. This note maps every point to its real state on the session
branches after the work of 2026-12-15, with proof in the repository.

Status values: done (in code or docs, with proof), in flight (a branch or a
run exists, not merged or not finished), open (not built).

Sources for the in-flight lines that are not in this checkout: the session
brief and the operator decisions of 2026-12-15. PR numbers come from the
brief.

## Verdict and scope

| Point | Status | Proof | Next step |
|---|---|---|---|
| Keep hub and push-only sensors (HMAC, nonce, allow lists, outboxes) | done | `docs/DESIGN.md`; `sensors/*/signing.py`; `tests/test_ingest.py` | No change |
| Keep MCP `tools/list` drift without `tools/call` | done | `sensors/scanner/photophore_scanner/checks.py`; `docs/MCP.md` | No change |
| Decoy never executes | done | `sensors/honeypot/README.md`; `tests/test_honeypot.py` | No change |
| Evidence model with `not_checked` | done | `app/tools.py` `_result(..., not_checked=...)`; `tests/test_mcp_tools.py` | No change |
| Three-tool split (observed, declared, assessed) | done | `docs/ROADMAP.md` "Graph extensions"; `app/integrations/` | Carry into repo review flow, see `research/2026-12-15-repo-review-flow.md` |
| Do not become a full SIEM, EDR, packet platform, AI firewall or cloud service | done | `docs/ROADMAP.md` "Not doing"; `docs/VISION.md` (added 2026-12-15) | No change |

## 3.1 Production gates

| Point | Status | Proof | Next step |
|---|---|---|---|
| Numbered migrations with `user_version` | done (PR #50) | `app/schema.py`; `app/migrations/0001_baseline.sql` to `0005_alert_deliveries.sql`; `tests/test_schema_migrations.py` (15 tests) | Add a third fixture when v0.4.0 ships |
| Upgrade tests from every release (0.2.x to 0.3.x) | open | `tests/test_schema_migrations.py` covers 0.3.0 only (`tests/fixtures/schema-v0.3.0.sql`, and the tag test at line 271) | Add a 0.2.0 fixture and upgrade test; ticket in `docs/design/vuln-feeds.md` is unrelated, track under Phase 0 in `docs/PRODUCTION-READINESS.md` |
| TOTP | in flight | Branch `feat/admin-auth` (pp-auth); not in this tree | Merge after review, then add the gate evidence |
| TLS as the normal remote-sensor path | open | TLS is built (`app/tls.py`, `scripts/photophore_ca.py`), off by default in the installers; docs and installer output now say plain HTTP is same-host only (`docs/DEPLOY.md`, `scripts/install.sh`, `scripts/install-appliance.sh`) | Decision 2026-12-15: make TLS the default for remote sensors before v0.4.0 |
| Backup and restore test in CI | done | `tests/test_backup.py` (2 tests), `tests/test_backup_enc.py` (11 tests), run by `ci.yml`; `scripts/restore.py` | Add a scheduled restore drill log from the appliance |
| 7-day soak with RAM, disk, detections, false positives | in flight | Soak hub CT 116, day 1 of 7 on a frozen build; `docs/PRODUCTION-READINESS.md` still records the gate as open | Finish the 7 days, publish numbers under 4.4, then rerun on v0.4.0-rc1 (decision 2026-12-15) |
| ruff and mypy | done (PR #50) | `.github/workflows/ci.yml` `lint` job; `ruff.toml`; `pyproject.toml` `[tool.mypy]` | Add modules to the mypy list as they pass |
| External review before 1.0 | open | Not booked; decision 2026-12-15: book after v0.4 soaks clean | Book, scope and report in `research/` |

## 3.2 Security architecture

| Point | Status | Proof | Next step |
|---|---|---|---|
| A: TLS default for remote ingest | open | See 3.1; decision 2026-12-15 (feature freeze and gate) | Implement in the installers |
| A: certificate provisioning at install | open | `scripts/photophore_ca.py` exists; no installer step calls it | Add `init` and `issue` to `scripts/install-appliance.sh` with SAN prompts |
| A: certificate expiry monitoring | done (2026-12-15) | `app/certcheck.py`; `tests/test_certcheck.py`; raises `hub.tls` finding for expired or expiring cert and missing or expiring CA | Add a UI surface for the finding (findings page already lists it) |
| A: later mTLS or asymmetric sensor identity | open | `docs/SECURITY.md` "Transport encryption" lists it as not covered; `docs/ROADMAP.md` Phase 2 and Phase 5 | Keep in Phase 2 and 5 |
| B: audit chain signed checkpoints with a key the hub does not hold | open | `docs/SECURITY.md` "Audit log" "Not done yet"; `scripts/audit_verify.py` verifies the chain only | Add checkpoint signing and verification in the UI |
| B: export to an independent place | open | None in `app/audit.py` or `scripts/` | Syslog or append-only file export |
| B: verification in the UI | open | `/audit` page shows "chain intact" or "chain broken at row N" (`tests/test_audit.py`) | Add signature check once checkpoints exist |
| C: MCP least privilege: profiles, findings without raw events, tool categories | done (PR #55) | `app/mcp_profiles.py`; `docs/MCP.md`; `tests/test_mcp_profiles.py` (10 tests) | No change |
| C: restricted export | open | Profiles withhold rows and pseudonymize addresses (`app/mcp_profiles.py`); no separate export tool exists | Add profile limits when an export tool is added |
| C: documented low-privilege Unix account | done (2026-12-15) | `docs/MCP.md` section "Low-privilege account"; built on the dogfood hub, documented generically | No change |
| C: audit `_redact` recursive (4.1) | done (2026-12-15) | `app/audit.py` `_redact`; `tests/test_audit.py::test_redact_masks_secrets_at_any_depth` | No change |

## 3.3 Agent execution telemetry

| Point | Status | Proof | Next step |
|---|---|---|---|
| Agent id, parent, session, tool server, tool name, schema hash, call id, authorization, execution result, model id, process and network identity | open | Design in `docs/design/ai-integrity.md` (Phase 1, 2026-12-15) | Build Phase 1 after Phase 0 closes |
| Prefer OTel GenAI spans and OCSF | open | Decision 2026-12-15: internal schema, export OCSF and OTel GenAI (`docs/design/ai-integrity.md`) | Export in Phase 1 |
| Existing partial: agent config hashes, model list and digest read | done | `sensors/host/photophore_host/agentcfg.py`; `sensors/scanner/photophore_scanner/state.py:179` (`model-digest-changed`) | Extend per design |

## 3.4 Model integrity and provenance

| Point | Status | Proof | Next step |
|---|---|---|---|
| Model inventory with family, revision, format, size, digest, source, path, download time, tokenizer, adapters, quant, licence | open | Design in `docs/design/ai-integrity.md` (Phase 2); scanner reads names and digests only | Build Phase 2 |
| Detect changed file, replaced file under same name, template change, config change, unapproved adapter, approved vs deployed digest | open | Only digest change is detected today: `sensors/scanner/photophore_scanner/state.py:179` | Build Phase 2 |
| OpenSSF Model Signing / Sigstore verification and CycloneDX ML-BOM export | open | Design in `docs/design/ai-integrity.md` | Build in Phase 2 |
| Static checks (Fickling, YARA-X, parser checks, sandbox) and quantization comparison | open | Design in `docs/design/ai-integrity.md` | Build in Phase 2 |
| Integrity, provenance and behavioral safety are separate properties | done | Stated in `docs/design/ai-integrity.md`; `docs/ROADMAP.md` Phase 2 | Keep wording in findings and UI |

## 3.5 Findings dimensions

| Point | Status | Proof | Next step |
|---|---|---|---|
| Findings carry severity, confidence and coverage | done (2026-12-15) | `app/findings.py` `CONFIDENCE`, `COVERAGE`, `dimensions`; `list_findings` and MCP `_finding` attach both; `tests/test_certcheck.py` | Show both columns on the findings page |
| Correlated multi-signal events outrank single changes | open | Sort now ranks severity, then confidence, then kind (`app/findings.py` `list_findings`) | Add a correlation rule in Phase 3 with a measured false-positive rate |

## 4.1 to 4.4 and 5 to 7

| Point | Status | Proof | Next step |
|---|---|---|---|
| 4.1 recursive `_redact` | done (2026-12-15) | `app/audit.py`; `tests/test_audit.py` | No change |
| 4.2 IPv6 HTTP and HTTPS probes | open | `sensors/scanner/README.md` "IPv6 addresses are connect-scanned, but the HTTP and HTTPS probes use IPv4-style URLs" | URL bracket fix in scanner |
| 4.2 explicit UDP coverage status | open | Scanner has no UDP probe (`sensors/scanner/photophore_scanner/`) | Add a coverage block per run |
| 4.2 unreachable vs unobserved | open | Scanner notes host-up rule in README | Add per-host coverage record |
| 4.2 visible warning when an optional engine is missing | open | No warning in `sensors/scanner/` | Add `not_checked` entry in `sensor.health` |
| 4.3 cosign-signed image and artifacts, verify at install | open | `deploy/docker/README.md:181` "not cosign-signed yet"; `docs/RELEASE.md:97` manual step | Sign in the release workflow |
| 4.3 reproducible build check and revocation process | open | None in `scripts/` or `docs/RELEASE.md` | Add in Phase 0 |
| 4.3 SECURITY.md supported versions | done (2026-12-15) | `SECURITY.md` table: 0.3.x yes, 0.2.x security fixes only until 2027-03-31 (proposed) | Operator confirms or moves the date |
| 4.4 publish real numbers tied to a release | open | No soak log in the repository; `docs/PRODUCTION-READINESS.md` gate open | Publish after the 7-day soak |
| 5 Roadmap order: Phase 0 to Phase 5 | done (2026-12-15) | `docs/ROADMAP.md` "Phase order, 2026-12-15" | Work in that order |
| 5 No rushed multi-tenant MSP | done (2026-12-15) | Decision 10: one site per instance through 2027 H1; `docs/VISION.md`, `docs/ROADMAP.md` | Revisit after 1.0 |
| 7 Product identity question and five-part answer | done (2026-12-15) | `docs/VISION.md` | No change |

## Counts

- Done: 21
- In flight: 2 (TOTP, 7-day soak)
- Open: 24 (some with a design note added today)
- Total rows: 47

A point counted done has its proof in this tree. A design note does not close
an open build item.
