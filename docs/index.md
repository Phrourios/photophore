# Photophore

**Safe local operations.**

<img class="hero" src="brand/hero.svg" alt="Photophore: a dark field of sonar rings with one point of light">

Photophore is the local hub for networks that run local AI. It finds
exposed AI services, records who touches the decoys, and shows what changed
since the last scan. It is lightweight security on every layer, with
SIEM-grade functions for local AI: findings, events, cases, alerts, live
feed, audit and evidence exports. It is never a pentest platform.

One hub per site, on hardware you control. Apache-2.0, no telemetry, no
remote fonts, no hosted control plane.

<div class="hero-links" markdown>
[Quickstart](QUICKSTART.md){ .md-button .md-button--primary }
[Deployment models](DEPLOYMENT-MODELS.md){ .md-button }
[Hardware and sizing](HARDWARE.md){ .md-button }
</div>

## Start from your role

| Role or tier | Start here | What you run |
|---|---|---|
| Home or small user (basic) | [Quickstart](QUICKSTART.md) and [Deployment models](DEPLOYMENT-MODELS.md#basic) | Hub, ingest app and host sensor on one device, or a hub on the LAN |
| Team with developers and security staff (intermediate) | [Fleet](FLEET.md), [Alert channels](ALERTS.md) and [Integrations](integrations/index.md) | Hub, code nodes with PhrourRepograph, ExploitGraph, alert channels |
| Internal SOC (advanced) | [Deployment models](DEPLOYMENT-MODELS.md#advanced-soc), [Cases](CASES.md) and [MCP server](MCP.md) | Scanner and honeypot sensors, fleet nodes, cases, MCP profiles, Strix import |
| Developer with a code machine | [PhrourRepograph integration](integrations/repograph.md) and [Fleet code node](FLEET.md#code-node-step-2) | PhrourRepograph code node. Source code stays on the machine |
| Security analyst | [ExploitGraph integration](integrations/exploitgraph.md) and [Cases](CASES.md) | ExploitGraph review node and the Photophore console |

## Status

- **Released:** v0.3.0 (2026-12-14). Fleet step 1, the standalone stack,
  `scripts/migrate.py` and ExploitGraph 0.3.0 in the image.
- **Release candidate:** v0.4.0rc1 (2026-12-15) is tagged and on the
  7-day soak. It includes the Phase A features (live feed, cases, MCP
  profiles, alert channels, web exposure checks, Strix import, fleet code
  nodes), learning mode, hypervisors, TOTP, recovery codes and scoped API
  tokens. The public release remains v0.3.0.
- **Running:** a 7-day soak test of v0.4.0rc1 that started 2026-12-16.
- **Maturity stage (2026-12-16):** Phase 0 engineering gates are closed:
  TLS default for installers and remote ingest, 0.2.x and 0.3.0 upgrade
  and restore tests, hermetic CI, and signed-release tooling. Remaining:
  the 7-day soak, the external security review, release-time signing and
  an LXC restore drill record. See
  [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md) and the gate order in
  [ROADMAP.md](ROADMAP.md#maturity-stage-2026-12-16).
- **Code-signing:** Microsoft is validating our organization identity for
  Azure Artifact Signing (2026-12-16). Apple Developer Program enrolment is
  next. Windows and macOS agents will ship signed only.
- **Local AI origin (design, 2026-12-16):** a design note for tracking the
  source of local model API calls, model loads and model swaps, with scale,
  privacy and confidence rules. Design only until the gates close. See
  [Local AI activity origin](design/local-ai-activity.md).
- **Planned after the gates:** optional local encryption (design note
  `research/2026-12-15-local-encryption.md` in the repository), passkeys,
  and later-phase roadmap work.

Nothing is called production yet. See [Roadmap](ROADMAP.md) for phases,
targets and the exit criteria, and
[Production readiness](PRODUCTION-READINESS.md) for the gate evidence.

## What it is for

Home labs with local AI, local image and video generation teams, game
studios, open-source maintainers, organizations that host applications,
teams that handle sensitive data, and MSPs. Full list and limits in
[Deployment models](DEPLOYMENT-MODELS.md#who-it-is-for).

## Deployment in one line

A full stack on one device, or the recommended hub on the LAN with nodes
that feed it. PhrourRepograph and ExploitGraph run on the machines that do
the coding. Photophore never needs to be on a code machine. See
[Deployment models](DEPLOYMENT-MODELS.md).

<div class="ph-license" markdown>
Free and open source under Apache-2.0. The project home is
[photophore.dev](https://photophore.dev/). Design rules for the brand are in
[Brand](brand/BRAND.md).
</div>
