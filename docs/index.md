# Photophore

**Safe local operations.**

<img class="hero" src="brand/hero.svg" alt="Photophore: a dark field of sonar rings with one point of light">

Photophore is a self-hosted platform for networks that run local AI. It finds
what is exposed, records who touches the decoys, and shows what changed since
yesterday. One instance per household or team, on hardware you control.

<div class="hero-links" markdown>
[Quickstart](QUICKSTART.md){ .md-button .md-button--primary }
[Deployment](DEPLOYMENT.md){ .md-button }
[Design](DESIGN.md){ .md-button }
</div>

<div class="ph-license" markdown>
Free and open source under Apache-2.0. The project home is
[photophore.dev](https://photophore.dev/).
</div>

## Status

The current release is 0.2.0 (2026-12-12), the first production hardening.
The v0.1 scope is exposure truth: findings, AI service checks, host checks
and decoy tool-call logging. No deployment target is called production yet.
The suite is 1011 tests (2026-12-13). Since the 0.2.0 tag, `main` adds a
read-only MCP server ([MCP.md](MCP.md)), SARIF export ([SARIF.md](SARIF.md))
and the ExploitGraph match trace.

See the [roadmap](ROADMAP.md) for the phases, the
[blueprint](BLUEPRINT.md) for the v0.1 status on 2026-12-12, and the
[documentation index](INDEX.md) for every guide.

Nothing leaves the machine unless you can see it in a ledger. No analytics, no
telemetry, no remote fonts.
