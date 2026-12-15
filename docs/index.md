# Photophore

**Safe local operations.**

<img class="hero" src="brand/hero.svg" alt="Photophore: a dark field of sonar rings with one point of light">

Photophore is a self-hosted platform for networks that run local AI. It finds
what is exposed, records who touches the decoys, and shows what changed since
yesterday. One instance per household or team, on hardware you control.

<div class="hero-links" markdown>
[Quickstart](QUICKSTART.md){ .md-button .md-button--primary }
[Vision](VISION.md){ .md-button }
[Deployment](DEPLOYMENT.md){ .md-button }
[Design](DESIGN.md){ .md-button }
</div>

<div class="ph-license" markdown>
Free and open source under Apache-2.0. The project home is
[photophore.dev](https://photophore.dev/).
</div>

## Status

The current release is 0.3.0 (2026-12-14): fleet step 1 (node identity,
join tokens and the Fleet page), the standalone stack, `scripts/migrate.py`
and ExploitGraph 0.3.0 inside the image. No deployment target is called
production yet. The suite collects 1308 tests (2026-12-15). Since the 0.3.0 tag,
`master` adds fleet step 2 (code nodes, [FLEET.md](FLEET.md)), which is
unreleased.

See the [vision](VISION.md) for the product direction set on 2026-12-15,
the [roadmap](ROADMAP.md) for the phases and the dated decisions, the
[blueprint](BLUEPRINT.md) for the v0.1 status on 2026-12-12, and the
[documentation index](INDEX.md) for every guide.

Nothing leaves the machine unless you can see it in a ledger. No analytics, no
telemetry, no remote fonts.
