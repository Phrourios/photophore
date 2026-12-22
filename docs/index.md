# Photophore

**Security monitoring for self-hosted AI.**

<img class="hero" src="brand/hero.svg" alt="Photophore: a dark field of sonar rings with one point of light">

Photophore finds AI services that answer without a login, records what
changes on your network, and keeps the evidence on hardware you own.

One hub per site: findings, cases, alerts, a live feed and an audit log.
Apache-2.0, no telemetry, no remote fonts, no hosted control plane. It
observes and alerts. It does not exploit targets.

<div class="hero-links" markdown>
[Quickstart](QUICKSTART.md){ .md-button .md-button--primary }
[Deployment models](DEPLOYMENT-MODELS.md){ .md-button }
[Hardware and sizing](HARDWARE.md){ .md-button }
</div>

![The Photophore overview on a fictional network](brand/screenshots/overview.webp)

See every page in the [gallery](GALLERY.md).

## Start from your role

| Role or tier | Start here | What you run |
|---|---|---|
| Home or small user (basic) | [Quickstart](QUICKSTART.md) and [Deployment models](DEPLOYMENT-MODELS.md#basic) | Hub, ingest app and host sensor on one device, or a hub on the LAN |
| Team with developers and security staff (intermediate) | [Fleet](FLEET.md), [Alert channels](ALERTS.md) and [Integrations](integrations/index.md) | Hub, code nodes with PhrourRepograph, ExploitGraph, alert channels |
| Internal SOC (advanced) | [Deployment models](DEPLOYMENT-MODELS.md#advanced-soc), [Cases](CASES.md) and [MCP server](MCP.md) | Scanner and honeypot sensors, fleet nodes, cases, MCP profiles, Strix import |
| Developer with a code machine | [PhrourRepograph integration](integrations/repograph.md) and [Fleet code node](FLEET.md#code-node-step-2) | PhrourRepograph code node. Source code stays on the machine |
| Security analyst | [ExploitGraph integration](integrations/exploitgraph.md) and [Cases](CASES.md) | ExploitGraph review node and the Photophore console |

## Status

Photophore is pre-1.0 and is not called production ready yet.

| | |
|---|---|
| **Released** | `0.3.0` (2026-12-14). The published Docker image is this version |
| **Release candidate** | `0.4.0rc2` (2026-12-22). It adds cases, alert channels, a live feed, learning mode, two-factor sign-in, scoped API tokens, hypervisor checks and the AI activity sensor for llama-swap |
| **Tested** | `0.4.0rc1` passed a 7-day soak (2026-12-16 to 2026-12-22). `0.4.0rc2` has not been soaked |
| **Open before 0.4.0** | The alert-rate gate: 1 or fewer alerts per day that are not never-normal, measured on a real network. The last replay gave 3.2, after 3 days of learning |
| **Open before 1.0** | An independent external security review. None has been done yet |

[Production readiness](PRODUCTION-READINESS.md) lists every gate with its
evidence, including release signing and the restore drill. The
[roadmap](ROADMAP.md) has the order of work.

## What it is for

Home labs that run local AI, small teams that share self-hosted models, and
teams that keep sensitive data on their own hardware. Limits are in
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
