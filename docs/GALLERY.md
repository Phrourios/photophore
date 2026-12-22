# Console gallery

These images show the 0.4 release candidate on a fictional network. The
published `0.3.0` image has fewer pages. The network, hosts and accounts are
invented. The vLLM advisories are real and were read from OSV on 2026-12-22.

Open the same network on your own machine:

```sh
.venv/bin/python scripts/demo.py
```

The demo scans nothing. It keeps its data in a temporary directory and deletes
it when you stop it.

## Overview

What is open, which AI service needs no login, and how the last 14 days compare.

![Photophore Overview page](brand/screenshots/overview.webp)

## Findings

One row per problem, with the fix under the title. It closes when a sensor sees that the problem is gone.

![Photophore Findings page](brand/screenshots/findings.webp)

## One finding

What to do, the advisories one update covers, the evidence events, linked cases and history.

![Photophore One finding page](brand/screenshots/finding.webp)

## AI activity

Model loads with their cause, and who called each model. Metadata only.

![Photophore AI activity page](brand/screenshots/ai-activity.webp)

## Cases

Notes, linked findings, indicators and one timeline.

![Photophore Cases page](brand/screenshots/case.webp)

## Alerts

Changes from the learned baseline, and events that are never normal.

![Photophore Alerts page](brand/screenshots/alerts.webp)

## Live stream

Events, findings and alerts as they land.

![Photophore Live stream page](brand/screenshots/live.webp)

## Fleet

Sensors, code nodes and integrations with their state.

![Photophore Fleet page](brand/screenshots/fleet.webp)

## On a phone

![The overview on a phone](brand/screenshots/overview-phone.webp){ width="320" }
![One finding on a phone](brand/screenshots/finding-phone.webp){ width="320" }

`scripts/build_screenshots.py` rebuilds every image from the demo.
