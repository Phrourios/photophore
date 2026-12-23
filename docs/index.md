---
title: Photophore documentation
hide:
  - navigation
  - toc
---

<div class="ph-home" markdown>

<div class="ph-hero" markdown>
<div markdown>

# Who else can use your local AI?

<p class="ph-lede">Many model servers ship with no login. Photophore finds the ones on your network that answer anyone, shows you the fix, and tells you when something changes. It runs on hardware you own, and it is free.</p>

```sh
curl -fsSLO https://photophore.dev/check.py && python3 check.py
```

[Install Photophore](QUICKSTART.md){ .md-button .md-button--primary }
[Quick check](CHECK.md){ .md-button }

</div>

<img class="ph-terminal" src="brand/check.svg" width="960" height="506" alt="The quick check in a terminal. It finds an Ollama server that answers without a login and gives the fix.">

</div>

<div class="grid cards ph-four" markdown>

-   :material-radar:{ .lg .middle } **Check your network**

    ---

    One Python file, nothing to install. See what is open in about a minute.

    [Quick check](CHECK.md)

-   :material-rocket-launch-outline:{ .lg .middle } **Install Photophore**

    ---

    Set up the hub and your first scan on one Linux machine in 15 minutes.

    [Quickstart](QUICKSTART.md)

-   :material-lock-outline:{ .lg .middle } **Close what is open**

    ---

    The exact setting for Ollama, Open WebUI, ComfyUI, vLLM and more.

    [Secure your self-hosted AI](SECURE-AI.md)

-   :material-monitor-dashboard:{ .lg .middle } **See the console**

    ---

    Every page on a fictional network, and one command to open it yourself.

    [Take the tour](GALLERY.md)

</div>

## What you can do with it

![The Photophore overview on a fictional network](brand/screenshots/overview.webp)

<div class="grid cards" markdown>

-   **Find open services**

    ---

    Scan for model servers, chat interfaces and MCP servers, and see which ones ask for a login.

    [Scanner](sensors/scanner.md) · [Web exposure checks](CHECKS-WEB.md)

-   **Know what changed**

    ---

    Get told about a new host, a new port, a changed model or a new MCP tool.

    [Learning period](LEARNING.md) · [Alert channels](ALERTS.md)

-   **See who used a model**

    ---

    Match each model load to the process, container or address that asked for it.

    [AI activity](sensors/ai-activity.md) · [Agent defense](AGENT-SWARM.md)

-   **Set a trap**

    ---

    Run a decoy model server. Nobody has a reason to call it, so each call deserves a look.

    [Honeypot](sensors/honeypot.md)

-   **Work the problem**

    ---

    Keep notes, evidence and a timeline together, then export them.

    [Cases](CASES.md) · [SARIF export](SARIF.md)

-   **Ask your own agent**

    ---

    Let a local assistant read findings over MCP. You choose how much it can see.

    [MCP server](MCP.md)

</div>

## Build on it

Start with one sensor on one machine and add the next when you need it. Each part works without the others.

| Connect | How |
|---|---|
| Your own sensor | The [SDK](SDK.md) signs and sends events from a Python script |
| An AI assistant | A read-only [MCP server](MCP.md) with profiles that limit what it sees |
| Other security tools | [SARIF](SARIF.md), Timesketch exports, [Wazuh](sensors/wazuh.md), [Prometheus](sensors/prometheus.md) and [Strix](integrations/strix.md) |
| Advisories and code | [ExploitGraph](integrations/exploitgraph.md) and [PhrourRepograph](integrations/repograph.md) |

## How it fits together

![One hub takes signed events from its sensors](brand/architecture.svg){ .diagram }

One hub holds the console and the database. Sensors run beside the machines you want to watch and send signed events one way. You can run it all on one device, or add sensors as your network grows. [Choose a deployment](DEPLOYMENT-MODELS.md).

## Where the project stands

Photophore `0.4.0` came out on 2026-12-23. It is pre-1.0, and we publish what is unfinished:

| | |
|---|---|
| **Tested** | `0.4.0rc1` ran for 7 days and found all 6 planted exposures each day. The final build has later changes and has not had that test |
| **Alert volume** | 3.2 alerts per day on a real network, measured after 3 days of learning. The goal is 1 or fewer |
| **Signed releases** | GitHub Actions builds the image from the public tag and signs it. [Verify it yourself](VERIFY.md) |
| **External review** | No independent security review yet. Version 1.0 waits for one |

[Production readiness](PRODUCTION-READINESS.md) has the evidence for each item.

</div>
