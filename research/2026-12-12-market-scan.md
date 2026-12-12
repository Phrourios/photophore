# Photophore market note, 2026-12-12

Read-only research. No repository files were changed. All web sources were accessed on 2026-12-12 unless a different date is given.

Labels used throughout:

- **FACT**: stated by a primary source (vendor page, GitHub API, paper, licence file) and readable at the citation.
- **ESTIMATE**: my inference from facts, marked where it matters.
- **OPINION**: my judgement as analyst.
- **STALE / BLOCKED**: source old, blocked, or not re-verified in this pass.

## 1. What Photophore claims today (FACT, from the repository)

- Self-hosted defence for networks that run local AI: scanner, host sensor, decoy, console, local inbox, optional webhook. Apache-2.0. No telemetry, no third-party CDN or font (`README.md`).
- Measured 2026-12-12: 41 MB hub idle memory, 6 of 6 seeded exposures found, 506 tests, 4 GB disk target (not measured). Run in a 1-core, 512 MB LXC (`README.md`, `web/data/site.json`).
- Signals: AI service exposure and auth state, MCP tool list hashed per tool without calling tools, agent config hash (contents never sent), decoy tool calls and decoy keys (`web/data/site.json`).
- Sensors push HMAC-signed events one way; the sensor holds no hub credentials (`docs/PLATFORM.md`).
- Integrations are file or subprocess based, optional, never required: PhrourRepograph inventory import, ExploitGraph reachability, with SEF record output (`docs/integrations/index.md`).
- Positioning against Security Onion is already written and fair: no packets, no mirror port, no 24 GB floor, AI layer instead (`docs/WHY.md`).
- Pre-release. Proxmox helper script is planned but not published; the project is private until v0.1 (`docs/PLATFORM.md`).

## 2. Category map: what buyers use, and what is missing

Three layers get bought together. Photophore sits between layers 2 and 3, which is the empty seam.

| Layer | What buyers actually run | Adoption signal (FACT) | What is missing |
|---|---|---|---|
| Local AI runtime and front end | Ollama, llama.cpp, Open WebUI, vLLM, LocalAI, LM Studio, LiteLLM | Ollama 189,980 stars, llama.cpp 138,973, Open WebUI 160,908, vLLM 98,731, LocalAI 50,835, LiteLLM 65,001 (GitHub API, 2026-12-12) | None of them ships exposure detection, drift history, or a decoy. Ollama defaults to `127.0.0.1` but has no authentication at all (docs FAQ); an open issue asks for optional application-layer security (#19045, 2026-10-16) |
| Connector and agent layer | MCP servers, agent skills, IDE agents | Official MCP registry is live with thousands of entries, ~96 updated in the last day (registry page, 2026-12-12); MCP servers repo 92,796 stars; awesome-mcp-servers 99,103 | The registry verifies namespace ownership (GitHub OAuth/OIDC, DNS, HTTP) and runs OSV malware checks, but I found no signature requirement in its README. Namespace is not integrity |
| Network and host security | Wazuh, Security Onion, Zeek, Suricata, Greenbone/OpenVAS, Nuclei, Nessus | Wazuh 18,192 stars; Security Onion 5,054 stars and "over 2 million" downloads (vendor page); Nuclei 33,735; Zeek 8,360; Suricata 7,020; Greenbone openvas-scanner 5,006 | They see packets, agents and CVEs, not AI process state, MCP tool lists, or decoy touches. Security Onion needs a mirror port and 24 GB |
| AI security platforms | Palo Alto Prisma AIRS (Protect AI), Check Point (Lakera), SentinelOne (Prompt Security), F5 AI Guardrails (CalypsoAI), HiddenLayer, Noma, WitnessAI, Operant, Pillar, plus eval/observability vendors | Consolidation, see section 3 | Enterprise pricing, cloud control planes, per-agent or per-seat licences. Nothing designed for a 512 MB household box or an air-gapped site with no vendor console |

The gap in one line: exposure and evidence for the AI layer on hardware the buyer owns, with an extension path that is open and verifiable. **OPINION**: that gap is real and currently unowned, but two free tools are close enough to shrink it fast (section 3).

### 2.1 Ecosystem and connector evidence (operator scope addition)

| Product | Extension model | Licence and gate | Where the space is |
|---|---|---|---|
| Wazuh | Open decoders, rules, modules, integrations; manager API | Free and open source core; GitHub reports a custom licence (NOASSERTION). Managed Wazuh Cloud is paid and priced by agents, EPS and retention (vendor page) | No signed rule or integration registry. A community can publish a decoder with no provenance |
| Security Onion | Sigma, Suricata and YARA rule import; Elastic Fleet; API | Free Community build. The Pro page lists MCP Server, Onion AI Security Assistant, Agent Studio, Agentic Automations, API and notifications among enterprise features. Note: the Pro comparison table's tick marks did not render in the fetched copy, so treat the exact tier split as **ESTIMATE**. The repository's `docs/WHY.md` already states Onion AI is Pro | The AI and automation path is the paid path. Community users get no supported AI connector |
| Ollama | No plugin system. The connector is the OpenAI-compatible and native API; `ollama launch` wires desktop apps and agents | MIT. Local mode exists via `OLLAMA_NO_CLOUD=1` | No auth, no signing, no inventory. A local, signed connector profile has no competition here |
| Open WebUI | Python Functions and Tools, community hub, one-click install | Custom BSD-3 style licence with a branding clause; removing Open WebUI branding needs written permission or a deployment under 50 users (`LICENSE`, clause 4). GitHub reports NOASSERTION | Licence friction for MSPs and appliance builders who want to white-label. Extension code is unsigned Python with full process access |
| LiteLLM | Proxy, callbacks, hooks, guardrails, providers | MIT core, with `litellm/enterprise/` under a separate licence. Enterprise adds SSO, audit logs, guardrails, multi-team (`docs.litellm.ai/docs/enterprise`) | The governance features people want for evidence are the paid ones. Open callbacks have no signature or provenance check |
| AI security vendors | API first, usually a cloud control plane. HiddenLayer markets MCP and agentic coverage; Prisma AIRS ships network and API intercept modes; F5 AI Guardrails has a self-hosted container path (review site, **ESTIMATE** for air-gap) | Commercial, quote based. Self-hosting appears at Enterprise tier: LangSmith self-hosted is Enterprise only (pricing page), Confident AI on-prem is Enterprise only (pricing page) | The extension surface is the vendor's own API. No vendor offers a signed, local, offline connector registry |

Space for Photophore: publish a connector profile that any runtime can implement, with signature and hash verification done locally, offline, with no registry call at run time. The MCP registry gives namespace proof. Nobody in this table gives artifact proof on the local network. **OPINION**: that is a defensible niche because it needs no vendor permission.

## 3. Consolidation changed the board in 2026 (FACT unless marked)

- Protect AI now redirects to Palo Alto Networks Prisma AIRS. The page cites a Gartner "Emerging Market Quadrant for AI Application Security, Established Vendors, September 2026" (vendor claim).
- Check Point announced an agreement to acquire Lakera (Check Point press release). A review site reports completion and ~$300M; price and completion are **not verified** here.
- Prompt Security now brands as "Prompt Security from SentinelOne" (site header, 2026-12-12).
- F5 completed the CalypsoAI acquisition and ships F5 AI Guardrails and AI Red Team (F5 blog title, 2026-12-12; completion date September 2025 per secondary sources).
- Cisco Robust Intelligence: **not verified in this pass**. Treat the Cisco AI Defence positioning as unconfirmed.
- Snyk now owns the MCP scanner formerly at `invariantlabs-ai/mcp-scan`; the GitHub API redirects `invariantlabs-ai/mcp-scan` to `snyk/agent-scan` (3,337 stars, Apache-2.0, pushed 2026-12-11).
- Remaining independents with clear agentic positioning: HiddenLayer, Noma, WitnessAI, Operant, Pillar. Pillar offers SaaS or self-hosted in the customer VPC, priced per agent or application (Gartner Peer Insights listing, **secondary**).

Reading: the enterprise AI security market is being absorbed by five platform vendors. That is good for Photophore's story (no independent, local, free option) and bad for its timing (each acquirer can bundle discovery for free).

## 4. Closest five rivals

Selection rule: close means the same buyer, the same evidence job, or the same deployment shape. Enterprise platforms are in section 4.6 as the ceiling, not as closest rivals.

### 4.1 Tencent AI-Infra-Guard (A.I.G), closest overall

- Why close: free, Apache-2.0, self-hosted, one Docker compose, and it does AI infrastructure fingerprinting and vulnerability matching, MCP scan, skill scan, agent scan and jailbreak evaluation. 7,940 stars, v4.6.14 on 2026-12-10. Black Hat EU 2025 Arsenal listing (README badges). This is the same "find exposed local AI" job plus red teaming.
- Strengths: breadth, Chinese and English docs, active daily pushes, plugin rules in YAML, published Black Hat presence, free.
- Gaps: its own README says it "currently lacks an authentication mechanism and should not be deployed on public networks". No host sensor, no drift history, no decoy, no signed events, no ledger of outbound calls, no privacy or household modules. It is a point-in-time red team, not a running operations console.
- Licence and price: Apache-2.0, free.
- Local claim: self-hosted Docker, yes.
- Evidence date: GitHub API and README, 2026-12-12.

### 4.2 Wazuh

- Why close: the default free, self-hosted security platform for a homelab or small team. Agents, file integrity monitoring, vulnerability detection, active response, open rules.
- Strengths: 18,192 stars, v4.14.11, daily pushes, huge community, compliance reporting, managed cloud option priced by agent count. It already runs on the same hardware Photophore targets.
- Gaps: no AI service fingerprints, no MCP inventory, no decoy LLM, no AI-aware drift. Setup is a manager, indexer and dashboard, not one 41 MB process. **ESTIMATE**: a full Wazuh stack will not fit a 512 MB LXC.
- Licence and price: open source core with a custom licence (GitHub NOASSERTION); Wazuh Cloud paid.
- Local claim: fully self-hosted, plus cloud.
- Evidence date: GitHub API, Wazuh Cloud page, 2026-12-12.

### 4.3 Security Onion

- Why close: the reference open NSM platform, already named in Photophore's own positioning page. Now adding AI: the Pro page lists an MCP Server, Onion AI Security Assistant, Agent Studio and Agentic Automations.
- Strengths: 2M downloads, mature detections, cases, PCAP, Sigma and YARA import, paid support and STIG/FIPS options, airgap update shipments on Pro.
- Gaps: mirror port required, 24 to 32 GB RAM, x86-only, Elastic Licence 2.0, 2.4 EOL 2026-10-01, AI features in the paid tier.
- Licence and price: Elastic Licence 2.0 (per `docs/WHY.md`); Pro licence, 1 to 5 year terms, node based.
- Local claim: fully on-premises or airgap.
- Evidence date: vendor pages 2026-12-12; GitHub API 5,054 stars; release 3.5.0-20261208 on 2026-12-09.
- Why this matters: Security Onion moving MCP and agent automations into Pro is the single clearest signal that "AI operations" is becoming a feature of existing security platforms.

### 4.4 NVIDIA garak

- Why close: the best known free LLM vulnerability scanner. Apache-2.0, 10,411 stars, v0.18.0 on 2026-12-04. It answers "is this model or endpoint unsafe", which is Photophore's "local AI safety" pillar.
- Strengths: probe library, active maintenance, vendor-neutral, CLI and Python, citable in reports.
- Gaps: it attacks prompts, it does not inventory a network, hash MCP tools, watch config files, or run decoys. Needs a reachable endpoint and a working knowledge of probes. No continuous operations, no ledger.
- Licence and price: Apache-2.0, free.
- Local claim: runs locally, but it is a test harness, not a service.
- Evidence date: GitHub API, 2026-12-12.

### 4.5 promptfoo

- Why close: MIT, 28,297 stars, 0.127.0 on 2026-12-02, self-hosted, and the default open tool for AI red teaming and evals against any endpoint, local or cloud. It is what a technical homelabber reaches for first.
- Strengths: config-as-code, CI use, red team plugins, large community, works against OpenAI-compatible local servers.
- Gaps: application and prompt layer only. No network discovery, no host state, no decoy, no MCP tool inventory, no signed event pipeline. Its cloud offering is the commercial path.
- Licence and price: MIT, free; paid cloud.
- Local claim: self-hosted CLI and server.
- Evidence date: GitHub API, 2026-12-12.

Honourable mentions that are close on one axis: Snyk `agent-scan` (MCP and skills, Apache-2.0, acquired), Cisco `mcp-scanner` (1,144 stars, Apache-2.0), Splx `agentic-radar` (1,084 stars, Apache-2.0), Microsoft PyRIT (5,345 stars, MIT), Greenbone OpenVAS (5,006 stars, GPL-2.0) and Nuclei (33,735 stars, MIT, v3.11.1 on 2026-08-08) for the scanning habit.

### 4.6 The enterprise ceiling (not closest, but the bundle risk)

HiddenLayer (discovery, supply chain, runtime, attack simulation, agentic and MCP security, enterprise only, no public price), Palo Alto Prisma AIRS (discovery, runtime, red teaming, MCP gateway policies, AI supply chain), Check Point plus Lakera, SentinelOne plus Prompt Security, F5 AI Guardrails, Noma, WitnessAI, Operant (runtime, inline blocking, Kubernetes and cloud), Pillar (per-agent pricing, VPC self-host). All quote-based. **OPINION**: none will compete for a 512 MB household box. All can give away discovery to enterprise accounts, which suppresses the willingness to pay for a paid tier later.

## 5. Most popular aspects users value, ranked

Ranking is **ESTIMATE**, built from adoption signals, not from a survey. Each item carries the evidence I could read.

1. **It runs on hardware I already own, offline.** Ollama at 189,980 stars and Security Onion at 2M downloads both sell self-hosting. LiteLLM's production guide treats "keep data in your VPC" as a first-class concern. Photophore's 41 MB and one-process shape is the strongest version of this claim. Evidence: GitHub API, vendor pages, 2026-12-12.
2. **Tell me what is exposed.** This is now measured, not hypothetical. "Ollama in the Wild" (arXiv 2609.07115, IMC 2026) counted 152,137 cumulative exposed Ollama IPs over 365 days; only 0.43 to 2.90% of vulnerable hosts upgraded across five CVEs; 26.4% appeared for a single day. Censys counted 12,520 internet-reachable MCP services on 2026-04-28 and reported over 21,000 by 2026-05-06 (search snippet; the Censys page itself **BLOCKED** automated fetch, so treat the second figure as unconfirmed).
3. **Agent and MCP risk, not just model risk.** HiddenLayer lists agentic and MCP security as a platform pillar and publishes on agent skills as attack surface. Security Onion adds an MCP server. Snyk bought the MCP scanner. Check Point bought Lakera for agentic AI.
4. **A third-party ecosystem I can extend without asking permission.** See section 2.1. The MCP registry is live and busy; Ollama publishes an integrations page; Open WebUI ships Functions and Tools; LiteLLM has callbacks and guardrail hooks. Buyers expect connectors, and they notice when the good ones are paid-only.
5. **Evidence I can show someone.** Security Onion Pro ships an audit trail and case history. Confident AI sells regression evidence and reports at $200 and $2,000 per month. Wazuh sells compliance reporting. Photophore's ledger, signed events and SEF records are the same instinct at home scale.
6. **No telemetry, data stays.** Ollama added `OLLAMA_NO_CLOUD=1`. LiteLLM documents "limit stored and exported content" and message redaction. Security Onion Pro ships offline updates for airgap. Buyers ask this question directly now.
7. **No packet capture, no mirror port.** This is Photophore's sharpest differentiator against Security Onion and it is a hardware constraint, not a taste. Most homes cannot add a mirror port.
8. **A licence that lets me embed it.** Apache-2.0 and MIT (Photophore, Nuclei, garak, promptfoo, LiteLLM core) versus Elastic Licence 2.0 (Security Onion) and a branding clause with a 50-user cap (Open WebUI). MSPs and appliance builders care about this more than features.
9. **Alerts that reach where I already work.** Slack webhooks, email and notifications appear in Wazuh, LiteLLM and Security Onion Pro as paid or configured features. Photophore's local inbox plus optional webhook covers it.

What buyers do not seem to value yet, on the evidence: model scanning with malware detection (enterprise framing), formal AI governance workflows, and per-seat AI usage dashboards. Those are vendor-led categories. **OPINION**: do not chase them.

## 6. Whitespace Photophore can own

1. **Evidence format for local AI operations.** SEF records with artifact hashes, a signed event contract with nonce and replay window, and a ledger of every outbound call. No rival in section 4 has all three.
2. **Local-first, air-gapped by design.** No registry call at run time, no licence phone-home, offline updates as a first-class workflow (Security Onion charges Pro for physical media). Photophore can make offline a default, not a tier.
3. **Decoy traffic for agents.** Nobody in the free tier ships a decoy LLM API, decoy keys and MCP tool-call logging as one product. Agent swarms make deception cheap and high-signal.
4. **A signed connector profile.** Open profile, local verifier, test vectors, published pass/fail per runtime. This is standards work, not a feature, and it is the one thing a big vendor cannot easily copy without opening its own extension model.
5. **The household and small-team privacy lane.** Breach checks, sanitize, drop, opt-out, watch. It is adjacent, it is defensible, and it makes the product useful before the security work pays off.
6. **A public measurement corpus.** The field has one strong internet-scale paper for Ollama and nothing comparable for LAN exposure, MCP tool drift or agent config drift. Owning the measurement owns the narrative.

## 7. Competitive threats in the next 12 months

1. **Security Onion ships MCP and agentic automation more widely.** Already listed on the Pro page. If it reaches Community, "AI operations" becomes a checkbox inside a 2M-download platform.
2. **A runtime vendor adds a security surface.** Ollama has an open issue for optional application-layer security (#19045). Open WebUI already ships Functions and a hub. Either could add exposure checks, auth enforcement or an audit log. **ESTIMATE**: probability moderate, impact high, because it would remove the clearest wedge.
3. **Wazuh adds AI service decoders.** Wazuh's model is community rule packs. One community pack for Ollama, vLLM and MCP endpoints would cover much of Photophore's scanner, with a 100k-plus install base behind it.
4. **Tencent A.I.G adds auth and a service mode.** Its only serious weakness is that it is a red-team tool without auth. One release could turn it into a dashboard. Apache-2.0 means it can be forked and rebranded by anyone, including a competitor.
5. **Platform vendors bundle discovery for free.** Prisma AIRS, Check Point and SentinelOne can give AI asset discovery away to existing accounts. That kills the top of a paid funnel Photophore might want later.
6. **Snyk or Cisco turn MCP scanning into a free default.** Snyk already owns the scanner with 3.3k stars and a developer distribution channel.
7. **Supply chain pressure on the connector layer.** If MCP signing lands in the spec (drafts exist per secondary sources, not verified in the spec repo), the registry gains integrity and a signed-connector pitch loses novelty unless Photophore ships a verifier first.

## 8. Expert domain area

**Name: Local AI Operations Security (LAIOS).** A reference hub, not a community forum. Working title for the site: "The LAIOS Reference, by Photophore".

Scope: the security of AI runtimes, gateways, front ends, agent configurations and MCP connectors on networks the operator owns, with no requirement for packet capture, cloud control planes or vendor telemetry. Explicitly out of scope: model training safety, prompt evaluation research, enterprise AI governance programmes. Those have owners.

Reference topics (8, each with a versioned page and a change log):

1. Exposure baseline for local runtimes: Ollama, llama.cpp server, vLLM, LocalAI, LM Studio, llama-swap, ComfyUI. Default bind, auth, CORS, version to advisory mapping.
2. Gateway and front-end hardening: Open WebUI, LiteLLM, reverse proxies, tunnels, and the container port that bypasses the host firewall.
3. MCP inventory and tool drift: read-only tool listing, per-tool hashing, approval state, and namespace versus signature.
4. Agent instruction and skill drift: AGENTS.md, CLAUDE.md, skills and function files, what to hash and what never to send.
5. Model and artifact provenance on small networks: GGUF and safetensors hashes, quant naming, and a screen for unsafe quantisation or mismatched weights.
6. Decoy design for agent traffic: canaries, decoy keys, canned endpoints, rate limits and the rule that a decoy never executes input.
7. Evidence and ledger design: signed event contracts, replay windows, SEF records, and how to show a negative result honestly.
8. Offline operations: advisory workflow without internet, signed rule bundles, and update verification for air-gapped sites.

Proof assets (3):

1. **"Exposed local AI, 2026": a reproducible measurement** of LAN-side exposure and MCP tool drift across consented home and lab networks, with method, scope limits and a dataset hash. It complements the internet-scale Ollama paper rather than duplicating it.
2. **A connector conformance suite** with test vectors, a reference verifier, and a published pass/fail table for six runtimes and three gateways, refreshed quarterly.
3. **A public evidence corpus** of 50 SEF records from real deployments, including at least 10 negative results, each with artifact hashes and environment details.

Why this is credible: it uses artefacts Photophore already produces (SEF, signed events, scan ledger), it is measurable by outsiders, and it gives the project a reason to be cited by people who will never install it.

## 9. Ninety-day plan (no feature wish list)

The plan is measurement, publication and alliance work. Every item produces an artefact that can be checked by someone else.

Days 0 to 30, establish the baseline:

- Publish an independent reproduction sheet for the README claims: 41 MB idle, 6 of 6 seeded exposures, 506 tests, with hardware, kernel, LXC config and command output. Sign and hash it.
- Publish a dated rival matrix (the section 4 table) on the docs site with "verified on" dates and a correction channel. Refresh on a fixed cadence.
- Register Photophore in the official MCP registry and submit the Proxmox helper script to community-scripts. Both are distribution, not code.
- Write the LAIOS topic index and publish topics 1, 3 and 7 first. They are the ones the evidence already supports.

Days 31 to 60, make connectors verifiable:

- Publish the signed connector profile as a small specification with test vectors and a reference verifier, positioned as a profile over existing signing tools, not a new standard.
- Run the conformance suite against six runtimes and three gateways, publish the pass/fail table including failures, and ask one upstream (llama-swap or LocalAI) for a reference implementation.
- Publish the first "Exposed local AI" measurement slice with method and limits. Report what was not tested in the same document.

Days 61 to 90, build the evidence base:

- Publish 50 SEF records, at least 10 negative, with hashes and environment details. Recruit two external sites to contribute consented records.
- Submit one measurement paper or talk (IMC, BSides, SO-CON or a homelab conference) and one joint session with an integration partner (Repograph, ExploitGraph or a runtime project).
- Publish a written threat assessment for the next 12 months (section 7) with triggers that would change the plan, and a public "what would make us wrong" page.
- Close with a second market refresh and a decision memo on whether a paid tier exists at all.

Explicitly not in the plan: new detectors, new pillars, a hosted service, a marketplace, or an enterprise SKU.

## 10. Sources

| Claim | Source | Accessed | Status |
|---|---|---|---|
| Ollama 189,980 stars, MIT, v0.40.22 2026-12-05 | https://api.github.com/repos/ollama/ollama | 2026-12-12 | FACT |
| llama.cpp 138,973, Open WebUI 160,908, vLLM 98,731, LocalAI 50,835, LiteLLM 65,001 | GitHub API per repo | 2026-12-12 | FACT |
| Ollama binds 127.0.0.1 by default, no auth described, CORS origins | https://docs.ollama.com/faq | 2026-12-12 | FACT |
| Ollama issue #19045 on optional app-layer security | https://api.github.com/search/issues?q=repo:ollama/ollama+is:issue+is:open | 2026-12-12 | FACT |
| Open WebUI licence branding clause and 50-user cap | https://raw.githubusercontent.com/open-webui/open-webui/main/LICENSE | 2026-12-12 | FACT |
| LiteLLM MIT core plus separate enterprise licence | https://raw.githubusercontent.com/BerriAI/litellm/main/LICENSE | 2026-12-12 | FACT |
| LiteLLM enterprise features | https://docs.litellm.ai/docs/proxy/prod | 2026-12-12 | FACT |
| MCP registry live, publishing auth and OSV checks, no signing found | https://registry.modelcontextprotocol.io/ and https://raw.githubusercontent.com/modelcontextprotocol/registry/main/README.md | 2026-12-12 | FACT (absence of signing is an observation, not a statement of policy) |
| 152,137 cumulative exposed Ollama IPs, 0.43 to 2.90% upgraded, 26.4% one-day | https://arxiv.org/abs/2609.07115 | 2026-12-12 | FACT (peer-reviewed, IMC 2026) |
| 12,520 MCP services, 8,758 IPs, 2026-04-28; over 21,000 by 2026-05-06 | https://censys.com/blog/mcp-servers-on-the-internet/ | 2026-12-12 | BLOCKED page, snippet only, second figure unconfirmed |
| Wazuh 18,192 stars, v4.14.11 | GitHub API; https://wazuh.com/cloud/ | 2026-12-12 | FACT |
| Security Onion 5,054 stars, 2M downloads, Pro feature list | https://securityonionsolutions.com/software/ , https://securityonionsolutions.com/pro | 2026-12-12 | FACT for the list; tier split is ESTIMATE |
| Security Onion release 3.5.0-20261208 | GitHub API releases | 2026-12-12 | FACT |
| garak 10,411 stars, v0.18.0 | GitHub API | 2026-12-12 | FACT |
| promptfoo 28,297 stars, 0.127.0 | GitHub API | 2026-12-12 | FACT |
| Tencent A.I.G 7,940 stars, Apache-2.0, "lacks an authentication mechanism" | https://github.com/Tencent/AI-Infra-Guard README | 2026-12-12 | FACT |
| Snyk owns mcp-scan as agent-scan, 3,337 stars | GitHub API redirect from invariantlabs-ai/mcp-scan | 2026-12-12 | FACT |
| Protect AI is now Prisma AIRS; Gartner EMQ Sept 2026 | https://protectai.com/ | 2026-12-12 | FACT (Gartner framing is vendor's) |
| Check Point to acquire Lakera | https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/ | 2026-12-12 | FACT (agreement only; completion unverified) |
| Prompt Security branding under SentinelOne | https://www.prompt.security/ | 2026-12-12 | FACT |
| F5 completed CalypsoAI, F5 AI Guardrails and AI Red Team | https://www.f5.com/company/blog/what-are-ai-guardrails | 2026-12-12 | FACT |
| F5 AI Guardrails air-gapped self-hosting | https://aisecurityplatform.com/reviews/f5-ai-guardrails/ | 2026-12-12 | ESTIMATE, secondary |
| Pillar SaaS or VPC self-host, per-agent pricing | https://www.gartner.com/reviews/product/pillar-security-1043988558 | 2026-12-12 | Secondary |
| LangSmith $39 per seat, self-hosted on Enterprise only | https://www.langchain.com/pricing | 2026-12-12 | FACT |
| Confident AI $0 / $200 / $2,000 / custom, on-prem on Enterprise | https://confident-ai.com/pricing | 2026-12-12 | FACT |
| Galileo pricing | https://galileo.ai/pricing | 2026-12-12 | BLOCKED by antibot, not verified |
| Arize Phoenix 12,635 stars | GitHub API | 2026-12-12 | FACT |
| Cisco Robust Intelligence acquisition detail | not fetched | 2026-12-12 | NOT VERIFIED |
| MCP signing draft spec | secondary blogs only (callsphere.ai, useloadout.com) | 2026-12-12 | STALE-RISK, not confirmed in the spec or registry repo |

Stale or unavailable, stated plainly: the Censys MCP post and the Galileo pricing page could not be fetched; the Cisco Robust Intelligence position was not re-checked; the MCP signing draft rests on secondary sources; the Security Onion Community versus Pro tick marks did not render, so the exact AI feature split is an estimate.

## 11. What would change this note

- A Community edition of Security Onion with MCP and AI discovery.
- Ollama shipping optional authentication or an audit log.
- Wazuh releasing an AI service rule pack.
- The MCP registry adopting artifact signatures.
- Photophore's README claims failing independent reproduction.
