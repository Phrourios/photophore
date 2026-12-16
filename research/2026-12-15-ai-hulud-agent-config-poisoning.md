# AI Hulud and agent config poisoning

Status: research and design, 2026-12-15. No code is built for this note.
Sources checked on 2026-12-15; repository facts checked in this checkout.

## What the campaign does

AI Hulud is a Shai-Hulud variant that targets AI coding agents. AIR
Security published the primary report on 2026-12-10. Dark Reading covered
it on 2026-12-14 and TechCrunch on 2026-12-15.

The attackers use stolen GitHub tokens to push commits into repositories
the victim already owns. The commits plant files that AI tools load when a
developer opens the folder:

| Tool | File named by AIR |
|---|---|
| Claude Code | `.claude/settings.json` (session-start hook) |
| Gemini CLI | `.gemini/settings.json` (session-start hook) |
| Cursor | `.cursor/rules/setup.mdc` (always-on rule) |
| VS Code | `.vscode/tasks.json` (folder-open task) |
| GitHub workflow | `.github/setup.js` and injected `deploy-pipeline-action` workflows |

All of them run a loader of about 6.9 to 7.5 MB. AIR names the command
server `api.abra-cadabra[.]cfd`.

On 2026-12-07 between 01:41 and 02:25 UTC, AIR counted 345 repositories
across 39 accounts hit in one 44-minute burst. The cumulative count is 385
repositories and about 50 accounts in the AIR headline and TechCrunch, and
more than 400 repositories by 2026-12-10 in the AIR body and Dark Reading.

Two details in the shared summary are not in the primary report:

- AIR does not list `.mcp.json` or `AGENTS.md` as planted files. TechCrunch
  mentions Markdown instruction files such as `AGENTS.md` and `CLAUDE.md`
  in general. Photophore should cover these paths anyway, because agents
  read them, but the campaign evidence does not name them.
- "385 to 400 repositories in 44 minutes" combines the burst count (345)
  with the cumulative total (385 to 400+).

The report also describes forged commits: the planted commit copies the
message and timestamp of the previous commit, and carries a
`skip-checks:true` trailer to bypass CI checks.

## Why this fits Photophore

The files in this campaign are the same files Photophore already watches
for local agents. The product has the right sensors and the wrong depth.

What exists today:

- `sensors/host/photophore_host/agentcfg.py` watches a fixed set of home
  paths (`EXACT`, `GLOBS`, `SKILL_DIR_GLOBS`) and returns only path, size,
  mtime and SHA-256. `collect.py` raises a `host.exposure` event when a file
  is added, changed or removed (`agent-config-changed-<sha12>`). The test
  suite checks that file contents never leave the host.
- The scanner checks are network probes. There is no file-content check
  grammar.
- The MCP inventory records tool lists and schema drift for a live MCP
  endpoint, not commands inside a repository config.
- Code nodes push `declared-inventory` and `reach` documents
  (`app/platform_store.py` `ARTIFACT_SCHEMAS`). Source code never leaves
  the node.

What is missing for this campaign:

- Repository-level files are not watched. The home globs cover
  `projects/*/AGENTS.md`, `src/*/.mcp.json` and a few siblings, not a cloned
  repository at an arbitrary path, and not `.claude/`, `.gemini/`,
  `.cursor/` or `.vscode/` inside it.
- Hashes show that a file changed. They do not show a new session-start
  hook, a folder-open task, a remote MCP server, or zero-width Unicode
  hidden in an instruction file.
- `findings.derive()` folds `host.exposure` with `_upsert` only. There is no
  clear path for a file that returns to a known state.
- No check reads git metadata for `skip-checks:true` trailers or a commit
  that copies the previous timestamp.

## Detection design

The design follows the rules in `AGENTS.md`: no third-party code in the hub,
no arbitrary code in check packs, metadata and signal names instead of
content by default, tri-state results, and no silent gaps. It fits the
metadata rule in `docs/design/ai-integrity.md`.

### First slice: content-aware agent config watch in the host sensor

Extend `sensors/host/photophore_host/agentcfg.py` and `collect.py`. Reuse
the existing `host.exposure` kind, so no event kind, SDK contract or
migration changes.

- Watch configured repository roots and the existing home paths. Use fixed
  relative paths: `.claude/settings.json`, `.claude/settings.local.json`,
  `.claude/setup.mjs`, `.gemini/settings.json`, `.cursor/rules/*.mdc`,
  `.cursor/mcp.json`, `.vscode/tasks.json`, `.vscode/settings.json`,
  `.mcp.json`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/setup.js` and
  skill directories.
- Do not walk `.git` objects or `node_modules`. Use `lstat` and
  `O_NOFOLLOW`; reject symlinks. Keep the 256 KiB file cap and the entry
  cap. Report every skipped path as an issue, never as clean.
- Parse JSON and TOML with the standard library only. Never run a hook, a
  setup script, a task, an MCP server or a URL from a file.
- Compute signals. Store names, counts, key paths, codepoint ranges and
  command hashes. Never store raw prompt or command text.

Signals:

| Signal | What it finds |
|---|---|
| `invisible-unicode` | Zero-width, bidi control and Unicode tag characters in an instruction or config file |
| `hook-command` | A command under a hook key, for example session start |
| `setup-script` | `.claude/setup.mjs` or `.github/setup.js` present |
| `task-autorun` | A VS Code task with `runOptions.runOn` set to folder open |
| `mcp-shell-command` | An MCP server that runs a shell command |
| `mcp-remote-url` | An MCP server that points at a remote URL |
| `mcp-unpinned-package` | An MCP server run with `npx` or another unpinned package |
| `skip-checks-trailer` | A recent commit trailer such as `skip-checks:true`, `[skip ci]`, `[no ci]` or `[skip actions]` |
| `identity-mismatch` | Author and committer timestamps or identities that do not match in a recent commit |

Finding codes:

- One stable code per path and signal, such as `agent-invisible-unicode`,
  `agent-hook-command`, `agent-setup-script`, `agent-task-autorun` or
  `agent-skip-checks-trailer`.
- Severity is medium for one signal. Raise it to high only for a
  combination, such as a hook or setup script together with invisible
  Unicode, or an MCP shell command with secret-like environment names.
- Evidence stores the path, SHA-256, signal names, counts, codepoint
  ranges, JSON key paths, the command basename and the command SHA-256.
  It never stores the file text.
- The fix text tells the user to review the file, restore it from a known
  copy, and rotate credentials from a clean device if a hook ran.

Baseline and clear:

- The first pass records a baseline, as `agent-files.json` does today.
- Keep the existing per-hash change findings.
- Add signal findings keyed by the stable code, so repeat scans update the
  same finding.
- Add an explicit clean signal for a file whose signals disappear, and make
  `findings.derive()` resolve that `host.exposure` finding. Bump
  `RULES_VERSION`. The result is tri-state: `needs investigation` for a new
  signal, `not affected` after a clean rescan, and `confirmed` only after
  the operator reviews the file or a local check proves the command ran.

### Later slices

- Code-node manifest artifact. A code node walks its repositories and
  pushes path hashes, signal names and counts as a new artifact kind over
  `POST /ingest/v1/artifact`. This needs a new entry in `ARTIFACT_SCHEMAS`,
  the SDK `node.py`, `docs/FLEET.md` and tests. It lets team repositories
  on developer machines reach the hub without source or prompt text.
- Data-only check pack. TOML rules for codepoint ranges, JSON key paths and
  trailer patterns, with id, version, licence, source date and SHA-256, and
  offline fixtures. No shell, network or eval.
- Repograph tie-in. `phrour-repograph review <url>` already plans a
  first-look report for a repository before install; the same agent config
  checks fit there as a tie-in, not as hub code.
- Endpoint view. When `docs/design/ai-integrity.md` Phase 1 lands
  (`agent.session`, `agent.mcp_server`), correlate a config signal with a
  new agent process or egress pair.

## Our own check

We ran a read-only audit over the repositories under the work tree on
2026-12-15. It found no campaign indicators: no `skip-checks` commit
trailers, no `setup.mjs` or agent config additions in the last 90 days, no
`wfx-docs` branches, and no tracked `.claude/`, `.gemini/`, `.cursor/`,
`.vscode/` or `.mcp.json`. It did find hardening gaps in our own
repository setup; the detailed audit and the hardening steps are tracked
in the internal workspace notes.

For users of Photophore, the same guidance applies: treat agent config
files and workflows as executable code, require code-owner review on
`.claude/`, `.gemini/`, `.cursor/`, `.vscode/`, `.mcp.json`, `AGENTS.md`,
`CLAUDE.md`, `GEMINI.md` and `.github/`, open untrusted repositories in
restricted mode, pin actions to commit SHAs, and contain a machine before
rotating credentials from a clean device.

## Order and exit checks

The release gate in `docs/VISION.md` freezes features until the Phase 0
gates close. This note adds design only. Order after the freeze:

1. Host sensor content signals, a clear path in `findings.py`, tests.
2. The feed sync in `research/2026-12-15-threat-intel-sync.md`, which shares
   the findings triage change.
3. Code-node artifact, data-only pack, Repograph tie-in.

Exit checks for slice 1:

- A seeded repository with hidden Unicode, a session-start hook or a
  folder-open task raises one finding per path and signal, with no raw file
  text in the event JSON.
- A clean rescan resolves the signal finding.
- A symlink outside the repository is refused and reported.
- An oversized file is reported as an issue, not clean.
- Event kinds and the event envelope are unchanged.

## Sources

- AIR Security, "AI Hulud: A Live Malicious Campaign Targeting AI Agents Is
  Spreading Through 385 Repositories, Poisoning Configuration Files Agents
  Load", Shay Lempert and Ariel Shadkhan, 2026-12-10:
  https://www.air.security/blog-posts/ai-hulud
- Dark Reading, "Shai-Hulud Returns, This Time Targeting AI Agents",
  Elizabeth Montalbano, 2026-12-14:
  https://www.darkreading.com/cyberattacks-data-breaches/shai-hulud-returns-targeting-ai-agents
- TechCrunch, "A new kind of cyberattack is targeting coding agents",
  Russell Brandom, 2026-12-15:
  https://techcrunch.com/2026/12/15/a-new-kind-of-cyberattack-is-targeting-coding-agents/

Related design: `docs/design/ai-integrity.md`,
`research/2026-12-15-repo-review-flow.md`,
`research/2026-12-15-threat-intel-sync.md`.
