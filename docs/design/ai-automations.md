# AI automations: the plan

Dated design note, 2026-12-23. The operator asked for this lane and for its first
step to be built before the Phase 0 gates close. It is an exception to the scope
guard in the [roadmap](../ROADMAP.md).

## The problem

Anyone with a coding agent can build and schedule an app in an afternoon. The
owner of the network does not learn about it. Three questions stay open:

1. **What runs by itself?**
2. **Does it need a model on each run?** If so, it has a cost, sends data to a
   provider and can act in a new way each time. If AI only helped to write it,
   it is a normal program that nobody may have reviewed.
3. **Who answers for it?**

Questions 2 and "who wrote it" are separate facts. A hand-written job can call a
model, and an agent can write a job that never does.

## The idea

Read the schedule, not the traffic. Products that look for agents look at
running processes or at network traffic. A job that runs for one minute each
night is absent the rest of the day: one published detector that scans each hour
saw an intermittent agent in about one scan of three
([arXiv 2611.12377](https://arxiv.org/abs/2611.12377)). Its timer is on disk all
day.

Then use traffic to confirm. Each source sees what another misses:

| Evidence | Says | Cannot see |
|---|---|---|
| Schedule and code on the host | The job can use a model, before it runs | Containers, compiled code |
| Calls to local models (`ai-activity`) | It did, and which model | Cloud calls |
| Gateway traffic (`ai.egress`) | A machine talks to a provider | Which program |
| Git server | New workflows, who added them | Jobs that are not in git |

And say what is not covered. "No blind spots" cannot be proven. A list of blind
spots can be kept, and it shrinks with each step.

## What it does not claim

It does not guess if AI wrote a piece of code. Without a signature in the commit,
the best detector in a study of 7.8 million commits had a precision of 0.33
([arXiv 2610.36229](https://arxiv.org/abs/2610.36229)). Photophore shows recorded
signs only, and calls the rest "no record".

## Steps

| Step | What it adds | State |
|---|---|---|
| 1. Hosts | Services, timers, cron, agent schedulers, the register and its findings | Built |
| 2. Git server | Scheduled workflows that call a model, new repositories, agent commit signatures and bot accounts, from Forgejo and GitHub with a read-only token | Built (2026-12-27; gaps listed in the implementation note) |
| 3. Containers | Jobs and model routes in running containers, and automation platforms such as n8n | First slice built (2026-12-27): running Docker container config signs; n8n and image files not read. Design note written (2026-12-29): [automation-platforms.md](automation-platforms.md) |
| 4. Runtime proof | Tie a cloud call to the job that made it, from the sockets of the host. Alert when a job calls a model for the first time or at a new hour | Design note written (2026-12-29): [runtime-proof.md](runtime-proof.md) |
| 5. Workstations | macOS launchd, Windows Task Scheduler, desktop agents | Parsers built (2026-12-29): launchd plists and Task Scheduler XML with fixtures; not in default collection yet. Desktop agents not read |
| 6. Ownership | An owner and a review date for each job, a budget, and a report for a manager or an auditor | First slice built (2026-12-28): owner, review date, budget note and CSV report; review-due finding built (2026-12-29) |

Step 2 came first because a workflow file on a git server is the usual way for a
team to start a job that no machine of theirs shows. The order of the remaining
slices is in `docs/ROADMAP.md` under "Planned work, 2026-12-28".

## First results

One pass over two Linux machines on 2026-12-23 took about 0.2 seconds each and
listed 41 and 42 jobs. The first version was wrong in two ways, and both are now
tests: it skipped units that are linked from a project folder, and it reported
"no sign" for a service whose shell script changed folder before it started
Python. Most "no sign" results on the second machine were then compared with a
text search of the job's main script, and they agreed.

## Step 2 plan: the git server

Dated plan, 2026-12-26. The host step is built and runs on our hub. This is the
plan for the next step, not a promise of scope for 0.5.0.

A workflow file on a git server starts a job that no machine of the team shows:
a scheduled runner in GitHub or Forgejo, a release job, an agent that opens
pull requests. This step reads git servers with a read-only token. It never
clones a repository and never writes to one.

### Where it runs

- An integration in the hub, next to Repograph and ExploitGraph, run from
  `photophore-integrations.timer`. It reads over HTTPS through `app/egress.py`,
  so every request has a ledger row and only allowlisted hosts are reached:
  `api.github.com` and each configured Forgejo origin.
- One read-only credential per server. A GitHub fine-grained token needs only
  Metadata and Contents read; a Forgejo token needs `read:repository`. The
  token is an environment setting of the hub unit, never stored in the
  database, written to the ledger, a note or a finding.
- Responses are bounded: the newest repositories first (by push date), an
  ETag per endpoint so an unchanged repo costs one 304, and a cap per pass.
  Rate limit headers stop the pass early; it resumes on the next timer tick.

### What it reads and keeps

| Read | Source | Event | Finding |
|---|---|---|---|
| Scheduled workflows that call a model | Workflow YAML on the default branch | `git.workflow` | `ai-automation` on the job `owner/repo:workflow` |
| A workflow with a model call that is added or changed | Workflow file history (newest commit) | `git.workflow` | same, only when the model sign or the schedule changes |
| New repositories | Repo list, creation date newer than the last pass | `git.repo` | `ai-automation` (low) until someone claims the repository |
| Agent signs in commits | Commit message trailers and author of the newest commits | `git.commit` | recorded only; never "AI wrote this" |
| Bot and machine accounts with write access | Org and repo collaborator lists | `git.bot` | low, with the account and its access |

Signs of a model use in a workflow are the same code signs as the host sensor
(`sensors/host/photophore_host/aisigns.py`): a model SDK import, a provider
address, or a call to a local model endpoint. A workflow that starts a coding
agent counts as `agent`, with the same words as the Automations page.

### Data shape

- Every event names `server`, `repository` and `ref` (the default branch). The
  workflow event adds the file, the cron schedule in the workflow, and the
  signs with file and line.
- The Automations page lists git jobs under their own group, with the schedule
  that is written in the workflow and the last run from the Actions or Runs
  API when the token can read it. A repository with no workflow stays a
  repository, not a job.
- Commit signs are strings taken from the commit as written: agent trailers,
  known bot authors, `Generated with` footers. No classifier, no score.
- No commit content, file content or diff is stored, only paths, hashes and
  sign lines, as the host sensor does.

### What it does not cover

- Self-hosted runners, secrets in workflow files, and jobs outside git
  (containers, cloud schedulers): each stays on the "Where nobody is watching"
  list until a later step reads it.
- GitHub and Forgejo accounts the token cannot see.
- A workflow that asks a model through a generic HTTP client with no sign is
  reported as "no sign found", as on hosts.

### First slice and tests

1. Forgejo and GitHub clients with a fake server fixture and the token never
   in a log, URL or ledger row.
2. Workflow collection: scheduled triggers, bounded file reads, a changed
   workflow emits one event, a removed schedule closes the finding.
3. Repositories: first pass records a baseline and alerts on nothing; a new
   repository opens a finding; a deleted repository closes it.
4. Commit and bot signs: recorded strings only; tests with the agent trailer
   cases and with a message that mentions an agent in prose.
5. Register and page: git jobs share the Automations page vocabulary, and the
   `git.repo` finding closes by itself when the repository is removed from the
   server or accepted with a decision.

The first implementation slice is the workflow read for a scheduled job that
can call a model, on one server at a time, with the tests above.


## Implementation note, 2026-12-27

The first git server slice is built in `app/integrations/git_server.py`, next
to Repograph and ExploitGraph and called from `scripts/run_integrations.py`.
It reads GitHub and Forgejo over HTTPS through `app/egress.py` with a read-only
token in the hub environment, keeps an ETag per endpoint, bounds responses and
stops a pass on rate limit headers or the request cap. It imports the host
sensor's code signs (`aisigns.py`) for workflow YAML.

The workflow read, repository baseline and removals, commit sign strings and
bot accounts are included. Events `git.workflow`, `git.repo`, `git.commit` and
`git.bot` are integration kinds in `app/platform_store.py` and the SDK
contract. `git.exposure` findings `ai-automation` and `bot-account` have rules
in `app/recheck.py`. The Automations page lists git jobs under their own group
and keeps a repository with no workflow as a repository. The appliance
integrations unit allows network access for this read; the egress allowlist
still refuses every host other than `api.github.com` and each configured
Forgejo origin.

Still open from the plan: self-hosted runners, secrets in workflow files and
jobs outside git stay on the gaps list; the Forgejo Actions runs endpoint is
read when present and its last run is shown only when the token can read it.

## Step 3: containers

Dated plan and implementation note, 2026-12-27. The host sensor now reads
running containers over the local Docker unix socket with the existing
`docker.py` helper. It uses no Docker CLI, no network and no TCP endpoint, and
it reuses the `host.automation` event kind and the `host.exposure`
`ai-automation` finding code.

### First slice

- The host sensor already has the Docker socket setting (`docker` and
  `docker_socket`). When both `automations` and `docker` are on, each pass
  lists running containers from `GET /containers/json?all=0` and inspects each
  one with `GET /containers/<id>/json`. Each answer is bounded; an oversized
  or malformed answer is refused and the containers gap stays on the page.
- One record per running container: container name, image, compose project,
  label names only, entrypoint and command signs from `aisigns.py`, environment
  variable names only, and schedule facts. A cron-like label keeps only its
  cron expression. A mounted crontab, systemd unit or script is recorded by
  path only. Command arguments and label values are scanned for signs and never
  stored. No environment value, secret, file content, command line, prompt or
  diff leaves the sensor.
- A model sign in the entrypoint, command, label or environment key name is a
  sign with its source and line, the same way host records carry file and line.
  A container with no sign is "no sign found" for its config and command. The
  sensor reads no file inside a container image.
- A running container that starts an agent or can call a model opens a
  `host.exposure` finding with code `ai-automation` and target
  `container/<name>/<id>`. Severity follows the host rules: high when an agent
  runs with permission prompts off, medium when a schedule fact is present,
  low for an always-on container. The finding closes by state when the sensor
  reads the containers again and the container is gone or shows no use of a
  model. A missing or unreadable socket puts the existing containers gap on the
  page and closes no container finding.

### Tests

Offline and deterministic, using a fake Docker unix socket: a container with a
model sign records and opens a finding as on hosts; a container with no sign
reports "no sign found"; environment values and secrets never appear in an
event, finding, log or ledger; a missing socket is a gap, not clean; an
oversized Docker answer is refused; the Automations page shows the container
group; and a container finding stays open when the sensor did not read
containers.

### Gaps that stay

- n8n and other automation platforms inside containers: their workflows and
  webhook jobs are not read yet.
- Files and code inside container images: only entrypoint, command, labels,
  environment names and mount paths are read, so a model call inside an image
  script is missed unless a config or command sign shows it.
- Cloud agents, CI runners and self-hosted git runners, and the git server
  gaps listed above.
- Windows and macOS workstations, and container hosts without a readable
  Docker socket.


## Step 6 first slice: ownership and the report

Dated implementation note, 2026-12-28. This is the first slice of step 6. It
adds no event kind and no settings key.

- Schema migration `0009_automation_ownership.sql` adds `automation_ownership`,
  keyed by site and target. The target is the finding target of the row on the
  Automations page: the scoped host target for a host or container job, and the
  workflow or repository target for a git row.
- Each row holds an owner, an ISO review date, a short budget note,
  `updated_by` and `updated_at`. An admin sets or clears them from the
  Automations page through `POST /automations/ownership` with the existing
  session and CSRF check. Every change writes one `automation.ownership_changed`
  audit row. Empty fields on all three remove the row. Fields are capped plain
  text, and the page says not to put a secret in them.
- The review state is `no owner` when no owner is set, `overdue` when the date
  is before today or no date is set with an owner, `due soon` when the date is
  today or within 30 days, and `current` otherwise.
- `GET /automations/report.csv` is an admin report for a manager or auditor. It
  lists the group, name, host or server, schedule, model route, finding status,
  owner, review date, review state and budget note of each row, with standard
  CSV quoting and `Content-Disposition: attachment; filename="automations-report.csv"`.
- The finding accept and decision flow is unchanged. Accept the finding with
  the owner as the reason as before.
- Gap: an overdue review is shown on the page and in the CSV report only. No
  finding opens for it, because the hub has no event source for a date that
  passes and a new event kind is out of scope for this slice.
- Follow-up, 2026-12-29: overdue rows now open one `automation.review` finding
  with code `review-due`, with no event kind. It closes when a review date
  today or later is set, or the row has no owner or is gone.

## Next after this slice, 2026-12-28

The review after PRs #118 to #122 put the next work in `docs/ROADMAP.md` under
"Planned work, 2026-12-28". For this lane: an overdue-review finding with a
closure rule, then a design note and offline fixture for reading n8n workflows,
then a design note for runtime proof, then workstation parsers. Self-hosted
runners, workflow secrets, accounts the token cannot see, files inside images
and hosts without a readable Docker socket stay on the gaps list.

## Workstation parsers, 2026-12-29

Dated implementation note. Two host sensor modules read workstation schedules
offline:

- `sensors/host/photophore_host/launchd.py` reads macOS launchd job plists
  (XML and binary). It records the label or file name, plist path, `UserName`
  or file owner, `StartCalendarInterval` and `StartInterval` facts, the
  entrypoint or script path, agent and model signs from `aisigns.py`, and one
  code hash.
- `sensors/host/photophore_host/taskscheduler.py` reads Windows Task Scheduler
  job XML. It records the task name, XML path, principal `UserId`, enabled
  state, trigger facts for calendar, time, logon, boot, idle, event and session
  triggers, the Exec command path, signs and one code hash.

Both modules use `xmlbounded.py`, which enforces input bytes, XML depth,
element count and text length while parsing. Plist depth, entry count, string
length and total text are bounded too, and a binary plist is validated with the
same limits. DOCTYPE internal subsets, entity declarations and external
entities are refused. Malformed, oversized or out-of-range input raises
`PlistError` or `TaskXmlError`; the scan helpers skip that file and keep the
rest.

They never store arguments, environment values, descriptions, prompts, script
contents or file contents. Environment variable names from launchd are scanned
as names only, as for containers. Tests and fixtures are in
`tests/test_workstation_schedules.py` and `tests/fixtures/workstations/`, with
no host or network needed.

The parsers are not enabled in default collection. `automations.scan` sends no
plist or task XML file on Linux, so existing Linux behavior is unchanged. They
are exposed as `scan`, `read_plist` or `read_task`, and `default_paths`, behind
a future macOS or Windows platform pass. Desktop agents are still not read,
and a workstation job is not wired to findings yet until the host sensor runs
on those systems.


## Design notes, 2026-12-29

Dated note. Two design notes cover the next automation steps:

- [Automation platforms](automation-platforms.md) covers the rest of step 3:
  bounded n8n SQLite or loopback API reads, dropping workflow bodies,
  credentials, node names and parameters, and reading entrypoint scripts in
  allowed container bind mounts. Image internals and hosts without a readable
  Docker socket stay on the gaps list.
- [Runtime proof](runtime-proof.md) covers step 4: `automation.call` events
  from host sockets and process evidence, a gateway flow join, explicit
  `not_checked` states, and first-call and new-hour findings. It needs the
  operator to lift the event-kind freeze for `automation.call`.

Neither note adds code, a setting or an event kind.
