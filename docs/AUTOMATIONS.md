# Automations

A job that starts an AI model at 3 a.m. is easy to build and hard to notice. The
**Automations** page lists what starts by itself on your machines and answers
one question for each job: does it need a model when it runs, or did AI only
help to write it?

This page describes release 0.5.0, which is not published yet. Photophore 0.4.1
does not have the Automations page.

## What you see

| Group | Meaning |
|---|---|
| Starts an agent | The code starts a coding agent, such as Claude Code or Codex |
| Can call a model | The code loads a model SDK or uses a model API path |
| Serves a model | The job gives a model to other programs |
| Names a provider | A provider's address or key name is in the code, with no call found |
| Could not tell | A part of the code could not be read. The page says which part |
| No sign found | The files that were read show no use of a model |

Each job shows its schedule, the account it runs as, code file, model route,
and the file and line of each sign. **Built with** is a separate answer: it says
if the repository of the code holds agent files, such as `CLAUDE.md`. "No
record" does not mean that a person wrote the code.

## How it works

Two reads feed this page. The [host sensor](sensors/host.md) reads schedules
and code on each machine, and running containers over the local Docker unix
socket. The [git server integration](integrations/git-server.md) reads
scheduled workflows on GitHub and Forgejo with a read-only token.

The host sensor reads the schedules, not the traffic. A nightly job is silent
all day, and its timer is still there.

1. It lists systemd services and timers, cron tables, and the schedules that
   Claude Desktop and Hermes keep for themselves.
2. It opens the script of each job and the local files that it loads, up to 40
   files.
3. It sends names, paths, line numbers and one hash. It sends no code, command
   line, prompt or key.
4. When Docker is enabled, it reads running containers over the unix socket:
   container name, image, label names, compose project, entrypoint and command
   signs, environment variable names only, and schedule labels or mounted
   crontab, systemd and script paths only. A container with a model sign is
   listed under **Containers**. It never stores env values, secrets or file
   contents.

It runs none of the code. When it cannot follow a step, such as a file inside a
container image, a compiled program or another machine, the answer is "could
not tell". When the Docker socket is missing or unreadable, the containers gap
stays on the page and the answer is not clean.

The git server integration reads workflow YAML on the default branch and uses
the same code signs. A scheduled workflow that starts an agent or calls a model
is listed under **Git server workflows** with its cron schedule, signs and, when
the token can read the Actions or Runs API, its last run. A repository with no
workflow stays a repository, not a job. It never clones a repository and stores
no commit message or file content. Commit signs are recorded strings only, and
never a claim that AI wrote the code.

The host sensor includes bounded parsers for macOS launchd plists and Windows
Task Scheduler XML in `sensors/host/photophore_host/launchd.py` and
`taskscheduler.py`. They produce the same job records and code signs as the
Linux collectors. They are not enabled in default collection on Linux until a
host sensor runs on macOS or Windows.

## Findings

An active job that starts an agent or can call a model opens one finding. For
a host job or a running container, the finding is `ai-automation` on the job
target. For a workflow, the finding is `ai-automation` on
`owner/repo:workflow`. A new repository opens one `ai-automation` low finding
until someone claims it. That finding closes when the repository is removed
from the server or accepted with a decision.

| Severity | When |
|---|---|
| High | It starts an agent with the permission prompts off |
| Medium | It starts on a schedule or an event, with no person present |
| Low | It is always on, such as a running container with no schedule fact |

Find the owner, then accept the finding with the owner as the reason. The page
shows that reason beside the job. The finding closes by itself when the job is
off, gone or shows no use of a model.

A job that ran for months without a model and then gets one opens a finding at
the next pass.

## Ownership, review dates and the report

Each row for a host job, running container, git workflow or git repository can
carry three fields: an owner, a review date and a short budget note. Open
**Set owner** on the row to save or clear them. The target of the row is the
finding target, so the record matches the finding for the same job or
repository.

| Review state | Meaning |
|---|---|
| `no owner` | No owner is set for the row |
| `overdue` | The review date is before today, or the row has an owner and no review date |
| `due soon` | The review date is today or within 30 days |
| `current` | The review date is more than 30 days away |

Every save or clear writes one audit row with the action
`automation.ownership_changed`. The fields are plain short text: the owner is
at most 80 characters, the budget note at most 200 characters, and the review
date must be an ISO date, `YYYY-MM-DD`. Do not put a password, token or other
secret in any of the three fields.

The finding decision flow is unchanged. Accept the finding with the owner as
the reason, and the page shows that reason beside the job.

A manager or auditor can download `/automations/report.csv`. The route needs a
signed-in admin and sends a file named `automations-report.csv`. The columns
are `Group`, `Name`, `Host or server`, `Schedule`, `Model route`,
`Finding status`, `Owner`, `Review date`, `Review state` and `Budget note`.
The CSV uses standard quoting, and it holds no sensor key, setting or other
secret.

An overdue review also opens one finding for the row. The next section says
when it opens and closes.

## Review-due findings, 2026-12-29

Dated note. A row whose review state is `overdue` opens one finding. The
finding has kind `automation.review` and code `review-due` on the row target.
It covers host jobs, running containers, git workflows and git repositories
that the Automations page lists. A row with no owner stays `no owner` and opens
no finding. The finding is medium severity.

The finding closes by itself when a review date today or later is set for the
row, when the owner is cleared, or when the row is gone from the Automations
page. The decision flow is unchanged: accept the finding with the owner and the
review as the reason.

## Turn it off

It is on by default from host sensor 0.5.0. Update the hub first. To turn it off,
set this in `/etc/photophore-host-sensor/host.toml`:

```toml
[host]
automations = false
```

## Limits

- It reads Linux hosts with systemd or cron, and running containers when the
  Docker socket is readable. macOS launchd and Windows Task Scheduler parsers
  are built with offline fixtures but are not enabled in default collection
  yet, so Windows and macOS are not read.
- Inside a container it reads config and command signs only: entrypoint, command,
  labels, environment names and mount paths. It does not read files or code
  inside a container image, so a model call only in a script in the image is
  missed.
- n8n and other automation platforms inside containers are not read yet.
- It does not read cloud agents. The git server integration reads scheduled
  workflows on GitHub and Forgejo when a read-only token is configured;
  self-hosted runners, secrets in workflow files and accounts the token cannot
  see stay on the gaps list.
- "Can call a model" describes the code. One job can hold code that it never
  uses. **Seen calling** means that the
  [AI activity sensor](sensors/ai-activity.md) saw a call in the last 7 days.
- It does not open installed packages. A model call inside a package is missed
  when no other sign is in the code.
- A person who hides a job on purpose can do so.
