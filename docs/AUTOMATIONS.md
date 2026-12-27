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

Each job shows its schedule, owner, code file, model route, and the file and
line of each sign. **Built with** is a separate answer: it says if the
repository of the code holds agent files, such as `CLAUDE.md`. "No record" does
not mean that a person wrote the code.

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

## Turn it off

It is on by default from host sensor 0.5.0. Update the hub first. To turn it off,
set this in `/etc/photophore-host-sensor/host.toml`:

```toml
[host]
automations = false
```

## Limits

- It reads Linux hosts with systemd or cron, and running containers when the
  Docker socket is readable. Windows and macOS are not read.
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
