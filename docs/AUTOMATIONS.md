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

The [host sensor](sensors/host.md) reads the schedules, not the traffic. A
nightly job is silent all day, and its timer is still there.

1. It lists systemd services and timers, cron tables, and the schedules that
   Claude Desktop and Hermes keep for themselves.
2. It opens the script of each job and the local files that it loads, up to 40
   files.
3. It sends names, paths, line numbers and one hash. It sends no code, command
   line, prompt or key.

It runs none of the code. When it cannot follow a step, such as a container, a
compiled program or another machine, the answer is "could not tell".

## Findings

An active job that starts an agent or can call a model opens one finding.

| Severity | When |
|---|---|
| High | It starts an agent with the permission prompts off |
| Medium | It starts on a schedule or an event, with no person present |
| Low | It is always on |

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

- It reads Linux hosts with systemd or cron. Windows and macOS are not read.
- It does not read jobs in containers, CI workflows or cloud agents. The page
  lists these gaps under **Where nobody is watching**.
- "Can call a model" describes the code. One job can hold code that it never
  uses. **Seen calling** means that the
  [AI activity sensor](sensors/ai-activity.md) saw a call in the last 7 days.
- It does not open installed packages. A model call inside a package is missed
  when no other sign is in the code.
- A person who hides a job on purpose can do so.
