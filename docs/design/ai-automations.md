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
| 2. Git server | Scheduled workflows that call a model, new repositories, agent commit signatures and bot accounts, from Forgejo and GitHub with a read-only token | Next |
| 3. Containers | Jobs and model routes in running containers, and automation platforms such as n8n | Planned |
| 4. Runtime proof | Tie a cloud call to the job that made it, from the sockets of the host. Alert when a job calls a model for the first time or at a new hour | Planned |
| 5. Workstations | macOS launchd, Windows Task Scheduler, desktop agents | Planned |
| 6. Ownership | An owner and a review date for each job, a budget, and a report for a manager or an auditor | Planned |

Step 2 is next because a workflow file on a git server is the usual way for a
team to start a job that no machine of theirs shows.

## First results

One pass over two Linux machines on 2026-12-23 took about 0.2 seconds each and
listed 41 and 42 jobs. The first version was wrong in two ways, and both are now
tests: it skipped units that are linked from a project folder, and it reported
"no sign" for a service whose shell script changed folder before it started
Python. Most "no sign" results on the second machine were then compared with a
text search of the job's main script, and they agreed.
