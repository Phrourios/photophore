# Photophore and git servers

A workflow on GitHub or Forgejo starts a job that no machine of your team
shows. This integration reads git servers with a read-only token: it finds
scheduled workflows that can call a model, records new repositories, records
agent signs in commits, and lists bot accounts with access to a repository.

It never clones a repository, never writes to one, and stores no commit or file
content. Every read is an HTTPS GET through `app/egress.py` with a ledger row.

## Set up

1. Make a read-only credential on each server:
   - GitHub: a fine-grained token with Metadata read and Contents read for the
     organization or user.
   - Forgejo: a token with `read:repository`.
2. Set the host environment of the hub unit. The values are read from the
   environment only; the web interface does not show them and the database
   never stores them.

    | Variable | Use |
    |---|---|
    | `PHOTOPHORE_GIT_GITHUB_OWNER` | GitHub organization or user |
    | `PHOTOPHORE_GIT_GITHUB_TOKEN` | GitHub read-only token |
    | `PHOTOPHORE_GIT_FORGEJO_URL` | Forgejo origin, `https` only, such as `https://forgejo.example` |
    | `PHOTOPHORE_GIT_FORGEJO_OWNER` | Forgejo organization or user |
    | `PHOTOPHORE_GIT_FORGEJO_TOKEN` | Forgejo read-only token |

   Configure GitHub, Forgejo or both. One token belongs to one server. An
   origin with a user name, password, query or fragment is refused.
3. On the appliance, `photophore-integrations.timer` runs
   `scripts/run_integrations.py` once an hour. It calls this integration with
   the other registered integrations:

    ```sh
    python3 scripts/run_integrations.py git
    ```

   A run from the **Connectors** page uses the same code.
4. Open **Connectors** to see the configured servers and the last sync.

The egress allowlist holds `api.github.com` and the host of each configured
Forgejo origin. Any other host is refused and the refusal is in the ledger.

## What it reads

| Read | Source | Event | Finding |
|---|---|---|---|
| Scheduled workflows that can call a model | Workflow YAML on the default branch | `git.workflow` | `ai-automation` on `owner/repo:workflow` |
| A changed model sign or schedule | The workflow file when its signs or schedule change | `git.workflow` | same, one event for the change |
| New repositories | Repository list, newest push first | `git.repo` | `ai-automation` (low) until someone claims it |
| Agent signs in commits | Newest commits on the default branch | `git.commit` | recorded only; never "AI wrote this" |
| Bot accounts with access | Repository collaborators | `git.bot` | low, with the account and its access |

### Workflows

The integration reads workflow files from `.github/workflows` on GitHub, and
from `.forgejo/workflows` or `.gitea/workflows` on Forgejo. The signs are the
same code signs as the host sensor, imported from
`sensors/host/photophore_host/aisigns.py`: a model SDK import, a provider
address, a call to a local model endpoint, or a command that starts an agent
such as Claude Code or Codex. A workflow that starts a coding agent counts as
`agent`, with the same words as the Automations page.

A workflow that has a `schedule` trigger with one or more `cron` entries and a
model sign opens one finding per job. A workflow with no sign is listed as
"no sign found". When the model sign or the cron schedule changes, one
`git.workflow` event is sent for that change. Removing the schedule, removing
the last model sign or deleting the workflow closes the finding by itself.

The first pass records the repository list without sending `git.repo` events.
A later pass sends one event for each repository that is new since the
baseline, and one removal event for a repository that is gone. The repository
finding closes when the repository is removed, or when a person claims it
with an accepted decision.

### Commit signs

Commit signs are strings taken from the commit as written: agent trailers such
as `Co-authored-by: Claude <noreply@anthropic.com>`, known bot authors, and
`Generated with` footers that name an agent. A message that mentions an agent
in prose is not a sign. Only the sign strings and the commit SHA are stored;
the commit message is not stored.

### Bot accounts

The integration reads collaborators for each repository. An account whose
login, name or type names a bot or machine account and whose access is write,
maintain or admin opens one low finding. The event names the account and its
access. Accounts the token cannot see are not listed.

## Data shape

Every event names `server`, `origin`, `repository` and `ref`. The workflow
event adds `workflow`, `file`, `schedule`, `schedules`, `scheduled`, `ai_use`,
`routes`, `signs` (with `file` and `line`), `open_permissions`, `sha256` and
`removed`. Commit events add the commit SHA and the `signs` strings. Bot events
add `account` and `access`.

No commit message, file content or diff is stored. Only paths, hashes, line
numbers and sign strings are kept.

## Limits

- A pass stops early when a rate limit header reports no remaining calls, or
  when it reaches the request cap. The next timer tick resumes from the last
  repository. Each response is capped at 2 MiB, each workflow file at 256 KiB,
  each pass reads at most 24 workflow files, and it keeps the 50 newest
  repositories by push date.
- Each endpoint has its own ETag, so an unchanged response costs one 304.
- It does not cover self-hosted runners, secrets in workflow files, jobs
  outside git, or accounts the token cannot see.
- A workflow that asks a model through a generic HTTP client with no sign is
  reported as "no sign found".
- The Automations page shows the last run of a scheduled workflow when the
  token can read the Actions or Runs API.
- The appliance service unit allows network access so the integration can
  reach configured git servers. The egress allowlist still refuses every host
  that is not `api.github.com` or a configured Forgejo origin.
