# Issue and pull request triage

This guide covers how maintainers classify issues, review pull requests and
use the repository automation. Everyone can use the same labels and steps.
Security reports follow [SECURITY.md](../SECURITY.md) and stay private.

## Where reports go

- Bugs, feature requests, scanner check reports, documentation problems
  and usage questions use the forms in [ISSUE_TEMPLATE](ISSUE_TEMPLATE/config.yml).
  Blank issues are disabled.
- Security vulnerabilities go through [SECURITY.md](../SECURITY.md). Do not
  move a private report to a public issue.
- Support details and what to include are in [SUPPORT.md](../SUPPORT.md).

## Labels

The label definitions live in [labels.json](labels.json). The `labels`
workflow creates or updates every label in that file after a push to `master`
or a manual run. Edit the JSON file, not the label settings on GitHub, when
a label needs a new color or description.

| Group | Labels | Use |
|---|---|---|
| Type | `bug`, `enhancement`, `documentation`, `scanner-check`, `dependencies` | What kind of report or change it is. Keep one main type. |
| Status | `needs-triage`, `needs-info`, `needs-repro`, `confirmed`, `blocked` | Where the report sits in triage. |
| Area | `area: hub`, `area: web`, `area: scanner`, `area: sensors`, `area: integrations`, `area: fleet`, `area: sdk`, `area: ci`, `area: container` | The part of the repository that owns the change. |
| Priority | `priority: high`, `priority: medium`, `priority: low` | Order of work after triage. |
| Community | `good first issue`, `help wanted`, `question`, `accessibility` | Entry points for contributors and reports that need a specialist. |
| Close | `duplicate`, `invalid`, `wontfix` | Why an issue was closed without a code change. |

### Priority

- `priority: high`: blocks the hub, a sensor, an install or an upgrade, causes
  data loss, or fixes a security regression. Aim for the current release.
- `priority: medium`: wrong result, missing check or a change that belongs in
  the current release cycle. Schedule after high items.
- `priority: low`: documentation polish, small enhancements and backlog
  items with a workaround.

Priority does not replace the response targets in [SECURITY.md](../SECURITY.md)
for private reports.

## Triage flow

1. **New issue.** The `triage` workflow adds `needs-triage` when an issue is
   opened or reopened. The issue form supplies the component, version and
   reproduction steps. The `labeler` workflow does not run on issues.
2. **First read.** Check that the report is not a security problem. If it is,
   ask the reporter to use private reporting, remove public exploit details
   and close the public issue with a short note.
3. **Classify.** Add one area label and the type label if the form missed it.
   Ask for missing details with `needs-info` or a minimal case with
   `needs-repro`. Adding either label removes `needs-triage` through the
   `triage` workflow.
4. **Confirm.** Reproduce the problem or accept the request, then add
   `confirmed`, set `priority: high`, `priority: medium` or `priority: low`,
   and remove `needs-info` or `needs-repro` when they no longer apply.
   `blocked` means an external dependency or a design decision must land
   first; say what blocks it in a comment.
5. **Close without code.** Use `duplicate` with a link to the earlier issue,
   `invalid` for reports outside the project, or `wontfix` with the reason.
   Closing an issue removes a leftover `needs-triage` label.
6. **Hand off.** Add `good first issue` when the scope is clear and the test
   plan is written. Add `help wanted` when a maintainer will review but does
   not have time to build it. Link the pull request to the issue.

## Pull request flow

- The `labeler` workflow runs on `pull_request_target` and applies area,
  documentation and dependency labels from [labeler.yml](labeler.yml).
  When a path no longer matches the pull request, its label is removed.
  Manual labels such as `good first issue` stay.
- The `CI` workflow runs tests on Python 3.12 and 3.13, ruff and mypy. The
  `security` workflow runs pip-audit on the runtime lock, ruff bandit rules
  and gitleaks over the full history. `CodeQL` scans Python and
  JavaScript/TypeScript. `dependency-review` checks changed dependencies and
  fails on a high or critical advisory. `OpenSSF Scorecard` publishes supply
  chain results on pushes and each week.
- Review one logical change at a time. Check the pull request template
  boxes, the test plan and the writing rules in
  [CONTRIBUTING.md](../CONTRIBUTING.md). Ask for a design note in `docs/`
  when a change touches a privacy invariant, sensor scope, an outbound call
  or a signed event contract.
- A change that adds a dependency needs its reason, the lock refresh from
  `docs/RELEASE.md` and a test. Dependabot pull requests for GitHub Actions
  use the `dependencies` and `area: ci` labels and follow the same review.
- Merge after the required checks pass. When a release is due, follow
  [docs/RELEASE.md](../docs/RELEASE.md).

## Response goals

These are goals for a pre-1.0 project, not a support contract.

- First response or triage on a public issue: 5 business days.
- Pull request first review: 7 business days.
- Private security reports follow the targets in
  [SECURITY.md](../SECURITY.md).

## Automation files

- [labels.json](labels.json) and [workflows/labels.yml](workflows/labels.yml)
  keep label names, colors and descriptions in sync.
- [workflows/triage.yml](workflows/triage.yml) adds and removes
  `needs-triage`.
- [labeler.yml](labeler.yml) and [workflows/labeler.yml](workflows/labeler.yml)
  apply labels from changed paths.
- [dependabot.yml](dependabot.yml) groups weekly GitHub Actions updates.
- [workflows/ci.yml](workflows/ci.yml),
  [workflows/security.yml](workflows/security.yml),
  [workflows/codeql.yml](workflows/codeql.yml),
  [workflows/dependency-review.yml](workflows/dependency-review.yml) and
  [workflows/scorecard.yml](workflows/scorecard.yml) run the checks.

If an automation job fails, fix the workflow or the file it reads in the same
change. Do not edit labels or rules only in the GitHub UI.
