# Proxmox helper script readiness

Status: blocked by eligibility, 2026-12-12. Read-only research; no upstream
pull request opened.

## Answer

Photophore cannot be submitted to the community-scripts Proxmox VE catalogue
yet. New application scripts go to `community-scripts/DevScripts`, not to
`ProxmoxVE`, and they must meet the application requirements. Photophore is
one day old and has 0 GitHub stars. Both hard limits fail now.

Opening the pull request anyway would not get an early review. The current
ProxmoxVE contribution guide says a new script sent there is closed
automatically with a pointer to DevScripts. The DevScripts pull request
template says a submission that does not meet the requirements may be closed
without review.

## Current requirements

From the DevScripts contribution documentation and pull request template,
checked on 2026-12-12:

- The application is at least 6 months old.
- The application is actively maintained.
- The application has 1,000 or more GitHub stars.
- Official release tarballs are published.
- The script is tested on a real Proxmox VE host and an Incus host.
- The script is bare metal. Docker and Docker Compose are not used for
  `ct/` or `install/` application scripts.
- The script uses the shared `core` helpers, not hand-rolled download,
  version or backup code.
- Python applications use `setup_uv`, not `python3 -m venv` or `pip`.
- The pull request contains `ct/<slug>.sh`, `install/<slug>-install.sh` and
  `json/<slug>.json`.
- The pull request template asks for the platform and architecture tests, the
  type of change, the application requirements and an AI-use disclosure.

## Photophore status

Ready:

- The source repository is public at `Phrourios/photophore`.
- The release tag `v0.1.0` exists on Forgejo and GitHub.
- The source install path was tested in a Debian 13 LXC on 2026-12-12.
- The Docker image is public, multi-arch, with SBOM and provenance.
- The hub, ingest, scanner, host sensor and honeypot have a test suite.

Blocked:

- Repository age: created 2026-12-12. Six months is about 2027-06-12.
- Stars: 0 on 2026-12-12. The requirement is 1,000 or more.
- The GitHub release `v0.1.0` is marked pre-release. The helper `update_script`
  uses `check_for_gh_release`, which reads `/releases/latest` and ignores
  pre-releases unless `GH_INCLUDE_PRERELEASE=1` is set.
- No Incus test has been run.
- No DevScripts pull request, issue or Discord testing thread exists.

## Script gaps

The files under `deploy/community-scripts/` are a local test pair, not a
DevScripts-ready submission.

| Gap | Where | What DevScripts expects |
|---|---|---|
| Custom download and checksum | Both install scripts | `fetch_and_deploy_gh_release` and its checksum handling |
| External installer | `install/photophore-install.sh` runs `scripts/install-appliance.sh` | Commands directly in the install script |
| Virtualenv and pip | The external installer | `PYTHON_VERSION="3.13" setup_uv`, then `uv` |
| NMAP installed | `install/photophore-scanner-install.sh` | No NMAP. Use the native scanner path |
| Empty checksum default | Both install scripts | A pinned value or the helper's own release verification |
| No JSON metadata | `deploy/community-scripts/` | `json/photophore.json` and `json/photophore-scanner.json` |
| Missing `_CS_DEFAULT_URL` | Both `ct/` scripts | The DevScripts template line |
| `var_arm64="no"` | Both `ct/` scripts | A tested yes/no decision with a reason |
| No backup in update | `ct/photophore.sh` | `create_backup` and `restore_backup` for configuration |
| No tests from a fork | Local README | PVE and Incus host tests, then the DevScripts CI build |

`bash -n` passes on all four current scripts. `shellcheck` is not installed on
this workstation, so it was not run.

## What to do now

1. Keep the local helper pair for a private Proxmox LXC install. It is not an
   upstream submission.
2. Rewrite the pair to the DevScripts template and add the two JSON records.
   Use the native scanner and remove NMAP from the scanner install.
3. Test on a disposable Proxmox VE container and on Incus. Record the exact
   commands and results.
4. Wait until the repository is at least 6 months old and has 1,000 stars.
   Then fork `DevScripts`, open the pull request, and answer the template
   fields, including the AI-use disclosure.
5. Do not open a new-script pull request against `ProxmoxVE`. It will be
   closed without review.

## Sources

- ProxmoxVE `CONTRIBUTING.md`:
  https://github.com/community-scripts/ProxmoxVE/blob/main/CONTRIBUTING.md
- DevScripts `README.md`:
  https://github.com/community-scripts/DevScripts
- DevScripts `AGENTS.md`:
  https://github.com/community-scripts/DevScripts/blob/main/AGENTS.md
- DevScripts pull request template:
  https://github.com/community-scripts/DevScripts/blob/main/.github/pull_request_template.md
- Contribution documentation:
  https://community-scripts.org/docs/contribution/readme
- Container script template:
  https://community-scripts.org/docs/ct/readme
- Install script template:
  https://community-scripts.org/docs/install/readme
