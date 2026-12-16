# Photophore Proxmox helper scripts

Two pairs in the 2026 community-scripts layout. A `ct/` script describes the
application, and the shared engine in `community-scripts/core` builds the
container and runs the matching `install/` script inside it.

| File | What it installs |
|---|---|
| `ct/photophore.sh`, `install/photophore-install.sh` | Hub and ingest in one LXC: Debian 13, 1 core, 512 MB RAM, 4 GB disk, unprivileged |
| `ct/photophore-scanner.sh`, `install/photophore-scanner-install.sh` | Scanner in its own LXC: Debian 13, 1 core, 256 MB RAM, 2 GB disk, unprivileged |

`photophore.png` is the 512 px catalog icon, the same mark as the hub favicon.
The current `ct/` and `install/` layout has no icon field, so the catalog site
needs the image submitted with the script entry, not a variable.

Both install halves download the same release tarball, verify it when
`PHOTOPHORE_SHA256` is set, and run the code from the release. The hub path
runs `scripts/install-appliance.sh`, the same installer that was validated in
a real LXC on 2026-12-12.

The scanner install copies the package and the systemd units, writes a
commented `/etc/photophore-scanner/scanner.toml` with scope `192.168.1.0/24`
and deny `192.168.1.184`, and stops. It never writes a key and never starts
the timer. The installer prints the five next steps: register the scanner on
the hub, copy the hub CA file, paste the key, set `hub_url` and the scope,
then `systemctl enable --now photophore-scanner.timer`.

## Test from a branch

The engine resolves `ct/` and `install/` separately. A `ct/` script fetched
with `curl` cannot tell the engine where it came from, so set the scripts base
explicitly. Run this on a Proxmox VE host:

```sh
export REPO=https://raw.githubusercontent.com/Phrourios/photophore/<branch>/deploy/community-scripts
COMMUNITY_SCRIPTS_URL="$REPO" \
  bash -c "$(curl -fsSL "$REPO/ct/photophore.sh")"
```

The same command with `ct/photophore-scanner.sh` tests the scanner pair.
`COMMUNITY_SCRIPTS_CORE_URL` overrides the engine too, but this pair is written
against production `core`, so leave it unset unless you test a `core` change.

From a local checkout, with the `core` repository next to it, the engine finds
both roots by itself:

```sh
bash /path/to/deploy/community-scripts/ct/photophore.sh
```

For a local release tarball, edit `RELEASE_URL` in the install script on the
branch you test. The `PHOTOPHORE_RELEASE_URL` and `PHOTOPHORE_SHA256`
variables are read inside the container. The engine exports only a fixed list
of host variables through `lxc-attach`, so setting them on the host does not
reach the install script. To test them by hand, run the install inside the
container:

```sh
pct exec <ctid> -- bash -c 'PHOTOPHORE_RELEASE_URL=http://192.168.1.10:8000/v0.1.0.tar.gz \
  PHOTOPHORE_SHA256=<sha> bash /root/photophore-install.sh'
```

What to check after a run:

- the hub answers on `https://127.0.0.1:8420/setup` from inside the container with its CA file trusted;
- `photophore.service` and `photophore-ingest.service` are active;
- `/etc/photophore/photophore.env` holds the container address as
  `PHOTOPHORE_INGEST_BIND`;
- the scanner CT has no `/etc/photophore-scanner/key` and no enabled timer;
- `systemctl is-enabled photophore-scanner.timer` prints `disabled`.

## Readiness, 2026-12-12

These scripts are a local test pair. They are not ready for an upstream
pull request. The blocker is eligibility, not only code.

- New application scripts go to `community-scripts/DevScripts`, never to
  `ProxmoxVE`. A new-script pull request against `ProxmoxVE` is closed
  without review.
- DevScripts requires an application at least 6 months old, actively
  maintained, with 1,000 or more GitHub stars and official release tarballs.
  Photophore was created on 2026-12-12 and has 0 stars on that date.
- The application must be tested on a real Proxmox VE host and an Incus host.
- The pair must use the `core` helpers, `setup_uv` for Python, a
  `json/<slug>.json` record, and no Docker, NMAP or external installer.

Read `research/2026-12-12-proxmox-helper-readiness.md` for the full gap list
and sources. Do not open the upstream pull request until the eligibility
limits pass.

## Before the DevScripts PR

These steps remain after eligibility passes. They do not remove the age and
star requirements.

1. Keep the repository public and the release tarball stable. `v0.1.0` is
   currently marked pre-release on GitHub; DevScripts expects a normal
   release, or `GH_INCLUDE_PRERELEASE=1` in the update check.
2. Rewrite both install scripts to the DevScripts template. Use
   `fetch_and_deploy_gh_release`, `setup_uv` and `uv`; do not run
   `scripts/install-appliance.sh` from the tarball. Do not install NMAP; use
   the native scanner path.
3. Add `json/photophore.json` and `json/photophore-scanner.json` with the
   name, slug, categories, type, platforms, resources, ports, repository,
   logo, description and notes.
4. Add `_CS_DEFAULT_URL` and the current `_cs_boot` lines to both `ct/`
   scripts. Confirm `var_arm64` from a real arm64 test, not by assumption.
5. Add `create_backup` and `restore_backup` around the hub update so
   `/etc/photophore` and `/var/lib/photophore` survive.
6. Confirm the resource defaults still match the validated LXC: hub 1 core,
   512 MB, 4 GB; scanner 1 core, 256 MB, 2 GB; both Debian 13 and
   unprivileged.
7. Run `shellcheck` on all files, `bash -n`, and a real install, update and
   rollback on Proxmox VE and Incus. Record the commands and results in the
   pull request.
8. Confirm the `Source:` line, the MIT license line and `var_tags` are right.
   Remove any local path, host name or lab address from the scripts.
9. Fork `DevScripts`, open the pull request with the three files per app,
   and fill the template, including the AI-use disclosure. Maintainers
   promote accepted scripts to `ProxmoxVE`.

`update_script` in both `ct/` scripts follows the latest GitHub release through
`check_for_gh_release` and `fetch_and_deploy_gh_release`. The install halves
pin `v0.1.0` by default, so remember to bump the default URL when the release
moves.

## Release and sha256 steps

1. Finish `docs/RELEASE.md`. Tag the commit with a signed annotated tag:

   ```sh
   git tag -s -a v0.1.0 -m "Photophore 0.1.0"
   git tag -v v0.1.0
   ```

2. Compute the checksum on the exact archive URL the scripts use:

   ```sh
   URL=https://github.com/Phrourios/photophore/archive/refs/tags/v0.1.0.tar.gz
   curl -fsSL -4 "$URL" -o /tmp/photophore-v0.1.0.tar.gz
   sha256sum /tmp/photophore-v0.1.0.tar.gz
   ```

3. Download it again and compare, before you write the number anywhere:

   ```sh
   curl -fsSL -4 "$URL" | sha256sum
   ```

4. Put the checksum in the install scripts as the `PHOTOPHORE_SHA256` default
   and add the same value to the release page.

GitHub archive tarballs are generated on demand. Their bytes can change if
GitHub changes its archive tooling, and a moved tag changes them at once. If
a published tag must never move, attach the tarball that was checked to the
release and keep the pinned URL and checksum in sync with it. Re-run the
checksum step after any retag, and never reuse a checksum across tags.
