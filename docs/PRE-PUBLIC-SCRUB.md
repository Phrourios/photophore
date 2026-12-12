# Pre-public scrub report (2026-12-12)

Internal checklist for the v0.1 launch. Delete this file before the
repository goes public. It names files and lines, not the values found.

Method: `git grep` over the tree and `git log -p --all` over history, for
tailnet names (`ts.net`), personal paths (`/home/`), lab host names, lab
container ids, private address ranges, personal email domains, and secret
shapes (`sk-`, `ghp_`, private key blocks, `key = "..."`, `password = "..."`).
Lab addresses were matched against the lab inventory to tell real hosts from
made-up ones. Git history was not rewritten.

## Secrets

No tokens, API keys, private keys or real passwords were found in the tree
or in history. The only password strings are test fixtures
(`tests/helpers.py:4`, `tests/test_auth_flow.py:4`,
`tests/js/drop-crypto.test.mjs:43`). Commit author and committer email is a
GitHub noreply address. No change needed.

## Must change before public

| File:line | What | Fix |
|---|---|---|
| `docs/PLATFORM.md:215` | Names a lab Proxmox node, the scanner's container id and its real address | Replace with "Deployed as an LXC container, nightly at 03:17" or move to a private ops note |
| `sensors/scanner/scanner.example.toml:5` | `hub_url` is the real address of a lab dev VM | Use `http://192.168.1.10:8421` |
| `sensors/scanner/scanner.example.toml:11` | `scope.include` is the real lab subnet | Use `192.168.1.0/24` |
| `sensors/scanner/scanner.example.toml:17` | `no_probe` example target is the real address of the lab GPU workstation | Use `192.168.1.20` |
| Git history | The values above, and the test addresses below, are in old commits | Publish from a fresh squashed history, or accept that history shows them |

## Should change (real lab addresses tied to real services)

These use the lab's real subnet, and several pair a real host with the
service it runs. Each one alone is minor; together they map the lab. A
single sweep from the lab subnet to `192.168.1.0/24` fixes all of them.

| File:line | What |
|---|---|
| `tests/test_scanner.py:25-26, 36, 54, 75, 81, 274-280, 319-339` | Deny-list example is the real address of a hands-off lab VM |
| `tests/test_scanner.py:154-179, 199-219, 311-332` | Real model box address with its real llama-swap port, real Open WebUI host and port, real host of another service |
| `tests/test_scanner.py:274-279, 301, 309` | Real dev VM address as hub, real scanner container address as sensor source |
| `tests/test_scanner.py:114` | A private model name in a fixture model list |
| `tests/test_ingest.py:28, 38, 46, 95, 123, 167-183, 246` | Lab subnet addresses; one is the model box with its llama-swap port |
| `tests/test_platform_pages.py:34, 41, 55, 78, 96, 100-101` | Lab subnet addresses; one is the real ISP router |
| `docs/PLATFORM.md:139` | Event contract example uses the model box address and llama-swap port |
| `sensors/scanner/README.md:62` | `scope-check` example uses the real lab DNS server |
| `sensors/scanner/photophore_scanner/__main__.py:5` | Same example in the module docstring |
| `templates/sensors.html:73` | Placeholder source addresses are lab hosts |
| `docs/PLATFORM.md:223` | Names an unreleased internal project; check that this is meant to be public |

## Fine as is

| File:line | Why |
|---|---|
| `docs/DEPLOY.md:51` | `<machine>.<tailnet>.ts.net` is a placeholder, not a real tailnet |
| `docs/DEPLOY.md:115` | `/home/you/...` and `you@example.com` are placeholders |
| `sensors/scanner/checks/ai.toml:15-16` | States the service versions fingerprints were checked against; no address |
| `templates/*.html`, tests | All email addresses use `example.com` |

## Fixed in this branch

- `README.md`: rewritten. It no longer tells readers to use a tailnet by
  default and holds no lab details.
- New files (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`,
  `Containerfile`, `compose.yaml`, `.github/`) use `192.168.1.10` as a
  marked example only. `tests/test_packaging.py` fails if any of them gains
  a tailnet name, a personal path, a lab address or a lab container id.
