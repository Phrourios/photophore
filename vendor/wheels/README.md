# Vendored wheels

The image installs these wheels from this folder, hash-checked against
`requirements.vendor.lock.txt`, with no network access for them.

| Wheel | Source | Licence | SHA-256 |
|---|---|---|---|
| `phrour_exploitgraph-0.3.0-py3-none-any.whl` | ExploitGraph `release/0.3.0`, commit `edc0f72` (Forgejo PR #14), built 2026-12-14 with `uv build --wheel` | Apache-2.0 | `1131a4edf2f044e9047f97959a2ab0598e6a98776e2844128d1a46809665e67b` |

Why vendored: the hub calls `exploit-graph map-products` (ExploitGraph 0.3.0)
since 2026-12-14, and PyPI holds 0.2.1. When 0.3.0 is on PyPI, move the pin
to `requirements.lock.txt` with the PyPI hash and delete this folder.

Rebuild: in an ExploitGraph checkout at the release tag, run
`uv build --wheel --out-dir /tmp/eg-dist .`, copy the wheel here, and put its
`sha256sum` in `requirements.vendor.lock.txt` and this table.
`tests/test_vendor_wheels.py` fails when the two disagree.
