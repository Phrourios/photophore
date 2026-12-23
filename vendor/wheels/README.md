# Vendored wheels

The image installs these wheels from this folder, hash-checked against
`requirements.vendor.lock.txt`, with no network access for them.

| Wheel | Source | Licence | SHA-256 |
|---|---|---|---|
| `phrour_exploitgraph-0.4.0-py3-none-any.whl` | PyPI `phrour-exploitgraph` 0.4.0, tag `v0.4.0`, commit `468036f`, downloaded 2026-12-23 | Apache-2.0 | `860f605e00b5f1366c9a7e9c5c68b3f65720aa33bbbb7d7e43d5c64267061932` |

Why vendored: the image then installs ExploitGraph with no network access. The
wheel is the PyPI file, unchanged.

Update: run `pip download --no-deps --only-binary :all: phrour-exploitgraph==X.Y.Z`,
copy the wheel here, and put its
`sha256sum` in `requirements.vendor.lock.txt` and this table.
`tests/test_vendor_wheels.py` fails when the two disagree.
