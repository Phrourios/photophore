## What changed

## Why

## How you tested it

## Checks

- [ ] `python -m pytest -q` passes, including the node tests in `tests/js`.
- [ ] New behavior has a test.
- [ ] No privacy invariant or sensor rule is broken, or a design note in `docs/` comes with this change.
- [ ] New outbound calls go through `app/egress.py`.
- [ ] Tests and docs use example addresses and `example.com`, not a real network or person.
- [ ] Docs and comments follow the writing rules in `CONTRIBUTING.md` (plain words, no em dashes).
- [ ] `CHANGELOG.md` has a line if users will notice the change.
