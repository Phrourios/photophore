## Summary

## Linked issue

Closes #

## What changed

## Why

## How you tested it

## Risk and rollback

## Checklist

- [ ] `python -m pytest -q` passes, including the node tests in `tests/js`.
- [ ] `ruff check app sensors sdk` and `mypy` pass if the change touches those paths.
- [ ] New behavior has a test.
- [ ] No privacy invariant or sensor rule is broken, or a design note in `docs/` comes with this change.
- [ ] New outbound calls go through `app/egress.py`.
- [ ] Tests and docs use example addresses and `example.com`, not a real network or person.
- [ ] Docs and comments follow the writing rules in `CONTRIBUTING.md` (plain words, no em dashes).
- [ ] `CHANGELOG.md` has a line in Unreleased if users will notice the change.
- [ ] No AI attribution appears in commits, issues, pull requests or tags.
