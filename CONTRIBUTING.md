# Contributing to Photophore

Photophore runs on home networks and holds private data. Every change is
reviewed, tested and explained.

## Before you start

- Read [.github/TRIAGE.md](.github/TRIAGE.md) for labels, issue triage and review flow.
- Read [docs/DESIGN.md](docs/DESIGN.md) (privacy modules and invariants)
  and [docs/PLATFORM.md](docs/PLATFORM.md) (hub, ingest app, sensors).
- A change that breaks an invariant or a sensor rule needs a design note in
  those docs first. Open an issue to discuss it.
- For anything larger than a bug fix, open an issue first.
- Security problems go through [SECURITY.md](SECURITY.md), never a public
  issue.

## Development setup

Requirements: Python 3.12 or newer, and Node.js 20 or newer for the browser
crypto tests.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

The full test command before a pull request is `python -m pytest -q`. It runs
the Python suite and the node tests when `node` is on the path. To run the node
files on their own:

```sh
node tests/js/sanitize.test.mjs
node tests/js/drop-crypto.test.mjs
```

The suite includes node tests under `tests/js/` for the browser crypto and
sanitize code. pytest runs them and skips them when `node` is not on the
path. CI runs them, so install Node.js before you push.

Run the hub locally with `scripts/run.sh` (127.0.0.1:8420). Set
`PHOTOPHORE_DATA` to a scratch directory if you do not want to touch
`data/`.

## Rules for code

- Standard library first. A new dependency needs a reason in the pull
  request. The scanner sensor uses the standard library only.
- Outbound calls from the server go through `app/egress.py`. A test fails
  the build when another module imports `httpx`.
- The ingest app writes through `app/platform_store.py` only. A test fails
  when it imports other table modules, routers or auth code.
- Text a remote host or an attacker controls goes only in `raw_*` fields of
  an event's `data`, never in `summary` or `target`.
- Scanner checks use read-only GET paths. Never add a probe that pulls,
  loads, generates or deletes anything.
- Tests and examples use example addresses (for example `192.0.2.0/24`,
  `192.168.1.0/24`) and `example.com`, never a real network or person.
- Add a test that proves each new behavior.

## Rules for writing

Docs, comments, commit messages and UI text follow the same rules:

- Plain words and short sentences. Active voice. Say what it does or give
  the number.
- No em dashes. Use a colon, a comma, parentheses or a new sentence.
- No emojis and no marketing words. Name the thing and what it does.
- Do not claim a protection or detection the code does not have. If a test
  does not show it, do not write it.

## Pull requests

1. Fork, then branch from `master`.
2. Keep each pull request to one logical change.
3. Run `pytest -q` before you push. CI runs it on Python 3.12 and 3.13.
   Run `ruff check app sensors sdk` and `mypy` when you touch those paths.
4. Say what changed, why, and how you tested it. The pull request template
   lists the checks.
5. Add a line to the Unreleased section of [CHANGELOG.md](CHANGELOG.md)
   when users will notice the change.

## Commit messages

- Imperative subject line, 72 characters or fewer: `scanner: add vLLM
  version check`.
- The body says why, not only what.
- No AI attribution. Do not add `Co-Authored-By` trailers for an assistant,
  "Generated with" lines or robot footers to commits, pull requests, issues
  or tags.

## License

By contributing, you agree that your contribution is licensed under the
Apache License 2.0, the same as the project. See [LICENSE](LICENSE).
