# Release checklist

Run this before a public release. Work in a clean clone of the public history,
not in a lab working tree. Do not push until every step passes.

## 1. Clean the tree and the history

- Publish from a squashed history. Create an orphan branch or a new repository
  from the reviewed tree, with one commit or a small set of reviewed commits.
  No lab branch, worktree, stash or old commit goes public.
- Sweep the working tree and the source history for lab data: internal
  hostnames, tailnet names, real public addresses, private paths, environment
  files, container ids, API keys, tokens, private keys, captures and databases.
- Check the tracked tree:

  ```sh
  git status --short
  git ls-files | grep -E '(^|/)(data|drops?|captures?)/|\.env$|\.pem$|\.key$'
  git grep -nE 'BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|api[_-]?key|secret|token'
  ```

- Check the history as well as the tree:

  ```sh
  git log -p --all | grep -nE 'BEGIN (RSA|OPENSSH|EC) PRIVATE KEY|ts\.net|/home/[a-z]+/'
  ```

- If a real secret appears, remove it from the squashed tree and rotate it.
  A rewrite of the private history is not enough once a key has been exposed.
- Confirm `git ls-files` has no `data/`, captures, dumps, `.env` or local
  configuration.

## 2. Docs

- Run the offline docs checks:

  ```sh
  python -m pytest tests/test_docs_links.py -q
  ```

  This checks relative links, em dashes, AI vocabulary, example addresses
  and remote image or font references.
- Read [INDEX.md](INDEX.md) and confirm every listed document exists and the
  one-line descriptions still match.
- Confirm README links to [INDEX.md](INDEX.md) and to SUPPORT.md.

## 3. Tests

- Full suite:

  ```sh
  python -m pytest -q -rs
  ```

- Node tests, both files:

  ```sh
  node tests/js/sanitize.test.mjs
  node tests/js/drop-crypto.test.mjs
  ```

- CI is green on Python 3.12 and 3.13, with Node 24 present. Check the matrix
  in `.github/workflows/ci.yml` after the release commit.

## 4. Container

- Build the image:

  ```sh
  podman build -t photophore:0.1.0 -f Containerfile .
  ```

- Run it through `compose.yaml` and check:
  - the hub answers on `127.0.0.1:8420`;
  - the ingest app answers on `127.0.0.1:8421`;
  - the process runs as a non-root user;
  - data lands in the `photophore-data` volume;
  - the capability drops and `no-new-privileges` are in effect.
- Stop the stack and remove the test volume.

## 5. Version and changelog

- Set the release version in `pyproject.toml` and in the README badge or text.
- Move the changelog entry from `## [Unreleased] - 0.1.0` to
  `## [0.1.0] - YYYY-MM-DD`, with the actual release date.
- Check that the version in `pyproject.toml`, the tag and the changelog agree.

## 6. Signed release

- Create a signed annotated tag with a maintainer key:

  ```sh
  git tag -s -a v0.1.0 -m "Photophore 0.1.0"
  git tag -v v0.1.0
  ```

- Build the image for the release and sign its digest with cosign:

  ```sh
  cosign sign <registry>/photophore@sha256:<digest>
  cosign verify <registry>/photophore@sha256:<digest>
  ```

- Write `SHA256SUMS` for the source archive, the image digest and any
  attached files. Sign the checksum file:

  ```sh
  gpg --armor --detach-sign SHA256SUMS
  gpg --verify SHA256SUMS.asc SHA256SUMS
  ```

## 7. Publish and verify

- Push the release commit and the signed tag.
- Create the release page with the changelog entry, the checksums and the
  signature. State the supported Python versions and the container digest.
- Download the published files again and check the signatures and checksums.
- Pull the public image and start it once. If a step fails, mark the release
  as a draft and fix it before you announce.

## 8. Refreshing the dependency locks

The container and CI install from the hash-pinned locks, never from
`requirements.txt`. Refresh them when you add or bump a dependency.

1. Set the new exact versions in `requirements-input.txt` (runtime) and
   `pytest-input.txt` (dev).
2. Regenerate both locks:

   ```sh
   uv pip compile requirements-input.txt --generate-hashes \
       --python-platform linux --python-version 3.13 \
       -o requirements.lock.txt
   uv pip compile requirements-input.txt pytest-input.txt --generate-hashes \
       --python-platform linux --python-version 3.13 \
       -o requirements-dev.lock.txt
   ```

3. Update the lower bounds in `requirements.txt` to match.
4. Prove the locks install:

   ```sh
   uv venv --seed --python 3.13 /tmp/photophore-lockcheck
   /tmp/photophore-lockcheck/bin/python -m pip install --require-hashes \
       -r requirements.lock.txt
   /tmp/photophore-lockcheck/bin/python -m pip install --require-hashes \
       -r requirements-dev.lock.txt
   rm -rf /tmp/photophore-lockcheck
   ```

5. Audit the new set before you commit:

   ```sh
   pip-audit -r requirements.lock.txt
   ```

6. Run the full test suite, then commit the locks, the input files and
   `requirements.txt` together. Never edit a lock by hand.
