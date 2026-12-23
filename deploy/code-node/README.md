# Photophore code node

A code node is a developer or build machine that runs PhrourRepograph and
reports to a Photophore hub on the LAN. It pushes the declared inventory and
reach documents, never source code. The full description is
`docs/FLEET.md`.

## Needs

- PhrourRepograph 0.4.0 or later (`pipx install "phrour-repograph>=0.4.0"`):
  0.3.3 and older have no `declared` command, and the sync stops with
  "declared failed".
- `photophore_sdk` from this repository (`pip install ./sdk`).
- Python 3.12 or later, and network access to the hub's ingest port.

## Set up

1. On the hub's Fleet page, make a join token with role `code`, the team,
   and this machine's address in "May join from".
2. On this machine, with `photophore_sdk` installed (`pip install ./sdk`):

   ```sh
   PHOTOPHORE_JOIN_TOKEN=ppj_... python3 -m photophore_sdk node join \
       --hub https://hub.lan:8421 --name dev-alice --ca-file hub-ca.crt.pem
   ```

3. Approve the node on the Fleet page.
4. Install the timer:

   ```sh
   cp -r deploy/code-node ~/photophore-code-node
   cp ~/photophore-code-node/code-node.env.example ~/photophore-code-node/code-node.env
   $EDITOR ~/photophore-code-node/code-node.env
   ~/photophore-code-node/code-node-sync.sh && echo first sync ok
   mkdir -p ~/.config/systemd/user
   cp ~/photophore-code-node/photophore-code-node.{service,timer} ~/.config/systemd/user/
   systemctl --user daemon-reload
   systemctl --user enable --now photophore-code-node.timer
   ```

## Check

- `code-node-sync.sh` exits 0.
- The Fleet page, advanced view, lists a `declared-inventory` row for the
  node and one `reach` row per repo.
- The next Repograph integration run lists the node under `fleet`.
- With an `observations.db` in the store, the Fleet page also lists a `host-list`
  row, and asset drift on the Integrations page becomes active.
