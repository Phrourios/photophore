"""Run deploy/standalone/node-sync.sh against stub docker and Repograph commands.

The stubs log every call and map the container's /data to a temp folder, so
the test proves the order of the four steps and where each file lands,
without Docker or a Repograph install.
"""
import json
import os
import sqlite3
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "standalone" / "node-sync.sh"

DOCKER_STUB = r"""#!/usr/bin/env bash
# docker compose -f FILE [--env-file F] exec -T hub CMD...
echo "docker $*" >> "$STUB_LOG"
args=("$@")
i=0
while [ "${args[$i]}" != "hub" ]; do i=$((i+1)); done
cmd=("${args[@]:$((i+1))}")
case "${cmd[0]}" in
  python) echo '{"ok": true}' ;;
  cat) f="${cmd[1]}"; cat "$STUB_VOL${f#/data}" ;;
  sh) dest="${cmd[${#cmd[@]}-1]}"; mkdir -p "$(dirname "$STUB_VOL${dest#/data}")"; cat > "$STUB_VOL${dest#/data}" ;;
  *) exit 9 ;;
esac
"""

RG_STUB = r"""#!/usr/bin/env bash
echo "rg $*" >> "$STUB_LOG"
out=""
while [ $# -gt 0 ]; do [ "$1" = "--out" ] && out="$2"; shift; done
[ -n "$out" ] && echo '{"schema": "stub"}' > "$out"
exit 0
"""


def _setup(tmp_path, reach_repo=""):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, text in (("docker", DOCKER_STUB), ("phrour-repograph", RG_STUB)):
        p = bin_dir / name
        p.write_text(text)
        p.chmod(0o755)
    store = tmp_path / "store"
    store.mkdir()
    (store / "graph.db").write_bytes(b"")
    conn = sqlite3.connect(store / "observations.db")
    conn.execute("CREATE TABLE runs (id INTEGER)")
    conn.execute("INSERT INTO runs VALUES (1)")
    conn.commit()
    conn.close()
    vol = tmp_path / "vol"
    (vol / "integrations").mkdir(parents=True)
    (vol / "integrations" / "observed-inventory.json").write_text(json.dumps({"hosts": []}))
    log = tmp_path / "calls.log"
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", STUB_LOG=str(log),
               STUB_VOL=str(vol), REPOGRAPH_STORE=str(store), PHOTOPHORE_REACH_REPO=reach_repo,
               PHOTOPHORE_ENV_FILE=str(tmp_path / "no.env"), TMPDIR=str(tmp_path))
    return env, vol, log, store


def test_four_steps_in_order_and_files_land_in_the_volume(tmp_path):
    env, vol, log, store = _setup(tmp_path, reach_repo="Photophore-1234")
    r = subprocess.run([str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    calls = log.read_text().splitlines()
    order = [c for c in calls if "run_integrations.py" in c or c.startswith("rg ")]
    assert "run_integrations.py repograph" in order[0]
    assert order[1].startswith("rg --db") and "import-observed" in order[1]
    assert "declared --out" in order[2]
    assert "reach --repo Photophore-1234" in order[3]
    assert "run_integrations.py exploitgraph" in order[-1]
    rs = vol / "integrations" / "repograph-store"
    assert json.loads((rs / "declared-inventory.json").read_text()) == {"schema": "stub"}
    assert (vol / "integrations" / "repograph-reach.json").is_file()
    copy = sqlite3.connect(rs / "observations.db")
    assert copy.execute("SELECT id FROM runs").fetchone()[0] == 1
    copy.close()
    # the temp work folder is removed
    assert not list(tmp_path.glob("photophore-node-sync.*"))


def test_reach_is_skipped_without_a_repo(tmp_path):
    env, vol, log, _ = _setup(tmp_path)
    r = subprocess.run([str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert " reach --repo" not in log.read_text()
    assert not (vol / "integrations" / "repograph-reach.json").exists()


def test_missing_store_exits_2_before_touching_the_hub(tmp_path):
    env, _, log, store = _setup(tmp_path)
    (store / "graph.db").unlink()
    r = subprocess.run([str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "no Repograph store" in r.stderr
    assert not log.exists()
