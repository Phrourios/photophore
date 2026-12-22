"""The production preview replays a real log and leaves the source alone."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from app import config, db as dbmod
from tests.test_learning import DAY, START, iso
from tests.test_platform_admin import add, make_sensor

ROOT = Path(__file__).resolve().parent.parent


def run(path, *args):
    out = subprocess.run([sys.executable, str(ROOT / "scripts" / "preview_production.py"),
                          "--db", str(path), "--json", *args], capture_output=True, text=True, timeout=120)
    return out.returncode, (json.loads(out.stdout) if out.stdout else None), out.stderr


def log_of(conn, days, noisy=False):
    host = make_sensor(conn, "host-1", "host")
    for hour in range(days * 24):
        stamp = iso(START + hour * DAY / 24)
        port = 9000 + hour if noisy else 9000
        pk = add(conn, host, "host.inventory", "info", "host-1", "inventory", {
            "raw_listeners": f"tcp 0.0.0.0:{port} pid={hour + 10} python", "raw_processes": ""}, ts=stamp)
        conn.execute("UPDATE events SET received_at=? WHERE id=?", (stamp, pk))
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def test_restarts_pass_the_gate_and_the_source_is_unchanged(admin_client):
    log_of(dbmod.get_conn(), 10)
    before = hashlib.sha256(config.DB_PATH.read_bytes()).hexdigest()
    code, result, err = run(config.DB_PATH, "--learn-days", "7")
    assert code == 0, err
    assert result["alerts"] == 0 and result["gate"] == "pass"
    assert result["not_checked"] == ["sensor key errors (state, not events)"]
    assert hashlib.sha256(config.DB_PATH.read_bytes()).hexdigest() == before


def test_a_new_port_every_hour_fails_the_gate(admin_client):
    log_of(dbmod.get_conn(), 4, noisy=True)
    code, result, _err = run(config.DB_PATH)
    assert code == 1 and result["gate"] == "fail"
    assert 23 < result["other_per_day"] < 27
    assert result["top"][0]["alert"].startswith("host.inventory: New listener on host-N")
    assert any("fewer than 7 days" in item for item in result["not_checked"])


def test_an_empty_or_missing_database_is_an_error(admin_client, tmp_path):
    assert run(config.DB_PATH)[0] == 2
    assert run(tmp_path / "none.db")[0] == 2
    log_of(dbmod.get_conn(), 1)
    assert run(config.DB_PATH, "--learn-days", "30")[0] == 2
