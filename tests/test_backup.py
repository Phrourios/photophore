"""Backups: consistent copy, integrity check, rotation."""
import os
import subprocess
import sys
from pathlib import Path

from app import db as dbmod


def test_backup_is_a_readable_copy(admin_client, tmp_path):
    conn = dbmod.get_conn()
    conn.execute("INSERT INTO audits (user_id, ts, score) VALUES (1, '2026-12-12T00:00:00Z', 7)")
    conn.commit()
    out = tmp_path / "backups"
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, PHOTOPHORE_DATA=str(dbmod.config.DATA_DIR))
    r = subprocess.run(
        [sys.executable, str(root / "scripts/backup.py"), "--out", str(out)],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    files = list(out.glob("photophore-*.db"))
    assert len(files) == 1
    assert oct(files[0].stat().st_mode & 0o777) == "0o600"
    import sqlite3
    copy = sqlite3.connect(files[0])
    try:
        assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert copy.execute("SELECT score FROM audits").fetchone()[0] == 7
    finally:
        copy.close()


def test_rotation_keeps_the_newest(admin_client, tmp_path):
    out = tmp_path / "backups"
    out.mkdir()
    for name in ("photophore-20260101T000000000000Z.db",
                 "photophore-20260102T000000000000Z.db",
                 "photophore-20260103T000000000000Z.db"):
        (out / name).write_bytes(b"old")
    root = Path(__file__).resolve().parent.parent
    env = dict(os.environ, PHOTOPHORE_DATA=str(dbmod.config.DATA_DIR))
    r = subprocess.run(
        [sys.executable, str(root / "scripts/backup.py"), "--out", str(out), "--keep", "2"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    files = sorted(out.glob("photophore-*.db"))
    assert len(files) == 2
    assert files[0].name == "photophore-20260103T000000000000Z.db"
    assert files[1].name.startswith("photophore-2026") and files[1].name != files[0].name
