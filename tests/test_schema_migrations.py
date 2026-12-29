"""Numbered schema migrations: adoption of a 0.3.0 database, a new database,
refusal of a newer schema, one transaction per migration."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import keystore, schema

ROOT = Path(__file__).resolve().parent.parent
V030_SQL = ROOT / "tests" / "fixtures" / "schema-v0.3.0.sql"
V020_SQL = ROOT / "tests" / "fixtures" / "schema-v0.2.0.sql"
# The tables release 0.3.0 created. Later migrations add fleet_artifacts and cases.
V030_TABLES = {
    "users", "sessions", "login_failures", "ledger", "audits", "audit_checks", "drops",
    "drop_links", "optouts", "optout_profiles", "watch_targets", "watch_runs",
    "watch_events", "dns_snapshots", "findings", "alerts", "settings", "user_secrets",
    "audit_log", "sites", "sensors", "sensor_keys", "sensor_key_retired", "sensor_nonces",
    "events", "scan_ledger", "integration_runs", "net_rollups", "fleet_join_tokens",
    "fleet_nodes",
}
# Release 0.2.0 had the same tables without the two fleet tables.
V020_TABLES = V030_TABLES - {"fleet_join_tokens", "fleet_nodes"}


def _tables(conn) -> list[str]:
    return sorted(r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"))


def _value(table: str, col: str, decl: str):
    decl = decl.upper()
    if table == "sensor_keys" and col == "key":
        return keystore.get_store().wrap("sensor-key-plain", "sensor_key:1")
    if table == "user_secrets" and col == "value":
        return keystore.get_store().wrap("secret-plain", "user_secret:1:user_secrets.name")
    if "INT" in decl:
        return 1
    if "REAL" in decl:
        return 1.5
    if "BLOB" in decl:
        return b"\x00blob"
    return f"{table}.{col}"


def _seed_every_table(conn) -> None:
    """One row in every table, with id 1 so foreign keys line up."""
    for table in _tables(conn):
        cols = conn.execute(f"PRAGMA table_info({table})").fetchall()
        names = [c[1] for c in cols]
        values = [_value(table, c[1], c[2]) for c in cols]
        marks = ",".join("?" * len(names))
        conn.execute(f"INSERT INTO {table} ({','.join(names)}) VALUES ({marks})", values)  # noqa: S608
    conn.commit()


# Columns a later migration adds to a table that already existed. The rows
# compare without them; a new column must hold its default.
ADDED_COLUMNS = {"findings": {"resolved_at": "", "resolved_event_id": None, "resolved_reason": "",
                              "last_checked_at": ""}}


def _snapshot(conn, tables) -> dict:
    out = {}
    for t in tables:
        added = ADDED_COLUMNS.get(t, {})
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({t})")]
        for col in added:
            if col in cols:
                assert {r[0] for r in conn.execute(f"SELECT {col} FROM {t}")} <= {added[col]}  # noqa: S608
        keep = ",".join(c for c in cols if c not in added)
        out[t] = sorted(tuple(r) for r in conn.execute(f"SELECT {keep} FROM {t}"))  # noqa: S608
    return out


def _make_v030_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(V030_SQL.read_text())
    _seed_every_table(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    conn.close()


def _make_v020_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(V020_SQL.read_text())
    assert set(_tables(conn)) == V020_TABLES
    _seed_every_table(conn)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    conn.close()


@pytest.fixture()
def hub_data(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()
    yield tmp_path / "photophore.db"
    conn = getattr(dbmod._local, "conn", None)
    if conn is not None:
        conn.close()
    dbmod._local = threading.local()


def test_migrations_are_numbered_without_gaps():
    migs = schema.load()
    assert [m.number for m in migs] == list(range(1, len(migs) + 1))
    assert migs[0].name == "baseline"
    assert schema.latest() >= 2


def test_baseline_is_the_v030_schema():
    """Migration 1 holds exactly the SQL release 0.3.0 created."""
    baseline = schema.load()[0].sql()
    assert V030_SQL.read_text() in baseline


def test_fresh_database_gets_every_migration(tmp_path):
    conn = sqlite3.connect(tmp_path / "new.db")
    result = schema.migrate(conn)
    assert result == {"from": 0, "to": schema.latest(),
                      "applied": list(range(1, schema.latest() + 1)), "adopted": False}
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert set(_tables(conn)) == V030_TABLES | {"fleet_artifacts", "outbox", "assets", "cases",
                                                 "case_items", "case_notes", "alert_deliveries",
                                                 "api_tokens", "api_token_failures", "user_totp",
                                                 "user_recovery_codes", "login_challenges", "finding_members",
                                                 "finding_decisions", "decision_reminders", "engagements",
                                                 "automation_ownership", "model_approvals"}
    triggers = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    assert triggers == {"audit_log_no_update", "audit_log_no_delete"}
    # A second run applies nothing.
    again = schema.migrate(conn)
    assert again["applied"] == [] and again["to"] == schema.latest()


def test_fresh_schema_matches_v030_plus_later_migrations(tmp_path):
    """Same tables, columns, indexes and triggers as 0.3.0 plus migration 2."""
    new = sqlite3.connect(tmp_path / "new.db")
    schema.migrate(new)
    old = sqlite3.connect(tmp_path / "old.db")
    old.executescript(V030_SQL.read_text())
    for mig in schema.load()[1:]:
        old.executescript(mig.sql())
    q = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    assert new.execute(q).fetchall() == old.execute(q).fetchall()


def test_v030_database_is_adopted_and_every_row_survives(tmp_path):
    db = tmp_path / "v030.db"
    _make_v030_db(db)
    conn = sqlite3.connect(db)
    before = _snapshot(conn, V030_TABLES)
    assert all(len(rows) == 1 for rows in before.values())
    result = schema.migrate(conn)
    assert result["adopted"] is True
    assert result["from"] == 0 and result["applied"] == list(range(1, schema.latest() + 1))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(conn, V030_TABLES) == before
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_v020_database_is_adopted_and_every_row_survives(tmp_path):
    db = tmp_path / "v020.db"
    _make_v020_db(db)
    conn = sqlite3.connect(db)
    before = _snapshot(conn, V020_TABLES)
    assert all(len(rows) == 1 for rows in before.values())
    result = schema.migrate(conn)
    assert result["adopted"] is True
    assert result["from"] == 0 and result["applied"] == list(range(1, schema.latest() + 1))
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(conn, V020_TABLES) == before
    assert set(_tables(conn)) == V020_TABLES | {
        "fleet_artifacts", "outbox", "assets", "cases", "case_items", "case_notes",
        "alert_deliveries", "api_tokens", "api_token_failures", "user_totp",
        "user_recovery_codes", "login_challenges", "finding_members", "fleet_join_tokens", "fleet_nodes",
        "finding_decisions", "decision_reminders", "engagements", "automation_ownership",
        "model_approvals",
    }
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_v030_database_through_hub_startup(hub_data):
    """The hub's own start path (db.init_schema) keeps every row."""
    from app import db as dbmod

    _make_v030_db(hub_data)
    conn = sqlite3.connect(hub_data)
    before = _snapshot(conn, V030_TABLES)
    conn.close()
    dbmod.init_schema()
    after_conn = sqlite3.connect(hub_data)
    assert after_conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(after_conn, V030_TABLES) == before
    after_conn.close()


def test_v020_database_through_hub_startup(hub_data):
    """A 0.2.x database opens through the hub start path with every row."""
    from app import db as dbmod

    _make_v020_db(hub_data)
    conn = sqlite3.connect(hub_data)
    before = _snapshot(conn, V020_TABLES)
    conn.close()
    dbmod.init_schema()
    after_conn = sqlite3.connect(hub_data)
    assert after_conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(after_conn, V020_TABLES) == before
    after_conn.close()


def test_unreleased_db_with_fleet_artifacts_is_adopted(tmp_path):
    """A build after 0.3.0 already made fleet_artifacts, still at version 0."""
    db = tmp_path / "master.db"
    conn = sqlite3.connect(db)
    conn.executescript(V030_SQL.read_text())
    conn.executescript(schema.load()[1].sql())
    _seed_every_table(conn)
    tables = V030_TABLES | {"fleet_artifacts"}
    before = _snapshot(conn, tables)
    result = schema.migrate(conn)
    assert result["adopted"] is True
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(conn, tables) == before


def test_newer_schema_is_refused(tmp_path):
    db = tmp_path / "future.db"
    conn = sqlite3.connect(db)
    schema.migrate(conn)
    conn.execute(f"PRAGMA user_version = {schema.latest() + 1}")
    conn.commit()
    with pytest.raises(schema.SchemaTooNew, match="newer release migrated this database"):
        schema.migrate(conn)
    with pytest.raises(schema.SchemaTooNew):
        schema.check_not_newer(conn)
    # Nothing was written.
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest() + 1


def test_hub_refuses_to_start_on_newer_schema(hub_data):
    from fastapi.testclient import TestClient

    from app.main import create_app

    conn = sqlite3.connect(hub_data)
    schema.migrate(conn)
    conn.execute(f"PRAGMA user_version = {schema.latest() + 5}")
    conn.commit()
    conn.close()
    with pytest.raises(schema.SchemaTooNew):
        with TestClient(create_app()):
            pass


def test_ingest_refuses_to_start_on_newer_schema(hub_data):
    from fastapi.testclient import TestClient

    from app.ingest import create_ingest_app

    conn = sqlite3.connect(hub_data)
    schema.migrate(conn)
    conn.execute(f"PRAGMA user_version = {schema.latest() + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(schema.SchemaTooNew):
        with TestClient(create_ingest_app()):
            pass


def test_hub_start_sets_user_version(client):
    from app import db as dbmod

    assert schema.current_version(dbmod.get_conn()) == schema.latest()


@pytest.mark.parametrize("script", ["export_sarif.py", "audit_verify.py"])
def test_read_only_scripts_refuse_newer_schema(tmp_path, script):
    db = tmp_path / "future.db"
    conn = sqlite3.connect(db)
    schema.migrate(conn)
    conn.execute(f"PRAGMA user_version = {schema.latest() + 1}")
    conn.commit()
    conn.close()
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / script), "--db", str(db)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode != 0
    assert "newer" in r.stderr


def test_failed_migration_rolls_back(tmp_path):
    migdir = tmp_path / "migs"
    migdir.mkdir()
    (migdir / "0001_baseline.sql").write_text("CREATE TABLE a (x INTEGER);\n")
    (migdir / "0002_broken.sql").write_text(
        "CREATE TABLE b (x INTEGER);\nINSERT INTO a (x) VALUES (1);\nINSERT INTO missing VALUES (1);\n")
    conn = sqlite3.connect(tmp_path / "t.db")
    with pytest.raises(sqlite3.OperationalError):
        schema.migrate(conn, migdir)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
    assert "b" not in _tables(conn)
    assert conn.execute("SELECT COUNT(*) FROM a").fetchone()[0] == 0


def test_bad_migration_files_are_refused(tmp_path):
    gap = tmp_path / "gap"
    gap.mkdir()
    (gap / "0001_a.sql").write_text("SELECT 1;\n")
    (gap / "0003_c.sql").write_text("SELECT 1;\n")
    with pytest.raises(schema.SchemaError, match="migration 2 is missing"):
        schema.load(gap)
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "1_a.sql").write_text("SELECT 1;\n")
    with pytest.raises(schema.SchemaError, match="NNNN_name.sql"):
        schema.load(bad)


def _git_has_tag(tag: str) -> bool:
    if shutil.which("git") is None:
        return False
    r = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{tag}^{{commit}}"],
                       capture_output=True)
    return r.returncode == 0


def _git_has_v030() -> bool:
    return _git_has_tag("v0.3.0")


@pytest.mark.skipif(not _git_has_v030(), reason="tag v0.3.0 is not in this checkout")
def test_database_made_by_v030_code_survives(tmp_path):
    """Run the 0.3.0 app code itself to make the database, then open it here."""
    src = tmp_path / "v030"
    src.mkdir()
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "v0.3.0", "app"],
                             capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(src)], input=archive, check=True)
    data = tmp_path / "data"
    env = dict(os.environ, PHOTOPHORE_DATA=str(data))
    subprocess.run([sys.executable, "-c", "from app import db; db.init_schema()"],
                   cwd=src, env=env, check=True, timeout=60)
    db = data / "photophore.db"
    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert set(_tables(conn)) == V030_TABLES
    conn.execute("DELETE FROM sites")  # 0.3.0 wrote the site row; reseed all with id 1
    _seed_every_table(conn)
    before = _snapshot(conn, V030_TABLES)
    result = schema.migrate(conn)
    assert result["adopted"] is True
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(conn, V030_TABLES) == before


def test_v020_database_through_hub_startup(hub_data):
    """A 0.2.x database opens through the hub start path with every row."""
    from app import db as dbmod

    _make_v020_db(hub_data)
    conn = sqlite3.connect(hub_data)
    before = _snapshot(conn, V020_TABLES)
    conn.close()
    dbmod.init_schema()
    after_conn = sqlite3.connect(hub_data)
    assert after_conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(after_conn, V020_TABLES) == before
    after_conn.close()


@pytest.mark.parametrize(
    "label,sql,tables",
    [("v0.2.0", V020_SQL, V020_TABLES), ("v0.3.0", V030_SQL, V030_TABLES)],
)
def test_release_backup_restore_and_upgrade_keeps_every_row(tmp_path, label, sql, tables):
    """Back up each shipped release encrypted, restore it, then migrate it."""
    data = tmp_path / "data"
    data.mkdir()
    db_path = data / "photophore.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(sql.read_text())
    _seed_every_table(conn)
    before = _snapshot(conn, tables)
    conn.close()

    keys = tmp_path / "keys"
    keygen = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "backup.py"), "--keygen", str(keys)],
        capture_output=True, text=True, timeout=60,
    )
    assert keygen.returncode == 0, keygen.stderr + keygen.stdout
    key_info = json.loads(keygen.stdout)
    out = tmp_path / "backups"
    env = dict(os.environ, PHOTOPHORE_DATA=str(data),
               PHOTOPHORE_BACKUP_RECIPIENT=key_info["public"])
    backup = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "backup.py"), "--out", str(out)],
        capture_output=True, text=True, timeout=60, env=env,
    )
    assert backup.returncode == 0, backup.stderr + backup.stdout
    encrypted = list(out.glob("photophore-*.db.enc"))
    assert len(encrypted) == 1, backup.stdout

    restored = tmp_path / "restored" / "photophore.db"
    restore = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "restore.py"),
         "--key", key_info["private"], str(encrypted[0]), "--out", str(restored)],
        capture_output=True, text=True, timeout=60,
    )
    assert restore.returncode == 0, restore.stderr + restore.stdout
    result = json.loads(restore.stdout)
    assert result["integrity"] == "ok"
    assert result["schema_user_version"] == 0

    restored_conn = sqlite3.connect(restored)
    try:
        assert _snapshot(restored_conn, tables) == before
        migrated = schema.migrate(restored_conn)
        assert migrated["adopted"] is True
        assert restored_conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
        assert _snapshot(restored_conn, tables) == before
        assert restored_conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        restored_conn.close()


@pytest.mark.skipif(not _git_has_tag("v0.2.0"), reason="tag v0.2.0 is not in this checkout")
def test_database_made_by_v020_code_survives(tmp_path):
    """Run the 0.2.0 app code itself to make the database, then open it here."""
    src = tmp_path / "v020"
    src.mkdir()
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "v0.2.0", "app"],
                             capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(src)], input=archive, check=True)
    data = tmp_path / "data"
    env = dict(os.environ, PHOTOPHORE_DATA=str(data), PHOTOPHORE_KEK_FILE=str(tmp_path / "hub.kek"))
    subprocess.run([sys.executable, "-c", "from app import db; db.init_schema()"],
                   cwd=src, env=env, check=True, timeout=60)
    db = data / "photophore.db"
    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert set(_tables(conn)) == V020_TABLES
    conn.execute("DELETE FROM sites")
    _seed_every_table(conn)
    before = _snapshot(conn, V020_TABLES)
    result = schema.migrate(conn)
    assert result["adopted"] is True
    assert conn.execute("PRAGMA user_version").fetchone()[0] == schema.latest()
    assert _snapshot(conn, V020_TABLES) == before


def test_version_8_upgrade_keeps_rows_and_adds_ownership(tmp_path):
    conn = sqlite3.connect(tmp_path / "v8.db")
    for mig in schema.load()[:9]:
        for stmt in schema._statements(mig.sql()):
            conn.execute(stmt)
    conn.execute("PRAGMA user_version = 8")
    conn.execute("INSERT INTO sites (id, name, created_at) VALUES (1, 'home', '2026-12-28T00:00:00Z')")
    conn.execute("INSERT INTO settings (key, value) VALUES ('kept', 'yes')")
    conn.commit()
    assert schema.latest() == 10
    result = schema.migrate(conn)
    assert result == {"from": 8, "to": 10, "applied": [9, 10], "adopted": False}
    assert conn.execute("SELECT value FROM settings WHERE key='kept'").fetchone()[0] == "yes"
    assert {"automation_ownership", "model_approvals"} <= set(_tables(conn))
    conn.execute(
        "INSERT INTO automation_ownership (site_id, target, owner, review_at, budget, updated_by, updated_at) "
        "VALUES (1, 'host-1 job', 'Dana', '2027-01-01', '', 'admin', '2026-12-28T00:00:00Z')")
    conn.commit()
    assert schema.migrate(conn)["applied"] == []
    assert conn.execute("SELECT owner FROM automation_ownership WHERE target='host-1 job'").fetchone()[0] == "Dana"
