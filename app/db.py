"""SQLite connection helpers and the startup schema migration."""
import sqlite3
import threading
from . import config

_local = threading.local()

# The schema lives in numbered migrations: app/migrations/ and app/schema.py.


def get_conn() -> sqlite3.Connection:
    conn = getattr(_local, "conn", None)
    if conn is None:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        config.DROPS_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(config.DB_PATH, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        _local.conn = conn
    return conn


def init_schema() -> None:
    """Migrate the database to the latest schema, then run the startup fixes.

    Every process that opens the hub database calls this first: the hub, the
    ingest app and the scripts. It raises schema.SchemaTooNew for a database
    made by a newer release, so the process stops instead of running on it.
    """
    from . import platform_store, schema

    conn = get_conn()
    schema.migrate(conn)
    platform_store.init(conn)


def setting(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )
    conn.commit()