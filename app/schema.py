"""Numbered schema migrations for the hub database.

The migrations are the files in app/migrations/, named NNNN_name.sql. They
are forward-only: a released file never changes, a schema change is a new
file with the next number. PRAGMA user_version holds the number of the last
migration that ran.

    version 0, no tables      a new database; every migration runs
    version 0, hub tables     made by 0.3.0 or earlier; adopted as version 1
                              (the baseline uses IF NOT EXISTS, so no row
                              changes), then the later migrations run
    version 1..latest         the pending migrations run, in order
    version > latest          refused with SchemaTooNew; the hub does not start

Each migration runs in one transaction with the user_version update, so a
failed migration leaves the database at the version before it. The runner
takes the write lock (BEGIN IMMEDIATE) and reads user_version again inside
it, so the hub and ingest can start at the same time.
"""
from __future__ import annotations

import logging
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("photophore.schema")

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_NAME_RE = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")
# A table that every hub database since 0.1.0 holds. Its presence at
# user_version 0 means an existing database to adopt, not a new one.
_ADOPT_MARKER = "users"


class SchemaError(RuntimeError):
    """The database schema cannot be brought to the version this code needs."""


class SchemaTooNew(SchemaError):
    """The database was migrated by a newer Photophore than this one."""


@dataclass(frozen=True)
class Migration:
    number: int
    name: str
    path: Path

    def sql(self) -> str:
        return self.path.read_text(encoding="utf-8")


def load(directory: Path = MIGRATIONS_DIR) -> list[Migration]:
    """The migrations in directory, sorted, numbered 1..N with no gap."""
    found: list[Migration] = []
    for path in sorted(directory.glob("*.sql")):
        m = _NAME_RE.match(path.name)
        if m is None:
            raise SchemaError(f"migration file name is not NNNN_name.sql: {path.name}")
        found.append(Migration(int(m.group(1)), m.group(2), path))
    found.sort(key=lambda mig: mig.number)
    for expected, mig in enumerate(found, start=1):
        if mig.number != expected:
            raise SchemaError(f"migration {expected} is missing (found {mig.path.name})")
    if not found:
        raise SchemaError(f"no migrations in {directory}")
    return found


def latest(directory: Path = MIGRATIONS_DIR) -> int:
    return len(load(directory))


def current_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def _too_new_message(found: int, known: int) -> str:
    return (
        f"the database schema is version {found}, but this Photophore knows "
        f"versions up to {known}. A newer release migrated this database. "
        "Install that release (or newer), or restore a backup made by this release. "
        "Photophore does not downgrade a schema."
    )


def check_not_newer(conn: sqlite3.Connection, directory: Path = MIGRATIONS_DIR) -> int:
    """Raise SchemaTooNew if the database is newer than the code. Writes nothing.

    For tools that only read the database (export, verify, restore checks).
    Returns the database's user_version.
    """
    found = current_version(conn)
    known = latest(directory)
    if found > known:
        raise SchemaTooNew(_too_new_message(found, known))
    return found


def _statements(sql: str) -> list[str]:
    """Split a migration file into statements; triggers stay whole."""
    out: list[str] = []
    buf = ""
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip():
                out.append(buf.strip())
            buf = ""
    rest = "\n".join(
        line for line in buf.splitlines() if line.strip() and not line.strip().startswith("--")
    )
    if rest.strip():
        raise SchemaError(f"incomplete SQL statement at the end of a migration: {rest[:80]!r}")
    return out


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def migrate(conn: sqlite3.Connection, directory: Path = MIGRATIONS_DIR) -> dict:
    """Bring the database to the latest version. Returns what it did.

    {"from": n, "to": m, "applied": [numbers], "adopted": bool}
    """
    migrations = load(directory)
    known = len(migrations)
    if conn.in_transaction:
        conn.commit()
    start = current_version(conn)
    if start > known:
        raise SchemaTooNew(_too_new_message(start, known))
    adopted = False
    applied: list[int] = []
    while True:
        conn.execute("BEGIN IMMEDIATE")
        try:
            version = current_version(conn)
            if version > known:
                raise SchemaTooNew(_too_new_message(version, known))
            if version == known:
                conn.rollback()
                break
            mig = migrations[version]
            if version == 0 and _has_table(conn, _ADOPT_MARKER):
                adopted = True
                log.warning("adopting an existing database without user_version as schema version 1")
            for stmt in _statements(mig.sql()):
                conn.execute(stmt)
            # PRAGMA does not take a bound parameter; mig.number is an int
            # from the file name.
            conn.execute(f"PRAGMA user_version = {int(mig.number)}")
            conn.commit()
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        applied.append(mig.number)
        log.info("schema migration %04d_%s applied", mig.number, mig.name)
    return {"from": start, "to": current_version(conn), "applied": applied, "adopted": adopted}
