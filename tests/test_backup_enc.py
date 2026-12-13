"""Encrypted backups: keygen, hybrid envelope, tampering, restore drill."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import backup as backupmod  # noqa: E402

CHUNK = backupmod.CHUNK_SIZE


def _make_db(path: Path, rows: int = 3, blob: int = 0) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, b BLOB)")
        for i in range(rows):
            conn.execute("INSERT INTO t (v, b) VALUES (?, ?)", (f"row-{i}", b""))
        if blob:
            conn.execute("INSERT INTO t (v, b) VALUES ('big', ?)", (os.urandom(blob),))
        conn.commit()
    finally:
        conn.close()


def _keys(tmp_path: Path) -> tuple[Path, Path]:
    info = backupmod.keygen(tmp_path / "keys")
    return Path(info["public"]), Path(info["private"])


def _framing(data: bytes) -> tuple[dict, list[tuple[int, int]]]:
    assert data[:8] == b"PHOTOBKP"
    assert data[8] == 1
    header_len = int.from_bytes(data[9:13], "big")
    header = json.loads(data[13:13 + header_len])
    pos = 13 + header_len
    chunks = []
    while pos < len(data):
        n = int.from_bytes(data[pos:pos + 4], "big")
        pos += 4
        chunks.append((pos, n))
        pos += n
    return header, chunks


def test_keygen_writes_public_and_private_key(tmp_path):
    pub, key = _keys(tmp_path)
    assert pub.exists() and key.exists()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    public = json.loads(pub.read_text())
    private = json.loads(key.read_text())
    assert public["key_id"] == private["key_id"]
    assert public["kem"] == backupmod.KEM_HYBRID  # OpenSSL 3.6 has ML-KEM
    assert "mlkem768_public" in public
    assert "x25519_private" not in public


def test_round_trip_restores_the_same_rows(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, key = _keys(tmp_path)
    out = tmp_path / "backups"
    res = backupmod.backup(db, out, keep=7, recipient_path=pub)
    assert res["encrypted"] is True
    restored = tmp_path / "restored.db"
    backupmod.decrypt_file(Path(res["backup"]), restored,
                           backupmod.load_private_key(key))
    conn = sqlite3.connect(restored)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT count(*) FROM t").fetchone()[0] == 3
        assert conn.execute("SELECT v FROM t ORDER BY id").fetchone()[0] == "row-0"
    finally:
        conn.close()


def test_header_names_algorithms_and_chunk_size(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, _ = _keys(tmp_path)
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    header, _ = _framing(Path(res["backup"]).read_bytes())
    assert header["alg"]["kem"] == backupmod.KEM_HYBRID
    assert header["alg"]["kdf"] == "HKDF-SHA384"
    assert header["alg"]["aead"] == "AES-256-GCM"
    assert header["alg"]["chunk_size"] == CHUNK
    assert header["key_id"]


def test_encrypted_file_has_no_sqlite_header(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, _ = _keys(tmp_path)
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    data = Path(res["backup"]).read_bytes()
    assert b"SQLite format 3" not in data
    assert b"row-0" not in data


def test_flipped_byte_fails(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, key = _keys(tmp_path)
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    path = Path(res["backup"])
    data = bytearray(path.read_bytes())
    _, chunks = _framing(bytes(data))
    off = chunks[0][0] + 10
    data[off] ^= 0x01
    bad = tmp_path / "bad.enc"
    bad.write_bytes(data)
    with pytest.raises(backupmod.BackupError):
        backupmod.decrypt_file(bad, tmp_path / "out.db",
                               backupmod.load_private_key(key))


def test_truncated_file_fails(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, key = _keys(tmp_path)
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    data = Path(res["backup"]).read_bytes()
    bad = tmp_path / "short.enc"
    bad.write_bytes(data[:-8])
    with pytest.raises(backupmod.BackupError):
        backupmod.decrypt_file(bad, tmp_path / "out.db",
                               backupmod.load_private_key(key))


def test_swapped_chunks_fail(tmp_path):
    pub, key = _keys(tmp_path)
    src = tmp_path / "plain.bin"
    src.write_bytes(os.urandom(2 * CHUNK))
    enc = tmp_path / "two.enc"
    recipient = backupmod.load_recipient(pub)
    backupmod._encrypt_stream(src, enc, recipient)
    data = bytearray(enc.read_bytes())
    _, chunks = _framing(bytes(data))
    assert len(chunks) == 2
    (a_off, a_len), (b_off, b_len) = chunks
    assert a_len == b_len
    a = bytes(data[a_off:a_off + a_len])
    b = bytes(data[b_off:b_off + b_len])
    data[a_off:a_off + a_len] = b
    data[b_off:b_off + b_len] = a
    bad = tmp_path / "swapped.enc"
    bad.write_bytes(data)
    with pytest.raises(backupmod.BackupError):
        backupmod.decrypt_file(bad, tmp_path / "out.bin",
                               backupmod.load_private_key(key))


def test_wrong_key_fails(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, _ = _keys(tmp_path)
    _, other_key = _keys(tmp_path / "other")
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    with pytest.raises(backupmod.BackupError, match="wrong key"):
        backupmod.decrypt_file(Path(res["backup"]), tmp_path / "out.db",
                               backupmod.load_private_key(other_key))


def test_restore_refuses_to_overwrite(tmp_path):
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, key = _keys(tmp_path)
    res = backupmod.backup(db, tmp_path / "backups", recipient_path=pub)
    out = tmp_path / "restored.db"
    out.write_bytes(b"keep me")
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/restore.py"),
         "--key", str(key), res["backup"], "--out", str(out)],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 1
    assert "exists" in r.stdout
    assert out.read_bytes() == b"keep me"


def test_restore_drill_from_a_hub_database(admin_client, tmp_path):
    """Create a hub database, back it up encrypted, restore it, open it."""
    from app import db as dbmod

    conn = dbmod.get_conn()
    conn.execute("INSERT INTO audits (user_id, ts, score) VALUES (1, '2026-12-12T00:00:00Z', 7)")
    conn.execute("INSERT INTO audits (user_id, ts, score) VALUES (1, '2026-12-12T00:00:01Z', 9)")
    conn.commit()

    pub, key = _keys(tmp_path)
    out = tmp_path / "backups"
    env = dict(os.environ, PHOTOPHORE_DATA=str(dbmod.config.DATA_DIR),
               PHOTOPHORE_BACKUP_RECIPIENT=str(pub))
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/backup.py"), "--out", str(out)],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    (enc,) = list(out.glob("photophore-*.db.enc"))
    assert b"SQLite format 3" not in enc.read_bytes()

    restored = tmp_path / "restored" / "photophore.db"
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts/restore.py"),
         "--key", str(key), str(enc), "--out", str(restored)],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    result = json.loads(r.stdout)
    assert result["integrity"] == "ok"
    copy = sqlite3.connect(restored)
    try:
        scores = [row[0] for row in copy.execute("SELECT score FROM audits ORDER BY id")]
        assert scores == [7, 9]
    finally:
        copy.close()


def test_rotation_counts_plain_and_encrypted_names(tmp_path):
    out = tmp_path / "backups"
    out.mkdir()
    for name in ("photophore-20260101T000000000000Z.db",
                 "photophore-20260102T000000000000Z.db.enc",
                 "photophore-20260103T000000000000Z.db"):
        (out / name).write_bytes(b"old")
    db = tmp_path / "hub.db"
    _make_db(db)
    pub, _ = _keys(tmp_path)
    res = backupmod.backup(db, out, keep=2, recipient_path=pub)
    names = sorted(p.name for p in out.iterdir())
    assert len([n for n in names if n.endswith((".db", ".db.enc"))]) == 2
    assert names[-1].endswith(".db.enc")
    assert res["removed"]
