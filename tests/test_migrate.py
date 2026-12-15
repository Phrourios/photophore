"""Hub migration bundle: round trip, refusals, tampering, unsafe members."""
import io
import json
import os
import sqlite3
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import backup as backupmod  # noqa: E402
import migrate  # noqa: E402


def _hub(tmp_path: Path) -> tuple[Path, Path]:
    data = tmp_path / "src-data"
    (data / "tls").mkdir(parents=True)
    (data / "drops").mkdir()
    (data / "integrations" / "exploitgraph").mkdir(parents=True)
    (data / "backups").mkdir()
    conn = sqlite3.connect(data / "photophore.db")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES ('kept')")
    conn.execute("PRAGMA user_version=7")
    conn.commit()
    conn.close()
    (data / "tls" / "ingest.crt.pem").write_text("cert")
    (data / "tls" / "ingest.key.pem").write_text("key")
    (data / "drops" / "blob1").write_bytes(os.urandom(64))
    (data / "integrations" / "exploitgraph" / "osv.json").write_text("{}")
    (data / "backups" / "old.db").write_text("stays behind")
    (data / "photophore.db.bak-20261212").write_text("stays behind")
    kek = tmp_path / "src-kek" / "hub.kek"
    kek.parent.mkdir()
    kek.write_bytes(os.urandom(32))
    os.chmod(kek, 0o600)
    return data, kek


def _keys(tmp_path: Path) -> tuple[Path, Path]:
    info = backupmod.keygen(tmp_path / "keys")
    return Path(info["public"]), Path(info["private"])


def _export(tmp_path):
    data, kek = _hub(tmp_path)
    pub, priv = _keys(tmp_path)
    out = tmp_path / "hub.ppbundle"
    result = migrate.export_bundle(out, pub, data, kek)
    return data, kek, priv, out, result


def test_round_trip_moves_db_kek_and_files(tmp_path):
    data, kek, priv, out, result = _export(tmp_path)
    assert result["schema_user_version"] == 7
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    assert b"kept" not in out.read_bytes()  # encrypted, not a plain tar

    dst, dst_kek = tmp_path / "dst-data", tmp_path / "dst-home" / "hub.kek"
    info = migrate.import_bundle(out, priv, dst, dst_kek)
    assert info["schema_user_version"] == 7
    conn = sqlite3.connect(dst / "photophore.db")
    assert conn.execute("SELECT v FROM t").fetchone()[0] == "kept"
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 7
    conn.close()
    assert dst_kek.read_bytes() == kek.read_bytes()
    assert oct(dst_kek.stat().st_mode & 0o777) == "0o600"
    assert (dst / "tls" / "ingest.key.pem").read_text() == "key"
    assert (dst / "drops" / "blob1").read_bytes() == (data / "drops" / "blob1").read_bytes()
    assert (dst / "integrations" / "exploitgraph" / "osv.json").is_file()
    assert not (dst / "backups").exists()
    assert not (dst / "photophore.db.bak-20261212").exists()


def test_export_refuses_without_kek(tmp_path):
    data, _ = _hub(tmp_path)
    pub, _ = _keys(tmp_path)
    with pytest.raises(migrate.MigrateError, match="KEK"):
        migrate.export_bundle(tmp_path / "b", pub, data, tmp_path / "missing.kek")


def test_export_refuses_existing_output(tmp_path):
    data, kek = _hub(tmp_path)
    pub, _ = _keys(tmp_path)
    out = tmp_path / "b"
    out.write_text("x")
    with pytest.raises(migrate.MigrateError, match="exists"):
        migrate.export_bundle(out, pub, data, kek)


def test_import_refuses_existing_database_without_force(tmp_path):
    _, _, priv, out, _ = _export(tmp_path)
    dst = tmp_path / "dst"
    dst.mkdir()
    (dst / "photophore.db").write_text("live hub")
    with pytest.raises(migrate.MigrateError, match="--force"):
        migrate.import_bundle(out, priv, dst, tmp_path / "k" / "hub.kek")
    assert (dst / "photophore.db").read_text() == "live hub"
    migrate.import_bundle(out, priv, dst, tmp_path / "k" / "hub.kek", force=True)


def test_import_refuses_different_kek_without_force(tmp_path):
    _, _, priv, out, _ = _export(tmp_path)
    other = tmp_path / "k" / "hub.kek"
    other.parent.mkdir()
    other.write_bytes(b"\x01" * 32)
    with pytest.raises(migrate.MigrateError, match="different key"):
        migrate.import_bundle(out, priv, tmp_path / "dst", other)
    assert other.read_bytes() == b"\x01" * 32
    assert not (tmp_path / "dst" / "photophore.db").exists()


def test_wrong_key_is_refused(tmp_path):
    _, _, _, out, _ = _export(tmp_path)
    info = backupmod.keygen(tmp_path / "other")
    with pytest.raises(backupmod.BackupError, match="wrong key"):
        migrate.import_bundle(out, Path(info["private"]), tmp_path / "dst", tmp_path / "k")


def test_tampered_bundle_is_refused(tmp_path):
    _, _, priv, out, _ = _export(tmp_path)
    raw = bytearray(out.read_bytes())
    raw[-20] ^= 0x01
    out.write_bytes(bytes(raw))
    with pytest.raises(backupmod.BackupError, match="authentication failed"):
        migrate.import_bundle(out, priv, tmp_path / "dst", tmp_path / "k" / "hub.kek")
    assert not (tmp_path / "dst" / "photophore.db").exists()


def _encrypted_tar(tmp_path, members: dict, pub: Path) -> Path:
    tar_path = tmp_path / "evil.tar"
    with tarfile.open(tar_path, "w") as tar:
        for name, raw in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))
    out = tmp_path / "evil.ppbundle"
    backupmod._encrypt_stream(tar_path, out, backupmod.load_recipient(pub))
    return out


def test_path_traversal_member_is_refused(tmp_path):
    pub, priv = _keys(tmp_path)
    out = _encrypted_tar(tmp_path, {"../escape": b"x"}, pub)
    with pytest.raises(migrate.MigrateError, match="unsafe path"):
        migrate.import_bundle(out, priv, tmp_path / "dst", tmp_path / "k" / "hub.kek")
    assert not (tmp_path / "escape").exists()


def test_member_not_in_manifest_is_refused(tmp_path):
    pub, priv = _keys(tmp_path)
    manifest = {"format": migrate.FORMAT, "format_version": migrate.FORMAT_VERSION, "files": {}}
    out = _encrypted_tar(tmp_path, {"manifest.json": json.dumps(manifest).encode(),
                                    "data/extra": b"x"}, pub)
    with pytest.raises(migrate.MigrateError, match="does not list"):
        migrate.import_bundle(out, priv, tmp_path / "dst", tmp_path / "k" / "hub.kek")


def test_cli_round_trip(tmp_path):
    data, kek = _hub(tmp_path)
    pub, priv = _keys(tmp_path)
    out = tmp_path / "cli.ppbundle"
    assert migrate.main(["export", "--out", str(out), "--recipient", str(pub),
                         "--data", str(data), "--kek", str(kek)]) == 0
    assert migrate.main(["import", str(out), "--key", str(priv), "--data",
                         str(tmp_path / "d2"), "--kek", str(tmp_path / "k2" / "hub.kek")]) == 0
    assert migrate.main(["import", str(out), "--key", str(priv), "--data",
                         str(tmp_path / "d2"), "--kek", str(tmp_path / "k2" / "hub.kek")]) == 1
