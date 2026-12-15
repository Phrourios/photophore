#!/usr/bin/env python3
"""Move a Photophore hub to another install: one export, one import.

    python3 scripts/migrate.py export --recipient recipient.pub --out hub.ppbundle
    python3 scripts/migrate.py import hub.ppbundle --key recipient.key

The bundle holds everything a hub needs to come up as the same hub on a new
target (a native install, the Docker image, an LXC): a consistent copy of the
database, the KEK that wraps the stored secrets, the TLS files (so sensors
and nodes that pin the ingest key keep working), the drop blobs and the
integration files. It does not hold old backups, `.bak` copies or the SQLite
`-wal` and `-shm` files.

The bundle is always encrypted to a recipient key, with the same hybrid
X25519 + ML-KEM-768 scheme as `scripts/backup.py`, because it holds the KEK.
Make a key pair with `python3 scripts/backup.py --keygen DIR` and keep the
private key off the hub.

Import refuses a data folder that already holds a database, and a KEK file
that already exists with different bytes, unless --force is given. It checks
every file against the bundle manifest and runs PRAGMA integrity_check on the
database before anything is written into place.
"""
import argparse
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import config, keystore  # noqa: E402
from app.version import VERSION as HUB_VERSION  # noqa: E402

import backup as backupmod  # noqa: E402

FORMAT = "photophore.migration-bundle"
FORMAT_VERSION = 1
DB_NAME = "photophore.db"
KEK_MEMBER = "kek/hub.kek"
DATA_PREFIX = "data/"
MANIFEST = "manifest.json"
# Data subfolders the bundle carries. Anything else in the data folder (old
# backups, scratch files) stays behind.
DATA_DIRS = ("tls", "drops", "integrations")
MAX_MEMBER_BYTES = 2 * 1024 * 1024 * 1024
MAX_MEMBERS = 200_000


class MigrateError(Exception):
    """The bundle is not usable, or the target is not safe to write."""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _db_copy(db_path: Path, out: Path) -> int:
    """SQLite online backup, safe while the hub runs. Returns user_version."""
    dst = sqlite3.connect(out)
    try:
        src = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
        try:
            src.backup(dst)
        finally:
            src.close()
        check = dst.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise MigrateError(f"integrity check failed on the database copy: {check}")
        return int(dst.execute("PRAGMA user_version").fetchone()[0])
    finally:
        dst.close()


def _data_files(data_dir: Path):
    for sub in DATA_DIRS:
        base = data_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_symlink():
                continue  # a link could point outside the data folder
            if path.is_file():
                yield path, path.relative_to(data_dir).as_posix()


def export_bundle(out: Path, recipient_path: Path, data_dir: Path | None = None,
                  kek_file: Path | None = None) -> dict:
    data_dir = Path(data_dir or config.DATA_DIR)
    kek_file = Path(kek_file or keystore.kek_path())
    db_path = data_dir / DB_NAME
    if not db_path.is_file():
        raise MigrateError(f"no database at {db_path}")
    if not kek_file.is_file():
        raise MigrateError(f"no KEK at {kek_file}; the stored secrets cannot move without it")
    recipient = backupmod.load_recipient(recipient_path)
    out = Path(out)
    if out.exists():
        raise MigrateError(f"{out} exists; pick another name")

    with tempfile.TemporaryDirectory(prefix="photophore-migrate-") as tmpdir:
        tmp = Path(tmpdir)
        db_copy = tmp / DB_NAME
        user_version = _db_copy(db_path, db_copy)
        members = [(db_copy, DATA_PREFIX + DB_NAME), (kek_file, KEK_MEMBER)]
        members += [(p, DATA_PREFIX + rel) for p, rel in _data_files(data_dir)]
        files = {name: {"sha256": _sha256(p), "bytes": p.stat().st_size} for p, name in members}
        manifest = {
            "format": FORMAT,
            "format_version": FORMAT_VERSION,
            "hub_version": HUB_VERSION,
            "schema_user_version": user_version,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": files,
        }
        tar_path = tmp / "bundle.tar"
        with tarfile.open(tar_path, "w") as tar:
            raw = json.dumps(manifest, indent=2, sort_keys=True).encode()
            info = tarfile.TarInfo(MANIFEST)
            info.size = len(raw)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(raw))
            for path, name in members:
                info = tarfile.TarInfo(name)
                info.size = path.stat().st_size
                info.mode = 0o600
                with path.open("rb") as f:
                    tar.addfile(info, f)
        enc = backupmod._encrypt_stream(tar_path, out, recipient)
    return {"out": str(out), "files": len(files), "hub_version": HUB_VERSION,
            "schema_user_version": user_version, "key_id": enc["key_id"], "kem": enc["kem"]}


def _safe_name(name: str) -> PurePosixPath:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise MigrateError(f"unsafe path in bundle: {name[:120]!r}")
    return p


def _read_bundle(src: Path, key_path: Path, tmp: Path) -> tuple[dict, Path]:
    key = backupmod.load_private_key(key_path)
    tar_path = tmp / "bundle.tar"
    backupmod.decrypt_file(Path(src), tar_path, key)
    root = tmp / "root"
    root.mkdir(mode=0o700)
    with tarfile.open(tar_path, "r") as tar:
        names = []
        for i, member in enumerate(tar):
            if i >= MAX_MEMBERS:
                raise MigrateError("bundle has too many members")
            if not member.isfile():
                raise MigrateError(f"bundle member is not a regular file: {member.name[:120]!r}")
            if member.size > MAX_MEMBER_BYTES:
                raise MigrateError(f"bundle member too large: {member.name[:120]!r}")
            rel = _safe_name(member.name)
            dest = root.joinpath(*rel.parts)
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tar.extractfile(member) as fsrc, open(dest, "xb") as fdst:
                shutil.copyfileobj(fsrc, fdst)
            os.chmod(dest, 0o600)
            names.append(rel.as_posix())
    tar_path.unlink()
    manifest_path = root / MANIFEST
    if not manifest_path.is_file():
        raise MigrateError("bundle has no manifest")
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("format") != FORMAT or manifest.get("format_version") != FORMAT_VERSION:
        raise MigrateError("not a Photophore migration bundle of a known version")
    files = manifest.get("files") or {}
    extra = set(names) - set(files) - {MANIFEST}
    if extra:
        raise MigrateError(f"bundle holds files the manifest does not list: {sorted(extra)[:3]}")
    for name, meta in files.items():
        path = root.joinpath(*_safe_name(name).parts)
        if not path.is_file():
            raise MigrateError(f"bundle is missing {name}")
        if _sha256(path) != meta.get("sha256"):
            raise MigrateError(f"hash mismatch for {name}")
    if DATA_PREFIX + DB_NAME not in files or KEK_MEMBER not in files:
        raise MigrateError("bundle lacks the database or the KEK")
    return manifest, root


def import_bundle(src: Path, key_path: Path, data_dir: Path | None = None,
                  kek_file: Path | None = None, force: bool = False) -> dict:
    data_dir = Path(data_dir or config.DATA_DIR)
    kek_file = Path(kek_file or keystore.kek_path())
    if (data_dir / DB_NAME).exists() and not force:
        raise MigrateError(f"{data_dir / DB_NAME} exists; pass --force to replace this hub's data")
    with tempfile.TemporaryDirectory(prefix="photophore-migrate-") as tmpdir:
        manifest, root = _read_bundle(Path(src), Path(key_path), Path(tmpdir))
        new_kek = (root / KEK_MEMBER).read_bytes()
        if len(new_kek) != keystore.KEK_BYTES:
            raise MigrateError("the KEK in the bundle has the wrong size")
        if kek_file.exists() and kek_file.read_bytes() != new_kek and not force:
            raise MigrateError(f"{kek_file} exists with a different key; pass --force to replace it")
        db = root / "data" / DB_NAME
        check = sqlite3.connect(db)
        try:
            result = check.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            check.close()
        if result != "ok":
            raise MigrateError(f"integrity check failed: {result}")

        # Everything checked; now write. The KEK first, then the data files,
        # the database last, so a half import never starts as a working hub.
        kek_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_kek = kek_file.with_name(f".{kek_file.name}.import")
        fd = os.open(tmp_kek, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, new_kek)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_kek, kek_file)

        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        written = 0
        for name in sorted(manifest["files"]):
            if not name.startswith(DATA_PREFIX) or name == DATA_PREFIX + DB_NAME:
                continue
            rel = _safe_name(name[len(DATA_PREFIX):])
            dest = data_dir.joinpath(*rel.parts)
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(root.joinpath(*_safe_name(name).parts), dest)
            os.chmod(dest, 0o600)
            written += 1
        for suffix in ("-wal", "-shm"):
            (data_dir / (DB_NAME + suffix)).unlink(missing_ok=True)
        tmp_db = data_dir / f".{DB_NAME}.import"
        shutil.copyfile(db, tmp_db)
        os.chmod(tmp_db, 0o600)
        os.replace(tmp_db, data_dir / DB_NAME)
    return {"data_dir": str(data_dir), "kek": str(kek_file), "files": written + 1,
            "from_hub_version": manifest.get("hub_version"),
            "schema_user_version": manifest.get("schema_user_version")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("export", help="write an encrypted bundle of this hub")
    ex.add_argument("--out", required=True, help="bundle file to create")
    ex.add_argument("--recipient", required=True, help="recipient.pub from backup.py --keygen")
    ex.add_argument("--data", help="data folder (default: PHOTOPHORE_DATA)")
    ex.add_argument("--kek", help="KEK file (default: the hub's KEK path)")
    im = sub.add_parser("import", help="restore a bundle into this install")
    im.add_argument("bundle")
    im.add_argument("--key", required=True, help="recipient.key that matches the export")
    im.add_argument("--data", help="data folder (default: PHOTOPHORE_DATA)")
    im.add_argument("--kek", help="KEK file (default: the hub's KEK path)")
    im.add_argument("--force", action="store_true", help="replace an existing database or KEK")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "export":
            result = export_bundle(Path(args.out), Path(args.recipient),
                                   Path(args.data) if args.data else None,
                                   Path(args.kek) if args.kek else None)
        else:
            result = import_bundle(Path(args.bundle), Path(args.key),
                                   Path(args.data) if args.data else None,
                                   Path(args.kek) if args.kek else None, args.force)
    except (MigrateError, backupmod.BackupError, FileNotFoundError) as exc:
        print(f"migrate: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
