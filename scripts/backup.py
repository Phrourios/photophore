#!/usr/bin/env python3
"""Consistent SQLite backup with rotation, optionally encrypted.

Uses the SQLite backup API, so a running hub is safe. The copy is written to
a temporary name, checked with PRAGMA integrity_check, then renamed.

When a recipient public key is set (--recipient or
PHOTOPHORE_BACKUP_RECIPIENT), the database copy is encrypted before it is
written: a hybrid X25519 + ML-KEM-768 key agreement over the recipient key,
HKDF-SHA-384 for the file key, then AES-256-GCM in 1 MiB chunks. The hub
needs only the public key, so a stolen backup stays unreadable.

With no recipient, the backup is a plain copy (mode 0600) as before, and a
warning goes to stderr. Old backups beyond --keep are removed; nothing else
is touched.
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"PHOTOBKP"
VERSION = 1
CHUNK_SIZE = 1 << 20
KEM_HYBRID = "X25519+ML-KEM-768"
KEM_X25519 = "X25519"
KDF_NAME = "HKDF-SHA384"
AEAD_NAME = "AES-256-GCM"
RECIPIENT_FORMAT = "photophore-backup-recipient/1"
MAX_HEADER = 1 << 20


class BackupError(Exception):
    pass


def _mlkem():
    """Return the ML-KEM-768 classes, or None when the build lacks them."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError:
        return None
    return mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey


def _key_id(kem: str, x_pub: bytes, ml_pub: bytes | None) -> str:
    material = json.dumps(
        {
            "kem": kem,
            "x25519_public": x_pub.hex(),
            "mlkem768_public": ml_pub.hex() if ml_pub else None,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(material)
    return digest.finalize().hex()[:32]


def keygen(out_dir: Path) -> dict:
    """Write recipient.pub (safe to copy to the hub) and recipient.key."""
    out_dir.mkdir(parents=True, exist_ok=True)
    x_priv = x25519.X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes_raw()
    classes = _mlkem()
    ml_priv = classes[0].generate() if classes else None
    ml_pub = ml_priv.public_key().public_bytes_raw() if ml_priv else None
    kem = KEM_HYBRID if ml_priv else KEM_X25519
    key_id = _key_id(kem, x_pub, ml_pub)

    public = {
        "format": RECIPIENT_FORMAT,
        "kem": kem,
        "key_id": key_id,
        "x25519_public": x_pub.hex(),
        "mlkem768_public": ml_pub.hex() if ml_pub else None,
    }
    private = {
        "format": RECIPIENT_FORMAT,
        "kem": kem,
        "key_id": key_id,
        "x25519_private": x_priv.private_bytes_raw().hex(),
        "mlkem768_private": ml_priv.private_bytes_raw().hex() if ml_priv else None,
    }

    pub_path = out_dir / "recipient.pub"
    key_path = out_dir / "recipient.key"
    _write_private(pub_path, json.dumps(public, indent=2, sort_keys=True) + "\n", 0o644)
    _write_private(key_path, json.dumps(private, indent=2, sort_keys=True) + "\n", 0o600)
    return {"public": str(pub_path), "private": str(key_path),
            "kem": kem, "key_id": key_id}


def _write_private(path: Path, text: str, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def load_recipient(path: Path) -> dict:
    data = json.loads(Path(path).read_text())
    if data.get("format") != RECIPIENT_FORMAT:
        raise BackupError(f"{path}: not a Photophore backup recipient file")
    if data.get("kem") not in (KEM_HYBRID, KEM_X25519):
        raise BackupError(f"{path}: unsupported KEM {data.get('kem')!r}")
    if data["kem"] == KEM_HYBRID and _mlkem() is None:
        raise BackupError(
            f"{path}: recipient needs ML-KEM-768, which this cryptography build lacks")
    return data


def load_private_key(path: Path) -> dict:
    data = json.loads(Path(path).read_text())
    if data.get("format") != RECIPIENT_FORMAT:
        raise BackupError(f"{path}: not a Photophore backup key file")
    if data.get("kem") not in (KEM_HYBRID, KEM_X25519):
        raise BackupError(f"{path}: unsupported KEM {data.get('kem')!r}")
    if data["kem"] == KEM_HYBRID and _mlkem() is None:
        raise BackupError(
            f"{path}: key needs ML-KEM-768, which this cryptography build lacks")
    return data


def _derive_file_key(salt: bytes, x_shared: bytes, ml_shared: bytes | None,
                     eph_public: bytes, kem_ciphertext: bytes | None, key_id: str) -> bytes:
    # The info string binds the key to this file's ephemeral X25519 key, its
    # ML-KEM ciphertext and the recipient, so each KEM output only counts with
    # the exact transcript that produced it.
    info = (b"photophore-backup-v1 file key|" + eph_public + b"|"
            + (kem_ciphertext or b"") + b"|" + key_id.encode())
    hkdf = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info)
    return hkdf.derive(x_shared + (ml_shared or b""))


def _encrypt_stream(src: Path, dst: Path, recipient: dict) -> dict:
    x_pub = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(recipient["x25519_public"]))
    eph = x25519.X25519PrivateKey.generate()
    x_shared = eph.exchange(x_pub)
    ml_ct = None
    ml_shared = None
    if recipient["kem"] == KEM_HYBRID:
        classes = _mlkem()
        if classes is None:
            raise BackupError("recipient needs ML-KEM-768, this build lacks it")
        ml_pub = classes[1].from_public_bytes(
            bytes.fromhex(recipient["mlkem768_public"]))
        ml_shared, ml_ct = ml_pub.encapsulate()

    salt = os.urandom(32)
    file_key = _derive_file_key(salt, x_shared, ml_shared,
                                eph.public_key().public_bytes_raw(), ml_ct, recipient["key_id"])
    header = {
        "version": VERSION,
        "alg": {"kem": recipient["kem"], "kdf": KDF_NAME, "aead": AEAD_NAME,
                "chunk_size": CHUNK_SIZE},
        "key_id": recipient["key_id"],
        "ephemeral_public": eph.public_key().public_bytes_raw().hex(),
        "kem_ciphertext": ml_ct.hex() if ml_ct else None,
        "salt": salt.hex(),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    prelude = MAGIC + bytes([VERSION]) + len(header_bytes).to_bytes(4, "big") + header_bytes

    aead = AESGCM(file_key)
    index = 0
    with src.open("rb") as fsrc, dst.open("wb") as fdst:
        fdst.write(prelude)
        pending = fsrc.read(CHUNK_SIZE)
        while True:
            nxt = fsrc.read(CHUNK_SIZE)
            final = nxt == b""
            aad = prelude + index.to_bytes(8, "big") + (b"\x01" if final else b"\x00")
            nonce = b"\x00" * 4 + index.to_bytes(8, "big")
            ct = aead.encrypt(nonce, pending, aad)
            fdst.write(len(ct).to_bytes(4, "big"))
            fdst.write(ct)
            index += 1
            if final:
                break
            pending = nxt
    os.chmod(dst, 0o600)
    return {"kem": recipient["kem"], "key_id": recipient["key_id"],
            "chunks": index}


def decrypt_file(src: Path, dst: Path, key_data: dict) -> dict:
    with src.open("rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise BackupError(f"{src}: not a Photophore encrypted backup")
        version = f.read(1)
        if len(version) != 1 or version[0] != VERSION:
            raise BackupError(f"{src}: unsupported backup version {version!r}")
        length = f.read(4)
        if len(length) != 4:
            raise BackupError(f"{src}: truncated header")
        header_len = int.from_bytes(length, "big")
        if not 0 < header_len <= MAX_HEADER:
            raise BackupError(f"{src}: bad header length {header_len}")
        header_bytes = f.read(header_len)
        if len(header_bytes) != header_len:
            raise BackupError(f"{src}: truncated header")
        prelude = MAGIC + version + length + header_bytes
        try:
            header = json.loads(header_bytes)
        except ValueError as exc:
            raise BackupError(f"{src}: bad header JSON") from exc
        alg = header.get("alg", {})
        if header.get("key_id") != key_data.get("key_id"):
            raise BackupError("wrong key: header key id does not match")
        if alg.get("kem") != key_data.get("kem"):
            raise BackupError(
                f"header KEM {alg.get('kem')!r} does not match key {key_data.get('kem')!r}")

        eph_pub = x25519.X25519PublicKey.from_public_bytes(
            bytes.fromhex(header["ephemeral_public"]))
        x_priv = x25519.X25519PrivateKey.from_private_bytes(
            bytes.fromhex(key_data["x25519_private"]))
        x_shared = x_priv.exchange(eph_pub)
        ml_shared = None
        if alg["kem"] == KEM_HYBRID:
            classes = _mlkem()
            if classes is None:
                raise BackupError("backup needs ML-KEM-768, this build lacks it")
            ml_priv = classes[0].from_seed_bytes(
                bytes.fromhex(key_data["mlkem768_private"]))
            ml_shared = ml_priv.decapsulate(bytes.fromhex(header["kem_ciphertext"]))
        ct_hex = header.get("kem_ciphertext")
        file_key = _derive_file_key(bytes.fromhex(header["salt"]), x_shared, ml_shared,
                                    bytes.fromhex(header["ephemeral_public"]),
                                    bytes.fromhex(ct_hex) if ct_hex else None,
                                    str(header["key_id"]))

        aead = AESGCM(file_key)
        index = 0
        next_len_raw = f.read(4)
        tmp = dst.with_name(f".{dst.name}.part")
        try:
            with tmp.open("wb") as out:
                while next_len_raw:
                    if len(next_len_raw) != 4:
                        raise BackupError(f"{src}: truncated chunk length")
                    n = int.from_bytes(next_len_raw, "big")
                    if not 16 <= n <= CHUNK_SIZE + 16:
                        raise BackupError(f"{src}: bad chunk length {n}")
                    ct = f.read(n)
                    if len(ct) != n:
                        raise BackupError(f"{src}: truncated chunk")
                    peek = f.read(4)
                    final = peek == b""
                    if peek and len(peek) != 4:
                        raise BackupError(f"{src}: truncated chunk length")
                    aad = prelude + index.to_bytes(8, "big") + (b"\x01" if final else b"\x00")
                    nonce = b"\x00" * 4 + index.to_bytes(8, "big")
                    try:
                        pt = aead.decrypt(nonce, ct, aad)
                    except InvalidTag as exc:
                        raise BackupError(
                            f"{src}: authentication failed at chunk {index}") from exc
                    out.write(pt)
                    index += 1
                    next_len_raw = peek
                if index == 0:
                    raise BackupError(f"{src}: no chunks")
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
    return {"chunks": index, "kem": alg["kem"], "key_id": header["key_id"]}


def _backup_plain(db_path: Path, final: Path) -> None:
    tmp = final.with_name(f".{final.name}.tmp")
    dst = sqlite3.connect(tmp)
    try:
        src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            src.backup(dst)
        finally:
            src.close()
        check = dst.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"integrity check failed: {check}")
    except Exception:
        dst.close()
        tmp.unlink(missing_ok=True)
        raise
    dst.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, final)


def backup(db_path: Path, out_dir: Path, keep: int = 7,
           recipient_path: Path | None = None) -> dict:
    if not db_path.exists():
        raise FileNotFoundError(f"no database at {db_path}")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    recipient = load_recipient(recipient_path) if recipient_path else None
    suffix = ".db.enc" if recipient else ".db"
    final = out_dir / f"photophore-{stamp}{suffix}"
    result = {"backup": str(final), "encrypted": bool(recipient),
              "kem": recipient["kem"] if recipient else None,
              "key_id": recipient["key_id"] if recipient else None,
              "removed": []}

    if recipient is None:
        _backup_plain(db_path, final)
    else:
        plain = out_dir / f".photophore-{stamp}.db.plain"
        _backup_plain(db_path, plain)
        enc_tmp = out_dir / f".{final.name}.tmp"
        try:
            info = _encrypt_stream(plain, enc_tmp, recipient)
        except Exception:
            enc_tmp.unlink(missing_ok=True)
            raise
        finally:
            plain.unlink(missing_ok=True)
        os.chmod(enc_tmp, 0o600)
        os.replace(enc_tmp, final)
        result["chunks"] = info["chunks"]

    backups = sorted(p for p in out_dir.iterdir()
                     if p.name.startswith("photophore-")
                     and (p.name.endswith(".db") or p.name.endswith(".db.enc")))
    while len(backups) > max(1, keep):
        old = backups.pop(0)
        old.unlink()
        result["removed"].append(str(old))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(config.DATA_DIR / "backups"),
                        help="directory for backup files")
    parser.add_argument("--keep", type=int, default=7,
                        help="number of backups to keep (default 7)")
    parser.add_argument("--recipient",
                        default=os.environ.get("PHOTOPHORE_BACKUP_RECIPIENT") or None,
                        help="recipient.pub for encrypted backups "
                             "(default: $PHOTOPHORE_BACKUP_RECIPIENT)")
    parser.add_argument("--keygen", metavar="DIR",
                        help="write recipient.pub and recipient.key to DIR and exit")
    args = parser.parse_args()
    try:
        if args.keygen:
            print(json.dumps(keygen(Path(args.keygen))))
            return 0
        if args.recipient:
            recipient_path = Path(args.recipient)
        else:
            recipient_path = None
            print("warning: no backup recipient set, writing a plain backup; "
                  "set PHOTOPHORE_BACKUP_RECIPIENT or pass --recipient",
                  file=sys.stderr)
        result = backup(config.DB_PATH, Path(args.out), args.keep, recipient_path)
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
