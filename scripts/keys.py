#!/usr/bin/env python
"""Key-encryption key (KEK) status and rewrap. NIST SC-12, IA-5(2).

    keys.py status              count wrapped and plaintext values, show the KEK path and mode
    keys.py rewrap OLD NEW      move every wrapped value to a new KEK file

status prints counts only; it never prints a key. rewrap reads every secret
with the old KEK and writes it under a new one in a single transaction.
Refuses to overwrite the new file unless --force is given. A plaintext
value found during rewrap is wrapped under the new KEK, the same as the
startup migration. See docs/SECURITY.md, "Key wrapping and rotation".
"""
import argparse
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db as dbmod, keystore


def _counts(conn) -> dict:
    out = {"sensor_keys": [0, 0], "server_secret": [0, 0], "user_secrets": [0, 0]}
    for row in conn.execute("SELECT key FROM sensor_keys").fetchall():
        out["sensor_keys"][0 if keystore.is_wrapped(row["key"]) else 1] += 1
    row = conn.execute("SELECT value FROM settings WHERE key='server_secret'").fetchone()
    if row is not None:
        out["server_secret"][0 if keystore.is_wrapped(row["value"]) else 1] += 1
    for row in conn.execute("SELECT value FROM user_secrets").fetchall():
        out["user_secrets"][0 if keystore.is_wrapped(row["value"]) else 1] += 1
    return out


def cmd_status(args) -> int:
    path = keystore.kek_path()
    print(f"KEK path: {path}")
    if not path.exists():
        print("KEK file: missing. The hub creates it with mode 0600 on first start.")
    else:
        mode = stat.S_IMODE(path.stat().st_mode)
        flag = "" if not mode & 0o077 else "  REFUSED: group or other can read it"
        print(f"KEK mode: {mode:04o}{flag}")
    dbmod.init_schema()
    conn = dbmod.get_conn()
    for name, (wrapped, plain) in _counts(conn).items():
        print(f"{name}: {wrapped} wrapped, {plain} plaintext")
    return 0


def cmd_rewrap(args) -> int:
    old_path, new_path = Path(args.old), Path(args.new)
    old_store = keystore.KeyStore(keystore.load_kek(old_path))
    if new_path.exists() and not args.force:
        print(f"rewrap: {new_path} exists; pass --force to replace it", file=sys.stderr)
        return 2
    # A fresh random KEK, written to a temp file and moved into place so the
    # new file never exists under a loose mode or a half write.
    tmp = new_path.with_name(new_path.name + ".new")
    new_kek = keystore.create_kek(tmp)
    os.replace(tmp, new_path)
    new_store = keystore.KeyStore(new_kek)
    dbmod.init_schema()
    conn = dbmod.get_conn()
    wrapped = plain = 0
    for row in conn.execute("SELECT sensor_pk, key FROM sensor_keys").fetchall():
        purpose = f"sensor_key:{row['sensor_pk']}"
        if keystore.is_wrapped(row["key"]):
            value = old_store.unwrap(row["key"], purpose)
        else:
            value = row["key"]
            plain += 1
        conn.execute("UPDATE sensor_keys SET key=? WHERE sensor_pk=?",
                     (new_store.wrap(value, purpose), row["sensor_pk"]))
        wrapped += 1
    row = conn.execute("SELECT value FROM settings WHERE key='server_secret'").fetchone()
    if row is not None:
        if keystore.is_wrapped(row["value"]):
            value = old_store.unwrap(row["value"], "server_secret")
        else:
            value = row["value"]
            plain += 1
        conn.execute("UPDATE settings SET value=? WHERE key='server_secret'",
                     (new_store.wrap(value, "server_secret"),))
        wrapped += 1
    for row in conn.execute("SELECT user_id, name, value FROM user_secrets").fetchall():
        purpose = f"user_secret:{row['user_id']}:{row['name']}"
        if keystore.is_wrapped(row["value"]):
            value = old_store.unwrap(row["value"], purpose)
        else:
            value = row["value"]
            plain += 1
        conn.execute("UPDATE user_secrets SET value=? WHERE user_id=? AND name=?",
                     (new_store.wrap(value, purpose), row["user_id"], row["name"]))
        wrapped += 1
    conn.commit()
    keystore.reset()
    print(f"rewrapped {wrapped} values under {new_path} ({plain} were plaintext and are now wrapped)")
    print("keep the new KEK file safe and back it up separately from the database")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="KEK status and rewrap for the Photophore hub")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="count wrapped and plaintext values; never prints keys")
    rewrap = sub.add_parser("rewrap", help="move every wrapped value to a new KEK file")
    rewrap.add_argument("old", help="path of the current KEK file")
    rewrap.add_argument("new", help="path of the new KEK file")
    rewrap.add_argument("--force", action="store_true", help="replace the new file if it exists")
    args = parser.parse_args()
    try:
        return cmd_status(args) if args.command == "status" else cmd_rewrap(args)
    except keystore.KeystoreError as exc:
        print(f"keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())