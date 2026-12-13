"""Drop: zero-knowledge file sharing.

The server stores ciphertext only. Keys never arrive: a key link carries the
key in the URL fragment, which browsers never send to a server; a password
link derives the key in the browser from PBKDF2. The AES-GCM auth tag is the
verifier, so nothing password-related is stored either.
"""
import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse

from .. import config
from ..auth import Auth, csrf_ok, now_iso
from ..main import TEMPLATES

router = APIRouter()


def _lookup(conn, token):
    return conn.execute(
        "SELECT l.id AS link_id, l.expires_at AS link_expires, l.max_uses, l.uses, "
        "d.id AS drop_id, d.name, d.mime, d.size, d.mode, d.blob_uuid, d.expires_at, d.kdf_iters, d.kdf_salt "
        "FROM drop_links l JOIN drops d ON d.id = l.drop_id WHERE l.token_hash=?",
        (hashlib.sha256(token.encode()).hexdigest(),),
    ).fetchone()


def _claim_slot(conn, link_id):
    """Claim one download slot atomically; True means this request got it.

    The limit check and the increment run as one statement, so parallel
    requests cannot slip past a stale read. A rowcount of 1 means this request
    claimed the slot; 0 means the limit was already reached. max_uses=0 means
    unlimited.
    """
    cur = conn.execute(
        "UPDATE drop_links SET uses=uses+1 WHERE id=? AND (max_uses=0 OR uses<max_uses)",
        (link_id,),
    )
    return cur.rowcount == 1


@router.get("/drop", response_class=HTMLResponse)
def drop_page(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return RedirectResponse("/login", status_code=303)
    rows = auth.conn.execute(
        "SELECT id, name, mime, size, mode, created_at, expires_at, max_downloads, downloads "
        "FROM drops WHERE user_id=? ORDER BY id DESC",
        (auth.user_id,),
    ).fetchall()
    return TEMPLATES.TemplateResponse(
        request,
        "drop.html",
        {
            "auth": auth,
            "csrf": auth.csrf(),
            "rows": rows,
            "expiry_choices": config.EXPIRY_CHOICES,
            "kdf_iters": config.KDF_ITERS,
            "max_upload": config.MAX_UPLOAD_BYTES,
        },
    )


@router.post("/api/drop")
async def upload(request: Request):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)

    q = request.query_params
    name = (q.get("name") or "").strip().replace("/", "_").replace("\\", "_")[:200]
    mode = q.get("mode") or "key"
    mime = (q.get("mime") or "application/octet-stream")[:100]
    kdf_salt = (q.get("kdf_salt") or "").strip()
    try:
        expires_in = int(q.get("expires_in") or 0)
    except ValueError:
        expires_in = 0
    try:
        max_downloads = max(0, min(int(q.get("max_downloads") or 0), 1000))
    except ValueError:
        max_downloads = 0

    if mode not in ("key", "password"):
        return JSONResponse({"error": "bad mode"}, status_code=400)
    if mode == "password" and not kdf_salt:
        return JSONResponse({"error": "kdf_salt required for password mode"}, status_code=400)
    if not name:
        return JSONResponse({"error": "name required"}, status_code=400)

    blob_uuid = str(uuid.uuid4())
    blob_path = config.DROPS_DIR / f"{blob_uuid}.bin"
    fd = os.open(blob_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    total = 0
    try:
        with os.fdopen(fd, "wb") as f:
            async for chunk in request.stream():
                total += len(chunk)
                if total > config.MAX_UPLOAD_BYTES:
                    raise ValueError("too large")
                f.write(chunk)
    except ValueError:
        os.unlink(blob_path)
        return JSONResponse({"error": "file too large"}, status_code=413)
    if total == 0:
        os.unlink(blob_path)
        return JSONResponse({"error": "empty file"}, status_code=400)

    expires_at = None
    if expires_in > 0:
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat(timespec="seconds")

    conn = auth.conn
    cur = conn.execute(
        "INSERT INTO drops (user_id, name, mime, size, blob_uuid, mode, kdf_salt, kdf_iters, "
        "created_at, expires_at, max_downloads, downloads) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (auth.user_id, name, mime, total, blob_uuid, mode, kdf_salt or None, config.KDF_ITERS,
         now_iso(), expires_at, max_downloads, 0),
    )
    conn.commit()
    drop_id = cur.lastrowid

    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO drop_links (drop_id, token_hash, expires_at, max_uses, uses) VALUES (?,?,?,?,?)",
        (drop_id, hashlib.sha256(token.encode()).hexdigest(), expires_at, max_downloads, 0),
    )
    conn.commit()
    return JSONResponse({"ok": True, "id": drop_id, "token": token, "url": f"/drop/{token}", "expires_at": expires_at})


@router.get("/drop/{token}", response_class=HTMLResponse)
def view(request: Request, token: str):
    auth = Auth(request)
    row = _lookup(auth.conn, token)
    if row is None:
        return HTMLResponse("<h1>Not found</h1><p>This drop link does not exist.</p>", status_code=404)
    return TEMPLATES.TemplateResponse(
        request,
        "drop_view.html",
        {
            "auth": auth,
            "csrf": auth.csrf(),
            "token": token,
            "name": row["name"],
            "size": row["size"],
            "mime": row["mime"],
            "mode": row["mode"],
            "kdf_iters": row["kdf_iters"],
            "expires_at": row["expires_at"],
        },
    )


@router.get("/api/drop/{token}/meta")
def meta(request: Request, token: str):
    """Public, non-secret metadata the receiver's browser needs: the KDF salt
    for password drops. Never returns anything that helps unlock a key link."""
    auth = Auth(request)
    row = _lookup(auth.conn, token)
    if row is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse({"mode": row["mode"], "kdf_iters": row["kdf_iters"], "kdf_salt": row["kdf_salt"]})


@router.get("/api/drop/{token}/blob")
def download(request: Request, token: str):
    auth = Auth(request)
    conn = auth.conn
    row = _lookup(conn, token)
    if row is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    now = now_iso()
    if row["link_expires"] and row["link_expires"] < now:
        return JSONResponse({"error": "expired"}, status_code=410)
    claimed = _claim_slot(conn, row["link_id"])
    if claimed:
        conn.execute("UPDATE drops SET downloads=downloads+1 WHERE id=?", (row["drop_id"],))
    # Commit either way: this closes the transaction the claim opened and
    # releases its write lock even when the slot was already taken.
    conn.commit()
    if not claimed:
        return JSONResponse({"error": "download limit reached"}, status_code=410)
    path = config.DROPS_DIR / f"{row['blob_uuid']}.bin"
    if not path.exists():
        return JSONResponse({"error": "blob missing"}, status_code=404)
    return FileResponse(path, media_type="application/octet-stream", filename=row["name"])


@router.delete("/api/drop/{drop_id}")
def delete(request: Request, drop_id: int):
    auth = Auth(request)
    if auth.session is None:
        return JSONResponse({"error": "auth"}, status_code=401)
    if not csrf_ok(auth, request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    row = auth.conn.execute(
        "SELECT blob_uuid FROM drops WHERE id=? AND user_id=?", (drop_id, auth.user_id)
    ).fetchone()
    if row is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    path = config.DROPS_DIR / f"{row['blob_uuid']}.bin"
    if path.exists():
        os.unlink(path)
    auth.conn.execute("DELETE FROM drop_links WHERE drop_id=?", (drop_id,))
    auth.conn.execute("DELETE FROM drops WHERE id=?", (drop_id,))
    auth.conn.commit()
    return JSONResponse({"ok": True})