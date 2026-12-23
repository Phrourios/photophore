"""Check the hub's own TLS certificate and the local CA beside it.

The check runs at the start of findings.derive(), so every ingest and admin
page load keeps it current. It reads only the paths in PHOTOPHORE_TLS_CERT
and the local CA file ca.crt.pem in the same directory. It records a
hub.tls event only when conditions change, and a clear event when a
condition disappears, so a quiet day writes no rows.

Conditions:

- hub-cert-expired / hub-cert-expiring (within 30 days)
- ingest-ca-missing (ca.crt.pem absent next to the hub certificate)
- ca-expired / ca-expiring (within 30 days)

No TLS certificate configured means plain HTTP, which is for the same host
only; this check writes nothing in that case.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import platform_store as store

CA_NAME = "ca.crt.pem"
WARN_DAYS = 30
KIND = "hub.tls"
STATE_KEY = "hub.tls.state"
INTEGRATION_NAME = "hub-tls"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _not_after(cert) -> datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    if value is not None:
        return value
    return cert.not_valid_after.replace(tzinfo=timezone.utc)


def _load(certfile: str):
    from cryptography import x509

    return x509.load_pem_x509_certificate(Path(certfile).read_bytes())


def certificate_conditions(certfile: str, now: datetime | None = None) -> list[dict]:
    """The conditions on the hub certificate and its CA file, as dicts.

    Each dict has code, severity, target, summary and data. An unreadable
    certificate file is reported as hub-cert-unreadable.
    """
    moment = now or _now()
    cert_path = Path(certfile)
    conditions: list[dict] = []
    try:
        cert = _load(str(cert_path))
    except Exception:
        return [{
            "code": "hub-cert-unreadable",
            "severity": "high",
            "target": str(cert_path),
            "summary": "Hub TLS certificate file cannot be read",
            "data": {"code": "hub-cert-unreadable", "path": str(cert_path)},
        }]
    expires = _not_after(cert)
    days = (expires - moment).total_seconds() / 86400.0
    expires_text = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    if days <= 0:
        conditions.append({
            "code": "hub-cert-expired",
            "severity": "high",
            "target": str(cert_path),
            "summary": f"Hub TLS certificate expired on {expires_text}",
            "data": {"code": "hub-cert-expired", "expires": expires_text,
                     "path": str(cert_path)},
        })
    elif days <= WARN_DAYS:
        conditions.append({
            "code": "hub-cert-expiring",
            "severity": "medium",
            "target": str(cert_path),
            "summary": f"Hub TLS certificate expires on {expires_text} ({int(days)} days)",
            "data": {"code": "hub-cert-expiring", "expires": expires_text,
                     "days_left": int(days), "path": str(cert_path)},
        })

    ca_path = cert_path.parent / CA_NAME
    if not ca_path.exists():
        conditions.append({
            "code": "ingest-ca-missing",
            "severity": "medium",
            "target": str(ca_path),
            "summary": "Local CA certificate is missing next to the hub certificate",
            "data": {"code": "ingest-ca-missing", "path": str(ca_path)},
        })
        return conditions
    try:
        ca = _load(str(ca_path))
    except Exception:
        conditions.append({
            "code": "ingest-ca-missing",
            "severity": "medium",
            "target": str(ca_path),
            "summary": "Local CA certificate file cannot be read",
            "data": {"code": "ingest-ca-missing", "path": str(ca_path)},
        })
        return conditions
    ca_expires = _not_after(ca)
    ca_days = (ca_expires - moment).total_seconds() / 86400.0
    ca_text = ca_expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    if ca_days <= 0:
        conditions.append({
            "code": "ca-expired",
            "severity": "high",
            "target": str(ca_path),
            "summary": f"Local CA certificate expired on {ca_text}",
            "data": {"code": "ca-expired", "expires": ca_text, "path": str(ca_path)},
        })
    elif ca_days <= WARN_DAYS:
        conditions.append({
            "code": "ca-expiring",
            "severity": "medium",
            "target": str(ca_path),
            "summary": f"Local CA certificate expires on {ca_text} ({int(ca_days)} days)",
            "data": {"code": "ca-expiring", "expires": ca_text,
                     "days_left": int(ca_days), "path": str(ca_path)},
        })
    return conditions


def check(conn, environ=None, now: datetime | None = None) -> int:
    """Record hub.tls events when the cert conditions changed. Returns the count."""
    env = os.environ if environ is None else environ
    certfile = (env.get("PHOTOPHORE_TLS_CERT") or "").strip()
    if not certfile:
        return 0
    conditions = certificate_conditions(certfile, now=now)
    marker = json.dumps(
        sorted((c["code"], c["target"], str(c["data"].get("expires") or ""))
               for c in conditions),
        sort_keys=True, separators=(",", ":"),
    )
    row = conn.execute("SELECT value FROM settings WHERE key=?", (STATE_KEY,)).fetchone()
    if row is not None and row["value"] == marker:
        return 0
    previous: list[tuple[str, str]] = []
    if row is not None:
        try:
            parsed = json.loads(row["value"])
        except (TypeError, ValueError):
            parsed = []
        if isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, list) and len(entry) >= 2:
                    previous.append((str(entry[0]), str(entry[1])))
    # A file that cannot be read says nothing about the conditions inside it.
    # Keep those, so that "not checked" never closes a finding.
    codes = {c["code"] for c in conditions}
    unread = {"hub-cert-expiring", "hub-cert-expired", "ingest-ca-missing"} if "hub-cert-unreadable" in codes else set()
    if codes & {"hub-cert-unreadable", "ingest-ca-missing"}:
        unread |= {"ca-expiring", "ca-expired"}
    current_keys = {(c["code"], c["target"]) for c in conditions}
    kept = [key for key in previous if key[0] in unread and key not in current_keys]
    current_keys.update(kept)
    if kept:
        marker = json.dumps(sorted([*json.loads(marker), *([code, target, ""] for code, target in kept)]),
                            sort_keys=True, separators=(",", ":"))
        if row is not None and row["value"] == marker:
            return 0
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (STATE_KEY, marker),
    )
    conn.commit()
    clears = [key for key in previous if key not in current_keys]
    if not conditions and not clears:
        return 0
    items = [(KIND, "info", t, f"Hub TLS condition cleared: {code}",
              {"code": code, "clear": True}) for code, t in clears]
    items += [(KIND, c["severity"], c["target"], c["summary"][:200], c["data"])
              for c in conditions]
    import uuid

    sensor = store.integration_sensor(conn, INTEGRATION_NAME)
    events = [{"v": 1, "sensor_id": sensor["name"], "event_id": str(uuid.uuid4()),
               "ts": store.now_iso(), "kind": k, "severity": sev, "target": t,
               "summary": summ, "data": d}
              for k, sev, t, summ, d in items]
    store.ingest_batch(conn, sensor, events,
                       kinds=store.EVENT_KINDS + store.INTEGRATION_EVENT_KINDS + store.HUB_EVENT_KINDS)
    return len(items)
