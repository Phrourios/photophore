"""Hub TLS certificate and local CA checks, and the confidence/coverage fields."""
from datetime import datetime, timedelta, timezone

from app import certcheck, db as dbmod, findings, tls


def _events(conn):
    return conn.execute("SELECT * FROM events WHERE kind='hub.tls'").fetchall()


def _findings(conn):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM findings WHERE kind='hub.tls' ORDER BY id").fetchall()]


def test_no_tls_env_writes_nothing(admin_client, monkeypatch):
    monkeypatch.delenv("PHOTOPHORE_TLS_CERT", raising=False)
    conn = dbmod.get_conn()
    findings.derive(conn)
    assert _events(conn) == []
    assert _findings(conn) == []


def test_expiring_cert_creates_a_medium_finding(admin_client, tmp_path, monkeypatch):
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    key, cert = tls.issue_server(directory, "hub", dns_names=["hub.local"], days=10)
    monkeypatch.setenv("PHOTOPHORE_TLS_CERT", str(cert))
    monkeypatch.setenv("PHOTOPHORE_TLS_KEY", str(key))
    conn = dbmod.get_conn()
    findings.derive(conn)
    rows = _findings(conn)
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"
    assert "expires on" in rows[0]["title"]
    listed = findings.list_findings(conn, state=findings.STATE_OPEN)
    assert listed[0]["confidence"] == "confirmed"
    assert listed[0]["coverage"] == "direct"


def test_expired_cert_creates_a_high_finding(admin_client, tmp_path, monkeypatch):
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    key, cert = tls.issue_server(directory, "hub", dns_names=["hub.local"], days=1)
    monkeypatch.setenv("PHOTOPHORE_TLS_CERT", str(cert))
    monkeypatch.setenv("PHOTOPHORE_TLS_KEY", str(key))
    later = datetime.now(timezone.utc) + timedelta(days=3)
    monkeypatch.setattr(certcheck, "_now", lambda: later)
    conn = dbmod.get_conn()
    findings.derive(conn)
    rows = _findings(conn)
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert "expired on" in rows[0]["title"]


def test_missing_ca_creates_a_finding(admin_client, tmp_path, monkeypatch):
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    key, cert = tls.issue_server(directory, "hub", dns_names=["hub.local"], days=90)
    (directory / "ca.crt.pem").unlink()
    monkeypatch.setenv("PHOTOPHORE_TLS_CERT", str(cert))
    monkeypatch.setenv("PHOTOPHORE_TLS_KEY", str(key))
    conn = dbmod.get_conn()
    findings.derive(conn)
    rows = _findings(conn)
    assert len(rows) == 1
    assert rows[0]["severity"] == "medium"
    assert "Local CA certificate is missing" in rows[0]["title"]


def test_repeat_derive_does_not_add_events(admin_client, tmp_path, monkeypatch):
    directory = tmp_path / "tls"
    tls.init_ca(directory)
    key, cert = tls.issue_server(directory, "hub", dns_names=["hub.local"], days=10)
    monkeypatch.setenv("PHOTOPHORE_TLS_CERT", str(cert))
    monkeypatch.setenv("PHOTOPHORE_TLS_KEY", str(key))
    conn = dbmod.get_conn()
    findings.derive(conn)
    findings.derive(conn)
    assert len(_events(conn)) == 1
    assert len(_findings(conn)) == 1


def test_unreadable_cert_is_a_high_finding(admin_client, tmp_path, monkeypatch):
    bad = tmp_path / "hub.crt.pem"
    bad.write_text("not a certificate")
    monkeypatch.setenv("PHOTOPHORE_TLS_CERT", str(bad))
    conn = dbmod.get_conn()
    findings.derive(conn)
    rows = _findings(conn)
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert "cannot be read" in rows[0]["title"]


def test_findings_carry_confidence_and_coverage(admin_client):
    from tests.test_platform_admin import add, make_sensor

    conn = dbmod.get_conn()
    scanner = make_sensor(conn)
    add(conn, scanner, "ai.exposure", "high", "192.168.1.10:9090",
        "llama-swap found, auth none", {"service": "llama-swap", "auth": "none", "finding": "no-auth"})
    add(conn, scanner, "scan.diff", "medium", "192.168.1.10:9090",
        "port opened", {"change": "port-open", "finding": "port-open", "service": "llama-swap"})
    findings.derive(conn)
    rows = {r["kind"]: r for r in findings.list_findings(conn, state=findings.STATE_OPEN)}
    assert rows["ai.exposure"]["confidence"] == "confirmed"
    assert rows["ai.exposure"]["coverage"] == "direct"
    assert rows["scan.diff"]["confidence"] == "likely"
    assert rows["scan.diff"]["coverage"] == "derived"
    assert findings.dimensions("unknown.kind") == {
        "confidence": "possible", "coverage": "unverified"}
