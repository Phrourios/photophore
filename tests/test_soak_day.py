"""scripts/soak_day.py: the daily soak record. Offline; a synthetic hub database."""
import importlib.util
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("soak_day", ROOT / "scripts" / "soak_day.py")
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)

NOW = datetime.now(timezone.utc)
RECENT = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
OLD = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")


def hub_db(path: Path, findings) -> Path:
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE events (id INTEGER PRIMARY KEY, kind TEXT, received_at TEXT);
        CREATE TABLE findings (id INTEGER PRIMARY KEY, kind TEXT, severity TEXT, target TEXT, title TEXT,
                               state TEXT, first_seen TEXT, last_seen TEXT);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY, ts TEXT);
        CREATE TABLE ledger (id INTEGER PRIMARY KEY, ts TEXT);
        CREATE TABLE sensors (id INTEGER PRIMARY KEY, revoked_at TEXT);
        PRAGMA user_version = 2;
    """)
    conn.executemany("INSERT INTO events (kind, received_at) VALUES (?, ?)",
                     [("scan.host", RECENT), ("scan.host", RECENT), ("pot.hit", RECENT), ("scan.host", OLD)])
    conn.executemany("INSERT INTO findings (kind, severity, target, title, state, first_seen, last_seen) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)", [(*f, RECENT, RECENT) for f in findings])
    conn.execute("INSERT INTO alerts (ts) VALUES (?)", (RECENT,))
    conn.execute("INSERT INTO ledger (ts) VALUES (?)", (OLD,))
    conn.execute("INSERT INTO sensors (revoked_at) VALUES (NULL)")
    conn.commit()
    conn.close()
    return path


SEEDED = {"seeded": [{"id": "S1", "target": "192.168.1.42:11434", "kind": "ai.exposure"},
                     {"id": "S2", "target": "192.168.1.42:8080"}],
          "known_real": ["192.168.1.20:8006"]}


def test_a_clean_day_counts_seeded_and_false_highs(tmp_path):
    db = hub_db(tmp_path / "photophore.db", [
        ("ai.exposure", "high", "192.168.1.42:11434", "Ollama open", "open"),
        ("vuln.match", "medium", "http://192.168.1.42:8080", "old lib", "open"),
        ("ai.exposure", "high", "192.168.1.20:8006", "known", "open"),
        ("ai.exposure", "high", "10.0.0.99:1234", "resolved one", "resolved"),
    ])
    seeded = tmp_path / "seeded.json"
    seeded.write_text(json.dumps(SEEDED))
    out = tmp_path / "soak"
    rc = soak.main(["--db", str(db), "--seeded", str(seeded), "--out", str(out), "--process", "no-such-process-xyz"])
    record = json.loads(next(out.glob("day-*.json")).read_text())
    assert record["seeded"]["found"] == 2 and record["seeded"]["of"] == 2
    assert record["seeded"]["false_high"] == []
    assert record["hub"]["events_24h"] == {"pot.hit": 1, "scan.host": 2}
    assert record["hub"]["alerts_24h"] == 1 and record["hub"]["outbound_24h"] == 0
    assert record["hub"]["open_findings"] == {"high": 2, "medium": 1, "low": 0, "info": 0}
    assert record["hub"]["schema_version"] == 2
    # No hub process matched, so RAM is 0 and the day cannot pass.
    assert record["checks"]["ram_under_1gb"] is False and rc == 1
    log = (out / "LOG.md").read_text()
    rows = [line for line in log.splitlines() if line.startswith("| 1 |")]
    assert len(rows) == 1 and "| 2/2 | 0 |" in rows[0]


def test_an_unseeded_high_is_a_false_critical(tmp_path):
    db = hub_db(tmp_path / "photophore.db", [
        ("ai.exposure", "high", "192.168.1.42:11434", "Ollama open", "open"),
        ("vuln.match", "high", "10.0.0.77:22", "not planted", "open"),
    ])
    seeded = tmp_path / "seeded.json"
    seeded.write_text(json.dumps(SEEDED))
    soak.main(["--db", str(db), "--seeded", str(seeded), "--out", str(tmp_path / "soak")])
    record = json.loads(next((tmp_path / "soak").glob("day-*.json")).read_text())
    assert [f["target"] for f in record["seeded"]["false_high"]] == ["10.0.0.77:22"]
    assert record["seeded"]["found"] == 1 and record["checks"]["seeded_all_found"] is False


def test_the_process_scan_sums_matching_resident_memory(tmp_path):
    proc = tmp_path / "proc"
    for pid, cmd, rss in ((10, "python -m uvicorn app.main:app", 120000), (11, "python scripts/run_ingest.py", 40000),
                          (12, "bash", 9000)):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "cmdline").write_bytes(cmd.replace(" ", "\0").encode())
        (proc / str(pid) / "status").write_text(f"Name:\tx\nVmRSS:\t{rss} kB\n")
    total, found = soak.process_rss_mb(r"uvicorn app\.main|run_ingest", proc)
    assert total == round(160000 / 1024, 1) and [p["pid"] for p in found] == [10, 11]
