"""The knowledge export: manifest first, then each line, and nothing is fatal."""
import hashlib
import json
from pathlib import Path

import pytest

from app import knowledge
from scripts import export_context_example as exporter

ROOT = Path(__file__).resolve().parent.parent
NOW = knowledge.epoch("2026-12-23T12:00:00Z")
CVE = {"type": "cve", "cve": "CVE-2024-37032", "verdict": "vetted", "verdict_date": "2026-12-20",
       "verdict_by": "sam", "summary": "works", "updated_at": "2026-12-20T10:00:00Z"}
CONTEXT = {"type": "context", "target": "192.168.1.13", "declaration": "decoy", "reason": "our decoy",
           "author": "sam", "declared_at": "2026-12-01", "expires_at": None}


def write_ledger(base, *records, name="my-notes", generated_at="2026-12-23T08:00:00Z", folder=None, **manifest):
    raw = b"".join(r if isinstance(r, bytes) else json.dumps(r).encode() + b"\n" for r in records)
    out = base / "knowledge" / (folder or name)
    out.mkdir(parents=True, exist_ok=True)
    (out / knowledge.RECORDS_FILE).write_bytes(raw)
    (out / knowledge.MANIFEST_FILE).write_text(json.dumps({
        "schema_version": "1.0", "producer": {"name": name, "host": "secret-host", "root": "/secret/root"},
        "generated_at": generated_at, "sha256": hashlib.sha256(raw).hexdigest(), **manifest}))
    return out


def read(folder):
    return knowledge.read_ledger(folder, NOW)


def test_the_published_schema_is_the_rule_set_of_the_parser():
    text = (ROOT / "docs" / "schemas" / "vuln-knowledge-1.0.json").read_text()
    assert json.loads(text) == knowledge.RECORD_SCHEMA
    # problem() reads these words only. Another word in the schema would be a rule
    # that the parser does not apply.
    known = {"type", "const", "enum", "pattern", "format", "required", "properties", "items", "anyOf"}

    def words(rule):
        assert set(rule) <= known, set(rule) - known
        for sub in [*rule.get("properties", {}).values(), *rule.get("anyOf", []),
                    *([rule["items"]] if "items" in rule else [])]:
            words(sub)
    for definition in knowledge.RECORD_SCHEMA["$defs"].values():
        words(definition)


@pytest.mark.parametrize("manifest, why", [
    ({"sha256": "0" * 64}, "does not match"),
    ({"sha256": None}, "holds no SHA-256"),
    ({"schema_version": "2.0"}, "reads 1.x"),
    ({"schema_version": 1}, "reads 1.x"),
    ({"producer": {}}, "names no producer"),
    ({"producer": "x"}, "names no producer"),
    ({"generated_at": "yesterday"}, "not a UTC time"),
    ({"generated_at": "2027-06-01T00:00:00Z"}, "in the future"),
])
def test_a_bad_manifest_refuses_the_whole_export(tmp_path, manifest, why):
    ledger = read(write_ledger(tmp_path, CVE, **manifest))
    assert ledger.state == "refused" and why in ledger.why
    assert not ledger.cves and not ledger.contexts


def test_missing_and_oversized_files_are_refused_with_a_reason(tmp_path, monkeypatch):
    folder = write_ledger(tmp_path, CVE)
    monkeypatch.setattr(knowledge, "MAX_RECORDS_BYTES", 10)
    assert "larger than" in read(folder).why
    (folder / knowledge.RECORDS_FILE).unlink()
    assert read(folder).why == "vuln-knowledge.jsonl is missing"
    (folder / knowledge.MANIFEST_FILE).write_text("[" * 60_000)
    assert "not readable JSON" in read(folder).why
    (folder / knowledge.MANIFEST_FILE).unlink()
    assert read(folder).why == "vuln-knowledge.manifest.json is missing"


BAD = [
    ({**CVE, "cve": "cve-2024-1"}, "cve has the wrong form"),
    ({**CVE, "cve": "CVE-2024-37032\n"}, "cve has the wrong form"),
    ({**CVE, "verdict": "rejected"}, "verdict is not one of"),
    ({**CVE, "verdict": ["vetted"]}, "verdict is not one of"),
    ({k: v for k, v in CVE.items() if k != "verdict_by"}, "verdict_by is missing"),
    ({**CVE, "summary": "  "}, "summary has the wrong form"),
    ({**CVE, "updated_at": "2026-02-31T00:00:00Z"}, "not a real date-time"),
    ({**CVE, "updated_at": "2026-12-20T10:00:00+07:00"}, "wrong form"),
    ({**CVE, "scanner": {"path": "x"}}, "scanner.safe is missing"),
    ({**CVE, "scanner": {"path": "x", "safe": "yes"}}, "scanner.safe is not of type boolean"),
    ({**CVE, "scanner": {"safe": True}}, "scanner.ref is missing or scanner.path is missing"),
    ({**CVE, "exploit": {"note": "x"}}, "exploit.ref is missing"),
    ({**CVE, "detection": [{"kind": "snort", "ref": "x"}]}, "is not one of"),
    ({**CVE, "fixed_in": "0.1.34"}, "fixed_in is not of type array"),
    ({k: v for k, v in CONTEXT.items() if k != "reason"}, "reason is missing"),
    ({**CONTEXT, "author": ""}, "author has the wrong form"),
    ({k: v for k, v in CONTEXT.items() if k != "expires_at"}, "expires_at is missing"),
    ({**CONTEXT, "expires_at": "soon"}, "expires_at has the wrong form"),
    ({**CONTEXT, "declaration": "accepted"}, "declaration is not one of"),
    ({**CONTEXT, "target": "a b"}, "target has the wrong form"),
    ({"type": "asset"}, "type is not cve or context"),
    ([1], "not a JSON object"),
]


@pytest.mark.parametrize("record, why", BAD)
def test_a_bad_line_is_skipped_counted_and_explained(tmp_path, record, why):
    ledger = read(write_ledger(tmp_path, record, CVE))
    assert ledger.state == "ok" and ledger.skipped == 1 and list(ledger.cves) == ["CVE-2024-37032"]
    assert ledger.reasons[0].startswith("line 1: ") and why in ledger.reasons[0]


def test_broken_long_and_nested_lines_are_not_fatal(tmp_path):
    ledger = read(write_ledger(
        tmp_path, b"{nope\n", b"\xff\xfe\n", b"[" * 50_000 + b"\n", b"x" * 70_000 + b"\n", b"\n", CVE,
        counts={"cve": 9, "context": 0}))
    assert ledger.skipped == 4 and len(ledger.cves) == 1
    assert ledger.notes == ["the manifest counts 9 cve records and 1 are valid"]


def test_unknown_fields_are_ignored_and_text_is_cleaned(tmp_path):
    ledger = read(write_ledger(tmp_path, {**CVE, "summary": "a\u202e\x1b[31m" + "x" * 900, "command": "rm"},
                               vault_root="/secret"))
    record = ledger.cves["CVE-2024-37032"]
    assert "command" not in record and len(record["summary"]) == knowledge.MAX_TEXT
    assert "\x1b" not in record["summary"] and "\u202e" not in record["summary"]
    assert "secret" not in repr(ledger)


def test_the_newest_record_wins_inside_one_export(tmp_path):
    ledger = read(write_ledger(
        tmp_path, {**CVE, "verdict": "dropped", "updated_at": "2026-12-22T00:00:00Z"}, CVE,
        {**CONTEXT, "reason": "new", "declared_at": "2026-12-05"}, CONTEXT))
    assert ledger.cves["CVE-2024-37032"]["verdict"] == "dropped"
    assert [c["reason"] for c in ledger.contexts] == ["new"]


def test_a_date_expires_at_the_end_of_its_day():
    assert not knowledge.is_expired("2026-12-23", NOW)
    assert knowledge.is_expired("2026-12-22", NOW)
    assert knowledge.is_expired("2026-12-23T11:59:59Z", NOW)
    assert not knowledge.is_expired(None, NOW)
    assert knowledge.is_expired("garbage", NOW)


# ---------------------------------------------------------------- the reference exporter

def test_the_exporter_makes_a_pair_the_hub_reads(tmp_path, capsys):
    table = tmp_path / "notes.md"
    table.write_text(
        "# Notes\n\n| CVE | verdict | verdict date | verdict_by | summary | scanner_path | scanner_safe | fixed_in | detection |\n"
        "|---|:--|---|---|---|---|---|---|---|\n"
        "| CVE-2024-37032 | vetted | 2026-12-20 | sam | a \\| b | checks/o.py | yes | 0.1.34; 0.2.0 | sigma:r.yml |\n\n"
        "| target | declaration | reason | author | declared_at |\n|---|---|---|---|---|\n"
        "| 192.168.1.13 | decoy | ours | sam | 2026-12-01 |\n")
    out = tmp_path / "knowledge" / "my-notes"
    assert exporter.main([str(table), "--name", "my-notes", "--out", str(out)]) == 0
    ledger = knowledge.read_ledger(out)
    assert ledger.state == "ok" and ledger.source == "my-notes" and not ledger.skipped and not ledger.notes
    record = ledger.cves["CVE-2024-37032"]
    assert record["summary"] == "a | b" and record["scanner"] == {"path": "checks/o.py", "safe": True}
    assert record["fixed_in"] == ["0.1.34", "0.2.0"] and record["detection"] == [{"kind": "sigma", "path": "r.yml"}]
    assert ledger.contexts[0]["target"] == "192.168.1.13" and ledger.contexts[0]["expires_at"] is None


def test_the_exporter_writes_nothing_when_a_row_is_wrong(tmp_path, capsys):
    table = tmp_path / "notes.csv"
    table.write_text("cve,verdict,verdict_date,verdict_by,summary\nCVE-2024-1,maybe,2026-12-20,sam,x\n")
    assert exporter.main([str(table), "--name", "n", "--out", str(tmp_path / "out")]) == 1
    assert "row 1: verdict is not one of" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
