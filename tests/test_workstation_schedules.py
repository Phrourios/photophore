# ruff: noqa: S101  # pytest test assertions are the checks
"""macOS launchd and Windows Task Scheduler parsers: bounded, offline, no secrets."""
import json
import plistlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensors" / "host"))

from photophore_host import automations, launchd, taskscheduler  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "workstations"


def test_launchd_calendar_plist_records_schedule_signs_and_no_secrets(tmp_path):
    work = tmp_path / "workstation"
    script = work / "jobs/nightly.py"
    script.parent.mkdir(parents=True)
    script.write_text("import anthropic\n")
    text = (FIXTURES / "launchd/com.example.nightly.plist").read_text()
    path = tmp_path / "com.example.nightly.plist"
    path.write_text(text.replace("/opt/workstation", str(work)))

    record = launchd.read_plist(path, home=tmp_path)
    assert record["trigger"] == "launchd"
    assert record["name"] == "com.example.nightly"
    assert record["source"] == str(path)
    assert record["owner"] == "dana" and record["enabled"] is True
    assert record["schedule"] == "StartCalendarInterval Hour=3 Minute=0"
    assert record["program"] == str(script)
    assert record["ai_use"] == "calls" and "anthropic" in record["routes"]
    assert any(s["sign"] == "calls" and s["name"] == "anthropic" and s["file"] == str(script)
               and s["line"] == 1 for s in record["signs"])
    assert any(s["sign"] == "mentions" and s["name"] == "OPENAI_API_KEY" for s in record["signs"])
    assert record["files_read"] == 1 and len(record["code_sha256"]) == 64

    blob = json.dumps(record)
    for secret in ("launchd-secret-arg", "sk-launchd-secret-env", "launchd-secret-setting", "--token"):
        assert secret not in blob


def test_launchd_interval_plist(tmp_path):
    work = tmp_path / "workstation"
    script = work / "jobs/poll.py"
    script.parent.mkdir(parents=True)
    script.write_text("print(1)\n")
    text = (FIXTURES / "launchd/com.example.interval.plist").read_text()
    path = tmp_path / "com.example.interval.plist"
    path.write_text(text.replace("/opt/workstation", str(work)))

    record = launchd.read_plist(path, home=tmp_path)
    assert record["trigger"] == "launchd"
    assert record["schedule"] == "StartInterval 3600s"
    assert record["enabled"] is True and record["owner"] == "dana"
    assert record["program"] == str(script)
    assert record["ai_use"] == "none" and record["signs"] == []


def test_binary_plist_uses_the_same_bounds(tmp_path):
    data = {
        "Label": "com.example.binary",
        "ProgramArguments": ["/usr/bin/python3", str(tmp_path / "missing.py")],
        "StartInterval": 60,
    }
    raw = plistlib.dumps(data, fmt=plistlib.FMT_BINARY)
    record = launchd.record_from_plist(launchd.parse_plist(raw), tmp_path / "binary.plist", home=tmp_path)
    assert record["name"] == "com.example.binary"
    assert record["schedule"] == "StartInterval 60s"
    assert record["ai_use"] == "unknown"
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(raw[:8] + b"\x00" * 8)


def test_task_scheduler_daily_xml_and_no_arguments_stored(tmp_path):
    path = FIXTURES / "tasks/DailyReport.xml"
    record = taskscheduler.read_task(path, home=tmp_path)
    assert record["trigger"] == "task-scheduler"
    assert record["name"] == "DailyReport"
    assert record["source"] == str(path)
    assert record["owner"] == "DANA\\Analytics" and record["enabled"] is True
    assert record["schedule"] == "CalendarTrigger StartBoundary=2026-01-01T03:00:00 every 1 day"
    assert record["program"] == "C:\\Python312\\python.exe"
    assert record["ai_use"] == "calls" and "anthropic" in record["routes"]
    assert any(s["sign"] == "calls" and s["name"] == "anthropic" and s["file"] == str(path)
               for s in record["signs"])

    blob = json.dumps(record)
    for secret in ("private description", "security-secret-argument", "PrivatePromptValue",
                   "import anthropic", "--token", "--prompt", "-c"):
        assert secret not in blob


def test_task_scheduler_agent_sign_and_open_permissions(tmp_path):
    path = FIXTURES / "tasks/AgentTask.xml"
    record = taskscheduler.read_task(path, home=tmp_path)
    assert record["trigger"] == "task-scheduler"
    assert record["name"] == "AgentNightly"
    assert record["owner"] == "DANA\\Analytics"
    assert record["schedule"] == "TimeTrigger StartBoundary=2026-01-01T04:00:00"
    assert record["program"] == "C:\\Users\\dana\\AppData\\Local\\Programs\\claude\\claude.exe"
    assert record["ai_use"] == "agent" and record["open_permissions"] is True
    assert any(s["sign"] == "agent" and s["name"] == "Claude Code" for s in record["signs"])

    blob = json.dumps(record)
    for secret in ("PrivateAgentPromptValue", "--dangerously-skip-permissions", "-p"):
        assert secret not in blob


def test_task_scheduler_follows_a_script_path(tmp_path):
    script = tmp_path / "jobs/report.py"
    script.parent.mkdir(parents=True)
    script.write_text("from openai import OpenAI\n")
    path = tmp_path / "ReportTask.xml"
    path.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T05:00:00</StartBoundary>
      <ScheduleByWeek><WeeksInterval>2</WeeksInterval><DaysOfWeek><Monday/><Friday/></DaysOfWeek></ScheduleByWeek>
    </CalendarTrigger>
  </Triggers>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions>
    <Exec><Command>/usr/bin/python3</Command><Arguments>{script} --secret script-arg-secret</Arguments></Exec>
  </Actions>
</Task>
""")
    record = taskscheduler.read_task(path, home=tmp_path)
    assert record["name"] == "ReportTask" and record["enabled"] is False
    assert record["schedule"] == ("CalendarTrigger StartBoundary=2026-01-01T05:00:00 every 2 weeks "
                                  "on Monday, Friday")
    assert record["program"] == str(script)
    assert record["ai_use"] == "calls" and "openai" in record["routes"]
    assert any(s["file"] == str(script) and s["line"] == 1 for s in record["signs"])
    assert "script-arg-secret" not in json.dumps(record)


def test_malformed_fixtures_are_refused():
    with pytest.raises(launchd.PlistError):
        launchd.read_plist(FIXTURES / "launchd/malformed.plist")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.read_task(FIXTURES / "tasks/malformed.xml")
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(b"<plist><array/></plist>")
    with pytest.raises(launchd.PlistError):
        launchd.record_from_plist({"Label": 5}, "bad.plist")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.parse_task(b"<Other/>")


def test_plist_bounds_and_doctype_refused(tmp_path):
    deep = b"<plist>" + b"<array>" * 40 + b"<string>x</string>" + b"</array>" * 40 + b"</plist>"
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(deep)
    many = (b"<plist><dict>" + b"".join(b"<key>k%d</key><string>x</string>" % i for i in range(1100))
            + b"</dict></plist>")
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(many)
    long_text = (b"<plist><dict><key>Label</key><string>" + b"a" * (launchd.MAX_PLIST_STRING + 1)
                 + b"</string></dict></plist>")
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(long_text)
    entity = (b'<!DOCTYPE plist [<!ENTITY x "boom">]><plist><dict><key>Label</key>'
              b"<string>&x;</string></dict></plist>")
    with pytest.raises(launchd.PlistError):
        launchd.parse_plist(entity)
    oversized = tmp_path / "big.plist"
    oversized.write_bytes(b"<plist>" + b" " * launchd.MAX_PLIST_BYTES + b"</plist>")
    with pytest.raises(launchd.PlistError):
        launchd.read_plist(oversized)
    assert launchd.scan([oversized]) == []


def test_task_xml_bounds_and_doctype_refused(tmp_path):
    deep = b"<Task>" + b"<Settings>" * 30 + b"</Settings>" * 30 + b"</Task>"
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.parse_task(deep)
    many = (b"<Task><Settings>" + b"<Enabled>true</Enabled>" * 2100 + b"</Settings></Task>")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.parse_task(many)
    long_text = (b"<Task><RegistrationInfo><URI>" + b"a" * (taskscheduler.MAX_XML_STRING + 1)
                 + b"</URI></RegistrationInfo></Task>")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.parse_task(long_text)
    entity = (b'<!DOCTYPE Task [<!ENTITY x "boom">]><Task><RegistrationInfo><URI>&x;</URI>'
              b"</RegistrationInfo></Task>")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.parse_task(entity)
    oversized = tmp_path / "big.xml"
    oversized.write_bytes(b"<Task>" + b" " * taskscheduler.MAX_XML_BYTES + b"</Task>")
    with pytest.raises(taskscheduler.TaskXmlError):
        taskscheduler.read_task(oversized)
    assert taskscheduler.scan([oversized]) == []


def test_scan_skips_malformed_and_bad_files(tmp_path):
    text = (FIXTURES / "launchd/com.example.interval.plist").read_text()
    good = tmp_path / "good.plist"
    good.write_text(text.replace("/opt/workstation", str(tmp_path / "gone")))
    records = launchd.scan([FIXTURES / "launchd/malformed.plist", tmp_path / "missing.plist", good])
    assert [r["name"] for r in records] == ["com.example.interval"]
    assert launchd.scan([good], limit=0) == []

    task = tmp_path / "DailyReport.xml"
    task.write_text((FIXTURES / "tasks/DailyReport.xml").read_text())
    records = taskscheduler.scan([FIXTURES / "tasks/malformed.xml", tmp_path / "missing.xml", task])
    assert [r["name"] for r in records] == ["DailyReport"]


def test_default_paths_and_not_in_linux_collection(tmp_path):
    home = tmp_path / "home"
    root = tmp_path / "root"
    launchd_dir = root / "Library/LaunchDaemons"
    launchd_dir.mkdir(parents=True)
    plist = launchd_dir / "com.example.interval.plist"
    plist.write_text((FIXTURES / "launchd/com.example.interval.plist").read_text())
    tasks_dir = root / "Windows/System32/Tasks"
    tasks_dir.mkdir(parents=True)
    (tasks_dir / "DailyReport.xml").write_text((FIXTURES / "tasks/DailyReport.xml").read_text())

    assert launchd.default_paths([home], root) == [plist]
    assert taskscheduler.default_paths(root) == [tasks_dir / "DailyReport.xml"]
    result = automations.scan([home], root)
    assert result.records == []
    assert not any(r["trigger"] in ("launchd", "task-scheduler") for r in result.records)
