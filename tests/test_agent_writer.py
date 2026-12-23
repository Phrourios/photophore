"""The writer source: reading /proc and the fanotify buffer.

The kernel part needs CAP_SYS_ADMIN, so these tests feed `handle` the bytes
that the kernel would send. sensors/host/README.md says how it was run for real.
"""
import os
import struct
import subprocess
import sys

import pytest

# The first import puts sensors/host on the path.
from tests.test_agentcfg import _cfg, _home
from photophore_host import writer


@pytest.mark.parametrize("exe,script,expected", [
    ("/home/u/.local/share/claude/versions/2.1.0", "", ("Claude Code", "executable")),
    ("/opt/codex/bin/codex", "", ("Codex", "executable")),
    ("/usr/share/code/code", "", ("VS Code", "executable")),
    ("/usr/bin/node", "/usr/lib/node_modules/@google/gemini-cli/dist/index.js", ("Gemini CLI", "script")),
    ("/usr/bin/bash", "/usr/lib/node_modules/@google/gemini-cli/dist/index.js", ("", "")),
    ("/usr/bin/node", "/srv/app.js", ("", "")),
    ("/usr/bin/claudette", "", ("", "")),
])
def test_an_agent_is_named_by_its_executable(exe, script, expected):
    assert writer.agent_of(exe, script) == expected


@pytest.fixture()
def child():
    process = subprocess.Popen([sys.executable, "-c", "input()", "--token", "topsecret"],
                               stdin=subprocess.PIPE)
    yield process
    process.kill()
    process.wait()


def test_a_process_is_described_without_its_arguments(child):
    found = writer.describe(child.pid)
    assert found["uid"] == os.getuid()
    assert found["exe"] == os.path.realpath(f"/proc/{child.pid}/exe")
    assert found["parents"][0]["exe"] == os.readlink("/proc/self/exe")
    assert "topsecret" not in repr(found)
    assert writer.describe(2 ** 22 + 1) is None


def _event(handle, name, pid, pidfd, mask=0x8):
    info = b"\0" * 8 + handle + name.encode() + b"\0"
    info += b"\0" * (-len(info) % 4)
    body = struct.pack("=BBH", 2, 0, len(info) + 4) + info + struct.pack("=BBHi", 4, 0, 8, pidfd)
    return writer.METADATA.pack(writer.METADATA.size + len(body), 3, 0, writer.METADATA.size, mask, -1, pid) + body


@pytest.fixture()
def recorder(tmp_path):
    found = writer.Fanotify.__new__(writer.Fanotify)
    writer.Recorder.__init__(found)
    handle = struct.pack("=Ii", 4, 1) + b"abcd"
    found.handles = {handle: str(tmp_path)}
    found.dirs = {str(tmp_path): {"AGENTS.md"}}
    return found, handle


def test_the_buffer_names_the_writer_and_every_pidfd_is_closed(tmp_path, recorder, child):
    found, handle = recorder
    path = tmp_path / "AGENTS.md"
    path.write_text("x")
    fds = [os.pidfd_open(child.pid) for _ in range(3)]
    found.handle(_event(handle, "AGENTS.md", child.pid, fds[0]) + _event(handle, "other", child.pid, fds[1])
                 + _event(b"\4\0\0\0\1\0\0\0zzzz", "AGENTS.md", child.pid, fds[2]))
    processes, reason = found.writers(str(path))
    assert reason == "" and [p["exe"] for p in processes] == [os.path.realpath(f"/proc/{child.pid}/exe")]
    assert list(found.seen) == [str(path)]
    for fd in fds:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_a_process_that_ended_is_unknown_and_not_its_successor(tmp_path, recorder, child):
    found, handle = recorder
    path = tmp_path / "AGENTS.md"
    path.write_text("x")
    fd = os.pidfd_open(child.pid)
    child.kill()
    child.wait()
    # The PID now stands for a live process: this one.
    found.handle(_event(handle, "AGENTS.md", os.getpid(), fd))
    assert found.writers(str(path)) == ([], "a process ended before the sensor could read it")
    found.handle(_event(handle, "AGENTS.md", os.getpid(), -1))
    assert found.writers(str(path))[0] == []


def test_an_overflow_or_an_unknown_format_drops_what_was_recorded(tmp_path, recorder):
    found, handle = recorder
    path = tmp_path / "AGENTS.md"
    path.write_text("x")
    for data in (writer.METADATA.pack(24, 3, 0, 24, writer.FAN_OVERFLOW, -1, 0), b"\x18\0\0\0\x09" + b"\0" * 19):
        found.seen = {str(path): [{"at": 0.0, "file": None, "process": {}}]}
        found.handle(data)
        assert found.writers(str(path)) == ([], "events were lost")


def test_a_busy_file_keeps_a_bounded_list_that_stays_in_doubt(tmp_path):
    path = tmp_path / "f"
    path.write_text("x")
    found = writer.Recorder()
    found.source = "fanotify"
    for index in range(writer.MAX_WRITERS * 3):
        found.note(str(tmp_path), "f", {"exe": str(index)})
    assert len(found.seen[str(path)]) <= writer.MAX_WRITERS
    assert found.writers(str(path))[0] == []


def test_a_sensor_without_the_drop_in_says_so_and_goes_on(tmp_path):
    lines = []
    cfg = _cfg(tmp_path, _home(tmp_path), agent_writer="fanotify")
    if writer._has_sys_admin():
        pytest.skip("runs as root")
    found = writer.start(cfg, log=lines.append)
    assert found.source == "off" and "agent_writer is off" in lines[0]
    assert found.writers("/x")[1].startswith("not available")
    assert writer.start(_cfg(tmp_path / "b", _home(tmp_path, "b"))).error == ""
