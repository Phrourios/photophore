"""Production mode on a host that is in use: restarts, rewrites, model swaps.

The seeded soak never restarts a process or edits a file, so it cannot see
alerts that ordinary use raises. A replay of real hub events on 2026-12-21
raised 263 production alerts in four days before these rules.
"""
import hashlib

from app import cases as cases_mod, db as dbmod, findings, learning
from tests.test_findings_rebuild import _old_rules
from tests.test_learning import DAY, alert_rows, iso, set_clock
from tests.test_platform_admin import add, make_sensor


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def inventory(conn, host, clock, listeners, processes=""):
    add(conn, host, "host.inventory", "info", "host-1", "host inventory", {
        "raw_listeners": listeners, "raw_processes": processes}, ts=iso(clock["now"]))
    findings.derive(conn)


def file_change(conn, host, clock, path, text, removed=False):
    digest = sha(text)
    word = "removed" if removed else "changed"
    data = {"change": word, "code": f"agent-config-{word}-{digest[:12]}", "path": path}
    data["previous_sha256" if removed else "sha256"] = digest
    add(conn, host, "host.exposure", "medium", path,
        f"Agent instruction or config file {word}: {path}", data, ts=iso(clock["now"]))
    findings.derive(conn)


def production(conn, monkeypatch, learn=None):
    clock = set_clock(monkeypatch)
    host = make_sensor(conn, "host-1", "host")
    learning.state(conn)
    inventory(conn, host, clock,
              "tcp 0.0.0.0:11434 pid=10 ollama\ntcp 127.0.0.1:41001 pid=11 python",
              "10 uid=0 ollama listen=11434 /usr/bin/ollama serve\n"
              "12 uid=5 llama-server listen=9001 /usr/bin/llama-server -m /m/a.gguf --port 9001")
    if learn:
        learn(host, clock)
    clock["now"] = learning.state(conn)["now"] + 15 * DAY
    learning.start_production(conn, "admin")
    return host, clock, len(alert_rows(conn))


def test_a_restart_or_a_new_loopback_port_is_not_a_new_listener(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    for i in range(48):
        clock["now"] += 900
        inventory(conn, host, clock,
                  f"tcp 0.0.0.0:11434 pid={900 + i} ollama\ntcp 127.0.0.1:{42000 + i} pid={i + 5} python",
                  f"{900 + i} uid=0 ollama listen=11434 /usr/bin/ollama serve\n"
                  f"{i + 7} uid=5 llama-server listen={9002 + i} /usr/bin/llama-server"
                  f" -m /m/a.gguf --port {9002 + i}")
    assert len(alert_rows(conn)) == before


def test_what_other_hosts_can_reach_and_a_new_model_still_alert(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    same = "tcp 0.0.0.0:11434 pid=10 ollama"
    inventory(conn, host, clock, same + "\ntcp 0.0.0.0:42000 pid=9 python")
    inventory(conn, host, clock, same + "\ntcp 127.0.0.1:42000 pid=9 nc")
    inventory(conn, host, clock, same,
              "9 uid=5 llama-server listen=9001 /usr/bin/llama-server --model=/m/b.gguf")
    titles = [a["title"] for a in alert_rows(conn)[before:]]
    assert len(titles) == 3
    assert "0.0.0.0:42000 python" in titles[0]
    assert "127.0.0.1:ephemeral nc" in titles[1]
    assert "model=/m/b.gguf" in titles[2]


def test_identities_are_idempotent_and_drop_the_pid():
    line = "tcp6 fd7a::9:41000 pid=- "
    assert learning.listener_identity(line.strip()) == "tcp6 fd7a::9:41000 -"
    for fn, raw in ((learning.listener_identity, "tcp 127.0.0.1:41000 pid=4 my prog"),
                    (learning.listener_identity, "tcp 10.0.0.1:80 pid=4 nginx"),
                    (learning.process_identity, "4 uid=0 vllm listen=- vllm serve --model x")):
        assert "4 " not in fn(raw).split(" ")[0] and "pid=" not in fn(raw)
        assert fn(fn(raw)) == fn(raw)


def test_a_baseline_stored_with_pids_does_not_alert_after_the_upgrade(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    base = learning._get_json(conn, learning.SET_BASELINE, {})
    base["listeners"] = {"host-1": ["tcp 0.0.0.0:11434 pid=10 ollama"]}
    base["processes"] = {"host-1": ["10 uid=0 ollama listen=11434 /usr/bin/ollama serve"]}
    base.pop("agent_files")
    learning._put_json(conn, learning.SET_BASELINE, base)
    inventory(conn, host, clock, "tcp 0.0.0.0:11434 pid=77 ollama",
              "77 uid=0 ollama listen=11434 /usr/bin/ollama serve")
    assert len(alert_rows(conn)) == before


def test_an_agent_file_is_one_finding_and_alerts_once_a_day(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    for i in range(24):
        file_change(conn, host, clock, "/home/u/CLAUDE.md", f"v{i}")
        clock["now"] += 3600
    rows = conn.execute("SELECT * FROM findings").fetchall()
    assert len(rows) == 1 and rows[0]["state"] == "open"
    new = alert_rows(conn)[before:]
    assert len(new) == 1 and new[0]["finding_id"] == rows[0]["id"]
    assert new[0]["title"].startswith("Agent instruction or config file changed")
    assert "New finding:" not in new[0]["title"]
    file_change(conn, host, clock, "/home/u/CLAUDE.md", "next day")
    assert len(alert_rows(conn)) == before + 2
    clock["now"] += 2 * DAY
    file_change(conn, host, clock, "/home/u/CLAUDE.md", "v3")  # content seen before
    assert len(alert_rows(conn)) == before + 2


def test_one_file_under_three_names_is_one_alert(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    for home in (".claude", ".codex", ".config/opencode"):
        file_change(conn, host, clock, f"/home/u/{home}/skills/x/SKILL.md", "same bytes")
    assert len(alert_rows(conn)) == before + 1


def test_only_a_file_rewritten_over_several_days_is_learned_as_routine(admin_client, monkeypatch):
    conn = dbmod.get_conn()

    def learn(host, clock):
        start = clock["now"]
        for i in range(12):
            file_change(conn, host, clock, "/home/u/burst.md", f"b{i}")
        for i in range(12):
            clock["now"] = start + i * DAY / 2
            file_change(conn, host, clock, "/home/u/synced.md", f"s{i}")
        clock["now"] = start

    host, clock, before = production(conn, monkeypatch, learn)
    file_change(conn, host, clock, "/home/u/synced.md", "more")
    assert len(alert_rows(conn)) == before
    file_change(conn, host, clock, "/home/u/burst.md", "more")
    assert len(alert_rows(conn)) == before + 1


def test_a_removal_alerts_and_suppressing_one_change_does_not_silence_the_next(
        admin_client, monkeypatch):
    conn = dbmod.get_conn()
    host, clock, before = production(conn, monkeypatch)
    file_change(conn, host, clock, "/home/u/AGENTS.md", "x", removed=True)
    assert len(alert_rows(conn)) == before + 1
    clock["now"] += 2 * DAY
    file_change(conn, host, clock, "/home/u/other.md", "a")

    def row():
        return conn.execute("SELECT id, state FROM findings WHERE target='host-1 /home/u/other.md'").fetchone()

    findings.suppress(conn, row()["id"])
    findings.derive(conn)
    _old_rules(conn)
    findings.rebuild(conn)
    assert row()["state"] == "suppressed"
    clock["now"] += 2 * DAY
    file_change(conn, host, clock, "/home/u/other.md", "b")
    assert row()["state"] == "open"
    assert len(alert_rows(conn)) == before + 3


def test_rebuild_merges_old_per_hash_findings_and_keeps_case_links(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    set_clock(monkeypatch)
    host = make_sensor(conn, "host-1", "host")
    # The rules before version 5 kept the hash in the key.
    monkeypatch.setattr(findings, "stable_code", lambda kind, code: code)
    clock = {"now": learning.state(conn)["now"]}
    for text in ("a", "b", "c"):
        file_change(conn, host, clock, "/home/u/CLAUDE.md", text)
    old = [r[0] for r in conn.execute("SELECT id FROM findings ORDER BY id")]
    assert len(old) == 3
    case = cases_mod.create_case(conn, "agent file", "t")
    for pk in old[:2]:
        cases_mod.add_item(conn, case["id"], f"finding:{pk}", "t", "")
    monkeypatch.undo()
    _old_rules(conn)
    findings.rebuild(conn)
    new = [r[0] for r in conn.execute("SELECT id FROM findings")]
    assert len(new) == 1
    items = [r[0] for r in conn.execute("SELECT entity_id FROM case_items")]
    assert f"finding:{new[0]}" in items
    assert conn.execute("SELECT COUNT(*) FROM alerts WHERE finding_id=?", (new[0],)).fetchone()[0] == 3


def scan_host(conn, scanner, clock, ip, mac, services):
    add(conn, scanner, "scan.host", "info", ip, "host up", {
        "mac": mac, "ports": [], "raw_services": "\n".join(services)}, ts=iso(clock["now"]))
    findings.derive(conn)


def test_a_known_device_at_a_new_address_is_not_a_new_host(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    mac, other = "AA:BB:CC:00:00:01", "aa:bb:cc:00:00:02"
    scanner = []

    def learn(_host, clock):
        scanner.append(make_sensor(conn))
        scan_host(conn, scanner[0], clock, "192.168.1.20", mac, ["80\thttp\tnginx\t1.25"])

    _host, clock, before = production(conn, monkeypatch, learn)
    scan_host(conn, scanner[0], clock, "192.168.1.30", mac.lower(), ["80\thttp\tnginx\t1.25"])
    assert len(alert_rows(conn)) == before
    scan_host(conn, scanner[0], clock, "192.168.1.40", mac, [
        "80\thttp\tnginx\t1.25", "4444\tunknown\t\t"])
    scan_host(conn, scanner[0], clock, "192.168.1.50", other, [])
    scan_host(conn, scanner[0], clock, "192.168.1.51", "", [])
    assert [a["title"] for a in alert_rows(conn)[before:]] == [
        "New service on 192.168.1.40:4444: unknown",
        "New host 192.168.1.50 after learning", "New host 192.168.1.51 after learning"]


def test_a_first_version_is_learned_and_a_later_change_alerts(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    scanner = []

    def learn(_host, clock):
        scanner.append(make_sensor(conn))
        scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
                  ["8080\thttp\t\t"])

    _host, clock, before = production(conn, monkeypatch, learn)
    add(conn, scanner[0], "scan.diff", "info", "192.168.1.20:8080",
        "service on port 8080/tcp changed",
        {"change": "service-changed", "raw_before": "", "raw_after": "lighttpd"},
        ts=iso(clock["now"]))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before
    clock["now"] += 60
    add(conn, scanner[0], "scan.diff", "info", "192.168.1.20:8080",
        "service on port 8080/tcp changed",
        {"change": "service-changed", "raw_before": "lighttpd", "raw_after": "lighttpd 2"},
        ts=iso(clock["now"]))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before + 1
    assert "Version changed on 192.168.1.20:8080" in alert_rows(conn)[-1]["title"]


def test_a_new_label_on_a_known_port_is_not_a_new_service(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    scanner = []

    def learn(_host, clock):
        scanner.append(make_sensor(conn))
        scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
                  ["8080\thttp\t\t"])

    _host, clock, before = production(conn, monkeypatch, learn)
    scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
              ["8080\thttp-proxy\t\t"])
    assert len(alert_rows(conn)) == before
    clock["now"] += 60
    scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
              ["8080\thttp-proxy\t\t", "9091\txmltec-xmlmail\t\t"])
    assert len(alert_rows(conn)) == before + 1
    assert alert_rows(conn)[-1]["title"] == "New service on 192.168.1.20:9091: xmltec-xmlmail"


def test_tcpwrapped_is_not_treated_as_a_new_service(admin_client, monkeypatch):
    conn = dbmod.get_conn()
    scanner = []

    def learn(_host, clock):
        scanner.append(make_sensor(conn))
        scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
                  ["8080\thttp\t\t"])

    _host, clock, before = production(conn, monkeypatch, learn)
    assert learning._inventory_entries("192.168.1.20", {
        "raw_services": "8888\ttcpwrapped\t\t", "ports": [8888]}) == []
    scan_host(conn, scanner[0], clock, "192.168.1.20", "aa:bb:cc:00:00:09",
              ["8080\thttp\t\t", "8888\ttcpwrapped\t\t"])
    assert len(alert_rows(conn)) == before
    add(conn, scanner[0], "scan.diff", "low", "192.168.1.20:9999", "port 9999/tcp opened",
        {"change": "port-open", "service": "tcpwrapped", "raw_product": "", "raw_version": ""},
        ts=iso(clock["now"]))
    findings.derive(conn)
    assert len(alert_rows(conn)) == before
