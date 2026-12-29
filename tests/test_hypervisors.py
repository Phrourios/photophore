"""Read-only hypervisor integrations: Proxmox VE, PBS, libvirt and Incus.

No test calls a real hypervisor. Fixtures are hand made JSON from the API
docs under tests/fixtures/hypervisors/. Requests go to an httpx MockTransport
or a fake virsh runner.
"""
import json
import ssl
import uuid
from pathlib import Path

import httpx
import pytest

from app import db as dbmod
from app import egress
from app import findings
from app import hypervisors as hv
from app import platform_store as store
from app.hypervisors import common
from app.hypervisors import config as hvconfig
from app.hypervisors import libvirt
from app.hypervisors import proxmox
from tests.conftest import csrf_of
from tests.helpers import make_user

FIX = Path(__file__).resolve().parent / "fixtures" / "hypervisors"
TOKEN = "SUPERSECRET-TOKEN-12345"


def fixture(name):
    return json.loads((FIX / name).read_text())


def _uid(conn):
    row = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
    if row is not None:
        return int(row["id"])
    return make_user(conn, "boss", "boss password 12", is_admin=1)["id"]


def _secret(tmp_path, name, value, mode=0o600):
    path = tmp_path / name
    path.write_text(value)
    path.chmod(mode)
    return path


def _config(tmp_path, text, mode=0o600):
    path = tmp_path / "hypervisors.toml"
    path.write_text(text)
    path.chmod(mode)
    return path


def pve_config(tmp_path, syslog=True, extra=""):
    token = _secret(tmp_path, "pve.token", f"PVEAPIToken=photophore@pve!hub={TOKEN}")
    text = f'''
[[hypervisor]]
kind = "proxmox"
name = "pve1"
url = "https://192.168.1.10:8006"
token_file = "{token}"
tls_fingerprint = "{'ab' * 32}"
interval_s = 300
syslog = {'true' if syslog else 'false'}
{extra}
'''
    return _config(tmp_path, text)


def pbs_config(tmp_path, syslog=False):
    token = _secret(tmp_path, "pbs.token", f"PBSAPIToken=photophore@pbs!hub:{TOKEN}")
    text = f'''
[[hypervisor]]
kind = "pbs"
name = "pbs1"
url = "https://192.168.1.11:8007"
token_file = "{token}"
tls_fingerprint = "{'cd' * 32}"
syslog = {'true' if syslog else 'false'}
'''
    return _config(tmp_path, text)


def incus_config(tmp_path, url="https://192.168.1.12:8443"):
    text = f'''
[[hypervisor]]
kind = "incus"
name = "incus1"
url = "{url}"
tls_fingerprint = "{'ef' * 32}"
'''
    return _config(tmp_path, text)


def libvirt_config(tmp_path, url="qemu:///system"):
    text = f'''
[[hypervisor]]
kind = "libvirt"
name = "kvm1"
url = "{url}"
'''
    if url.startswith("qemu+tls"):
        text += f'tls_fingerprint = "{"12" * 32}"\n'
    return _config(tmp_path, text)


def make_factory(paths, seen, overrides=None):
    overrides = overrides or {}

    def handler(request):
        seen.append({"method": request.method, "path": request.url.path,
                     "query": dict(request.url.params),
                     "auth": request.headers.get("authorization", "")})
        path = request.url.path
        if path in overrides:
            value = overrides[path]
            if callable(value):
                value = value(request)
            if isinstance(value, Exception):
                raise value
            if isinstance(value, tuple):
                return httpx.Response(value[0], json=value[1], request=request)
            return httpx.Response(200, json=value, request=request)
        name = paths.get(path)
        if name is None:
            return httpx.Response(404, json={"data": None}, request=request)
        return httpx.Response(200, json=fixture(name), request=request)

    def factory(**kw):
        return httpx.Client(transport=httpx.MockTransport(handler), **kw)

    return factory


PVE_PATHS = {
    "/api2/json/nodes": "pve_nodes.json",
    "/api2/json/cluster/firewall/options": "pve_cluster_firewall.json",
    "/api2/json/cluster/resources": "pve_resources.json",
    "/api2/json/nodes/pve1/version": "pve_node_version.json",
    "/api2/json/nodes/pve1/firewall/options": "pve_node_firewall.json",
    "/api2/json/nodes/pve1/network": "pve_network.json",
    "/api2/json/nodes/pve1/apt/update": "pve_apt_update.json",
    "/api2/json/nodes/pve1/certificates/info": "pve_certificates.json",
    "/api2/json/nodes/pve1/qemu/100/config": "pve_qemu_100_config.json",
    "/api2/json/nodes/pve1/qemu/100/agent/network-get-interfaces": "pve_qemu_100_agent.json",
    "/api2/json/nodes/pve1/lxc/101/config": "pve_lxc_101_config.json",
    "/api2/json/nodes/pve1/lxc/101/interfaces": "pve_lxc_101_ifaces.json",
    "/api2/json/access/users": "pve_users.json",
    "/api2/json/access/users/root@pam/tfa": "pve_tfa_root.json",
    "/api2/json/access/users/alice@pve/tfa": "pve_tfa_alice.json",
    "/api2/json/nodes/pve1/syslog": "pve_syslog.json",
    "/api2/json/nodes/pve1/tasks": "pve_tasks.json",
}
PBS_PATHS = {
    "/api2/json/version": "pbs_version.json",
    "/api2/json/admin/datastore": "pbs_datastores.json",
    "/api2/json/admin/datastore/store1/snapshots": "pbs_snapshots.json",
    "/api2/json/admin/verify": "pbs_verify.json",
    "/api2/json/admin/prune": "pbs_prune.json",
    "/api2/json/admin/gc": "pbs_gc.json",
    "/api2/json/nodes/localhost/syslog": "pbs_syslog.json",
    "/api2/json/nodes/localhost/tasks": "pbs_tasks.json",
}
INCUS_PATHS = {
    "/1.0": "incus_root.json",
    "/1.0/instances": "incus_instances.json",
    "/1.0/instances/priv/state": "incus_instance_state.json",
    "/1.0/networks": "incus_networks.json",
    "/1.0/profiles": "incus_profiles.json",
}


def scan(conn, hosts: dict):
    sensor = "scanner-1"
    if store.active_sensor(conn, sensor) is None:
        store.register_sensor(conn, sensor, "scanner", "", ["192.168.1.1"], 86400)
    s = store.active_sensor(conn, sensor)

    def ev(kind, target, summary, data):
        return {"v": 1, "sensor_id": sensor, "event_id": str(uuid.uuid4()),
                "ts": "2026-12-15T08:00:00Z", "kind": kind, "severity": "info",
                "target": target, "summary": summary, "data": data}

    batch = [ev("scan.run", "192.168.1.0/24", "discovery", {
        "target": "192.168.1.0/24", "ports": "top", "check": "discovery",
        "started_at": "2026-12-15T07:55:00Z", "ended_at": "2026-12-15T07:56:00Z",
        "result_count": len(hosts)})]
    for ip, info in hosts.items():
        batch.append(ev("scan.host", ip, "host up", {
            "mac": info.get("mac", ""), "vendor": "", "ports": [],
            "ai_ports": [], "raw_services": ""}))
    assert store.ingest_batch(conn, s, batch)["rejected"] == []


def all_events(conn, sensor_prefix="integ-"):
    return [dict(r) for r in conn.execute(
        "SELECT e.kind, e.severity, e.target, e.summary, e.data, s.name AS sensor "
        "FROM events e JOIN sensors s ON s.id=e.sensor_pk WHERE s.name LIKE ? ORDER BY e.id",
        (sensor_prefix + "%",))]


def data_of(row):
    return json.loads(row["data"])


def sync_pve(conn, tmp_path, paths=None, overrides=None, syslog=True, **kw):
    ep = hv.endpoints(str(pve_config(tmp_path, syslog=syslog)))[0][0]
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(paths or PVE_PATHS, seen, overrides),
                           sleep=lambda _s: None, **kw)
    return out, seen


# ------------------------------------------------------------------ config and secrets

def test_config_refuses_public_address_unknown_keys_and_bad_mode(tmp_path):
    token = _secret(tmp_path, "t", f"PVEAPIToken=a@pve!b={TOKEN}")
    public = _config(tmp_path, f'''
[[hypervisor]]
kind = "proxmox"
name = "pve1"
url = "https://8.8.8.8:8006"
token_file = "{token}"
tls_fingerprint = "{'ab' * 32}"
''')
    with pytest.raises(hvconfig.HypervisorConfigError, match="not a local or private"):
        hv.load_endpoints(str(public))
    with pytest.raises(hvconfig.HypervisorConfigError, match="not a local or private"):
        hv.config._network_url("https://203.0.113.5:8443", "incus-x")
    unknown = _config(tmp_path, f'''
[[hypervisor]]
kind = "proxmox"
name = "pve1"
url = "https://192.168.1.10:8006"
token = "inline-secret"
token_file = "{token}"
tls_fingerprint = "{'ab' * 32}"
''')
    with pytest.raises(hvconfig.HypervisorConfigError, match="unknown keys"):
        hv.load_endpoints(str(unknown))
    good = _config(tmp_path, f'''
[[hypervisor]]
kind = "proxmox"
name = "pve1"
url = "https://192.168.1.10:8006"
token_file = "{token}"
tls_fingerprint = "{'ab' * 32}"
''')
    good.chmod(0o644)
    eps, errors = hv.load_all(str(good))
    assert eps == [] and "mode 0640" in errors[0]
    good.chmod(0o640)
    eps, errors = hv.load_all(str(good))
    assert errors == [] and eps[0].path == "/api2/json"
    # libvirt refuses ssh and public TLS hosts
    for bad in ("qemu+ssh://192.168.1.10/system", "qemu+tls://8.8.8.8/system"):
        cfg = libvirt_config(tmp_path, bad)
        with pytest.raises(hvconfig.HypervisorConfigError):
            hv.load_endpoints(str(cfg))


def test_token_file_mode_is_checked_and_token_never_leaks(client, tmp_path):
    conn = dbmod.get_conn()
    cfg = pve_config(tmp_path)
    ep = hv.endpoints(str(cfg))[0][0]
    Path(ep.token_file).chmod(0o640)
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, seen),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "auth_failed" and "mode" in out["error"]
    Path(ep.token_file).chmod(0o600)
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, seen),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok", out.get("error")
    assert all(s["auth"] == f"PVEAPIToken=photophore@pve!hub={TOKEN}" for s in seen)
    # token is in no row the hub stores, in no summary and in no ledger field
    for table in ("ledger", "events", "integration_runs", "settings", "findings", "sensors"):
        for row in conn.execute(f"SELECT * FROM {table}"):
            assert TOKEN not in " ".join(str(v) for v in tuple(row)), table
    assert TOKEN not in json.dumps(out)
    for row in conn.execute("SELECT url, note, status FROM ledger"):
        assert TOKEN not in (row["url"] or "") and TOKEN not in (row["note"] or "")
    rows = conn.execute("SELECT method, host, url, status FROM ledger ORDER BY id").fetchall()
    assert rows and all(r["method"] == "GET" and r["host"] == "192.168.1.10:8006" for r in rows)
    assert all("/api2/json/" in r["url"] and TOKEN not in r["url"] for r in rows)


# ------------------------------------------------------------------ read-only and caps

def test_client_is_get_only_and_all_requests_are_get(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    c = common.ReadOnlyClient(conn, ep, _uid(conn))
    for name in ("post", "put", "delete", "patch", "request"):
        assert not hasattr(c, name)
    out, seen = sync_pve(conn, tmp_path)
    assert out["status"] == "ok" and seen
    assert all(s["method"] == "GET" for s in seen)


def test_response_size_cap_refuses_large_body(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    factory = make_factory({}, [], {"/api2/json/nodes": {"data": ["x" * 500]}})
    c = common.ReadOnlyClient(conn, ep, _uid(conn), client_factory=factory, max_bytes=64,
                              sleep=lambda _s: None)
    with pytest.raises(common.HypervisorError) as info:
        c.get_json("/nodes")
    assert "larger than" in str(info.value)
    row = conn.execute("SELECT status, note FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert row["status"] == "error" and "larger than" in row["note"]


def test_status_maps_auth_tls_and_unreachable(client, tmp_path):
    conn = dbmod.get_conn()
    out, _ = sync_pve(conn, tmp_path, overrides={"/api2/json/nodes": (401, {"data": None})})
    assert out["status"] == "auth_failed"
    out, _ = sync_pve(conn, tmp_path, overrides={"/api2/json/nodes": httpx.ConnectError("no route")})
    assert out["status"] == "unreachable"
    out, _ = sync_pve(conn, tmp_path, overrides={
        "/api2/json/nodes": ssl.SSLCertVerificationError("certificate verify failed")})
    assert out["status"] == "tls_mismatch"


def test_client_retries_one_transient_connect_error(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    calls = []

    def nodes(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            raise httpx.ConnectError("connect timeout", request=request)
        return fixture("pve_nodes.json")

    c = common.ReadOnlyClient(
        conn, ep, _uid(conn),
        client_factory=make_factory({}, [], {"/api2/json/nodes": nodes}),
        sleep=lambda _s: None)
    out = c.get_json("/nodes")
    assert "data" in out and len(calls) == 2 and c.requests == 2
    rows = conn.execute("SELECT status FROM ledger ORDER BY id DESC LIMIT 2").fetchall()
    assert [r["status"] for r in rows] == ["ok", "error"]


# ------------------------------------------------------------------ Proxmox VE

def test_proxmox_sync_inventory_posture_assets_and_no_raw_token(client, tmp_path):
    conn = dbmod.get_conn()
    # scanner saw the LXC MAC on another address; the guest must join that asset
    scan(conn, {"192.168.1.200": {"mac": "aa:bb:cc:dd:ee:03"}})
    asset_pk = conn.execute("SELECT id FROM assets WHERE address='192.168.1.200'").fetchone()["id"]
    out, seen = sync_pve(conn, tmp_path, now=1765800000)
    assert out["status"] == "ok", out
    rows = all_events(conn, "integ-proxmox-pve1")
    by_kind = {}
    for row in rows:
        by_kind.setdefault(row["kind"], []).append(row)
    assert by_kind["hv.version"][0]["summary"].startswith("Proxmox VE 9.2.11")
    assert data_of(by_kind["hv.version"][0])["product"] == "pve-manager"
    assert by_kind["hv.inventory"] and data_of(by_kind["hv.inventory"][0])["guests"] == 2
    codes = {data_of(r)["code"] for r in by_kind["hv.posture"]}
    assert {"pending-security-updates", "token-no-expiry", "token-privsep-off",
            "user-no-tfa", "nic-firewall-off", "guest-on-management-bridge"} <= codes
    # bridge vmbr1 has no uplink, so firewall=0 there is not a finding
    nic_rows = [r for r in by_kind["hv.posture"] if data_of(r)["code"] == "nic-firewall-off"]
    assert [data_of(r).get("nic") for r in nic_rows] == ["net0"], [r["data"] for r in nic_rows]
    # the LXC posture event carries the scanner's asset id joined by MAC
    lxc_rows = [r for r in by_kind["hv.posture"]
                if data_of(r).get("vmid") == 101 and data_of(r)["code"] == "guest-on-management-bridge"]
    assert lxc_rows and data_of(lxc_rows[0])["asset_id"] == f"asset:{asset_pk}"
    assert lxc_rows[0]["target"] == f"asset:{asset_pk}"
    # qemu guest IP became an asset row once
    assert conn.execute("SELECT COUNT(*) FROM assets WHERE address='192.168.1.50'").fetchone()[0] == 1
    # no token or secret in event data
    for row in rows:
        assert TOKEN not in row["data"] and TOKEN not in row["summary"]


def test_proxmox_changes_between_syncs(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    seen = []
    hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, seen),
                     sleep=lambda _s: None, now=1765800000)
    assert not [r for r in all_events(conn) if r["kind"] == "hv.change"]
    resources = fixture("pve_resources.json")
    resources["data"] = [g for g in resources["data"] if g["vmid"] != 101]
    users = fixture("pve_users.json")
    users["data"].append({"userid": "bob@pve", "tokens": [{"tokenid": "new", "expire": 0, "privsep": 1}]})
    overrides = {
        "/api2/json/cluster/resources": resources,
        "/api2/json/access/users": users,
        "/api2/json/access/users/bob@pve/tfa": {"data": {"types": ["totp"]}},
    }
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, [], overrides),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok"
    changes = {(data_of(r)["change"], r["target"])
               for r in all_events(conn) if r["kind"] == "hv.change"}
    assert ("guest-removed", "pve1/lxc/101") in changes
    assert ("user-added", "bob@pve") in changes
    assert ("token-added", "bob@pve!new") in changes


def test_proxmox_guest_start_stop_is_not_a_nic_change(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    # first sync: guest 100 runs and its agent returns an IP, so the guest and
    # its NICs join the asset row for that address
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, []),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok"
    assert not [r for r in all_events(conn) if r["kind"] == "hv.change"]
    # guest stops: the NIC config is the same, only the derived asset id moves
    stopped = fixture("pve_resources.json")
    stopped["data"][0]["status"] = "stopped"
    overrides = {"/api2/json/cluster/resources": stopped}
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, [], overrides),
                           sleep=lambda _s: None, now=1765800001)
    assert out["status"] == "ok"
    assert not [r for r in all_events(conn) if r["kind"] == "hv.change"], "a guest stop is not a NIC change"
    # a real NIC edit still reports one nic-changed event
    edited = fixture("pve_qemu_100_config.json")
    edited["data"]["net0"] = edited["data"]["net0"].replace("tag=10", "tag=20")
    overrides["/api2/json/nodes/pve1/qemu/100/config"] = edited
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, [], overrides),
                           sleep=lambda _s: None, now=1765800002)
    assert out["status"] == "ok"
    changes = [data_of(r) for r in all_events(conn) if r["kind"] == "hv.change"]
    assert [(c["change"], c["guest"]) for c in changes] == [("nic-changed", "pve1/qemu/100")]


def test_nic_config_ignores_derived_asset_id():
    base = {"name": "net0", "model": "virtio", "mac": "aa:bb:cc:dd:ee:01",
            "bridge": "vmbr0", "tag": "10", "firewall": False}
    first = dict(base, asset_id="asset:1")
    second = dict(base, asset_id="asset:2")
    assert common.nic_config([first]) == common.nic_config([second])
    assert common.nic_config([first]) != common.nic_config([dict(base, tag="20")])


def test_proxmox_syslog_cursor_and_failed_tasks(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path, syslog=True)))[0][0]
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, []),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok"
    auth = [r for r in all_events(conn) if r["kind"] == "hv.auth"]
    assert len(auth) == 2
    assert {data_of(r)["auth"] for r in auth} == {"failure", "success-new-address"}
    assert all(len(data_of(r)["line"]) <= 500 for r in auth)
    tasks = [r for r in all_events(conn) if r["kind"] == "hv.task"]
    assert len(tasks) == 1 and data_of(tasks[0])["worker_type"] == "qmstart"
    cursor = json.loads(dbmod.setting(conn, "hv.cursor.proxmox-pve1"))
    assert cursor["syslog"]["pve1"] == 11
    # second sync with the same log and task fixtures raises nothing new
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, []),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok"
    assert len([r for r in all_events(conn) if r["kind"] in ("hv.auth", "hv.task")]) == 3
    # one new line after the cursor
    log = fixture("pve_syslog.json")
    log["data"].append({"n": 12, "t": "Dec 15 09:00:00 pvedaemon[3]: authentication failure; rhost=192.168.1.98"})
    hv.sync_endpoint(conn, ep, _uid(conn),
                     client_factory=make_factory(PVE_PATHS, [], {"/api2/json/nodes/pve1/syslog": log}),
                     sleep=lambda _s: None, now=1765800000)
    auth = [r for r in all_events(conn) if r["kind"] == "hv.auth"]
    assert len(auth) == 3
    assert json.loads(dbmod.setting(conn, "hv.cursor.proxmox-pve1"))["syslog"]["pve1"] == 12


def test_proxmox_datacenter_and_node_firewall_disabled_and_cert_expiry(client, tmp_path):
    conn = dbmod.get_conn()
    now = 1765800000
    overrides = {
        "/api2/json/cluster/firewall/options": {"data": {"enable": 0}},
        "/api2/json/nodes/pve1/firewall/options": {"data": {"enable": 0}},
        "/api2/json/nodes/pve1/certificates/info": {"data": [
            {"filename": "pve-ssl.pem", "notafter": now + 5 * 86400}]},
        "/api2/json/nodes/pve1/apt/update": {"data": []},
    }
    out, _ = sync_pve(conn, tmp_path, overrides=overrides, syslog=False, now=now)
    assert out["status"] == "ok"
    rows = [r for r in all_events(conn) if r["kind"] == "hv.posture"]
    codes = [data_of(r)["code"] for r in rows]
    assert codes.count("firewall-disabled") == 2
    assert "node-cert-expiring" in codes


def test_parse_net_string_and_internal_bridge_classification():
    nic = proxmox.parse_net_string("virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,firewall=1,tag=20")
    assert nic == {"mac": "aa:bb:cc:dd:ee:ff", "bridge": "vmbr0", "tag": "20",
                   "firewall": True, "model": "virtio"}
    lxc = proxmox.parse_net_string("name=eth0,bridge=vmbr1,hwaddr=AA:BB:CC:DD:EE:00,firewall=0", lxc=True)
    assert lxc["firewall"] is False and lxc["bridge"] == "vmbr1"
    mgmt, internal = proxmox.classify_network(fixture("pve_network.json")["data"])
    assert mgmt == {"vmbr0"} and internal == {"vmbr1"}


def test_findings_derive_hv_posture_with_fix(client):
    conn = dbmod.get_conn()
    store.record_integration_events(conn, "proxmox-pve1", [
        ("hv.posture", "medium", "asset:1", "Guest web NIC net0 has firewall=0",
         {"source": "hypervisor", "code": "nic-firewall-off", "bridge": "vmbr0"})])
    findings.derive(conn)
    row = conn.execute("SELECT * FROM findings WHERE kind='hv.posture'").fetchone()
    assert row is not None and row["state"] == "open"
    assert "firewall=1" in row["fix"] and row["target"] == "asset:1"


# ------------------------------------------------------------------ PBS

def test_pbs_sync_backups_verify_and_gc(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pbs_config(tmp_path, syslog=True)))[0][0]
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn),
                           client_factory=make_factory(PBS_PATHS, seen, {
                               "/api2/json/nodes/localhost/syslog": fixture("pbs_syslog.json")}),
                           sleep=lambda _s: None, now=1765800000)
    assert out["status"] == "ok", out
    rows = all_events(conn, "integ-pbs-pbs1")
    versions = [data_of(r) for r in rows if r["kind"] == "hv.version"]
    assert versions[0]["product"] == "proxmox-backup-server" and versions[0]["version"] == "4.2"
    posture = [data_of(r) for r in rows if r["kind"] == "hv.posture"]
    codes = {p["code"]: p for p in posture}
    assert "backup-stale" in codes and codes["backup-stale"]["backup_id"] == "101"
    assert "verify-failed" in codes and codes["verify-failed"]["job"] == "verify2"
    assert "gc-failed" in codes and codes["gc-failed"]["store"] == "store1"
    assert "prune-failed" not in codes
    assert any(r["kind"] == "hv.auth" for r in rows)
    assert all(s["method"] == "GET" for s in seen)


# ------------------------------------------------------------------ libvirt

def libvirt_runner(mapping, seen):
    import subprocess

    def run(args, **kw):
        assert "shell" not in kw
        seen.append(list(args))
        suffix = " ".join(args[4:])
        if suffix not in mapping:
            return subprocess.CompletedProcess(args, 1, "", f"unknown command {suffix}")
        return subprocess.CompletedProcess(args, 0, mapping[suffix], "")

    return run


def test_a_removed_guest_is_reported_once_and_is_new_when_it_returns(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(pve_config(tmp_path)))[0][0]
    without = fixture("pve_resources.json")
    without["data"] = [g for g in without["data"] if g["vmid"] != 101]

    def sync(overrides=None):
        before = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(PVE_PATHS, [], overrides or {}),
                               sleep=lambda _s: None, now=1765800000)
        assert out["status"] == "ok"
        return [data_of(r)["change"] for r in conn.execute(
            "SELECT data FROM events WHERE id>? AND kind='hv.change' AND target='pve1/lxc/101'", (before,))]

    gone = {"/api2/json/cluster/resources": without}
    assert sync() == []
    assert sync(gone) == ["guest-removed"]
    assert sync(gone) == []
    assert sync() == ["guest-created"]


def test_libvirt_sync_is_read_only_and_tracks_changes(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(libvirt_config(tmp_path)))[0][0]
    mapping = fixture("libvirt.json")
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn), runner=libvirt_runner(mapping, seen))
    assert out["status"] == "ok", out
    assert seen and all(args[:3] == ["virsh", "-r", "-c"] for args in seen)
    assert all(args[0] == "virsh" for args in seen)
    rows = all_events(conn, "integ-libvirt-kvm1")
    versions = [data_of(r) for r in rows if r["kind"] == "hv.version"]
    assert versions[0] == {"product": "libvirt", "version": "10.0.0"}
    inv = data_of([r for r in rows if r["kind"] == "hv.inventory"][0])
    assert inv["guests"] == 2 and inv["nwfilters"] == ["clean-traffic"]
    assert [n["name"] for n in inv["networks"]] == ["br0", "br1"]
    ledger = conn.execute("SELECT * FROM ledger ORDER BY id DESC LIMIT 1").fetchone()
    assert ledger["method"] == "LIBVIRT" and ledger["status"] == "ok"
    # second sync emits no change; removing a domain emits guest-removed
    hv.sync_endpoint(conn, ep, _uid(conn), runner=libvirt_runner(mapping, []))
    assert not [r for r in all_events(conn) if r["kind"] == "hv.change"]
    slim = dict(mapping)
    slim["list --all --name"] = "store\n"
    slim["net-list --all --name"] = "br0\nbr1\n"
    hv.sync_endpoint(conn, ep, _uid(conn), runner=libvirt_runner(slim, []))
    changes = [data_of(r) for r in all_events(conn) if r["kind"] == "hv.change"]
    assert any(c["change"] == "guest-removed" and c["guest"] == "web" for c in changes)
    hv.sync_endpoint(conn, ep, _uid(conn), runner=libvirt_runner(slim, []))
    assert len([r for r in all_events(conn) if r["kind"] == "hv.change"]) == len(changes)  # said once


def test_libvirt_parse_helpers_and_missing_virsh(client, tmp_path, monkeypatch):
    assert libvirt.parse_version("Using library: libvirt 10.0.0\n") == "10.0.0"
    info = libvirt.parse_dominfo(fixture("libvirt.json")["dominfo web"])
    assert info["state"] == "running" and info["autostart"] is True
    nics = libvirt.parse_domiflist(fixture("libvirt.json")["domiflist web"])
    assert nics[0]["bridge"] == "br0" and nics[0]["mac"] == "52:54:00:aa:bb:01"
    ep = hv.endpoints(str(libvirt_config(tmp_path)))[0][0]
    out = hv.sync_endpoint(dbmod.get_conn(), ep, _uid(dbmod.get_conn()), runner=libvirt_runner({}, []))
    assert out["status"] == "unreachable"


# ------------------------------------------------------------------ Incus

def test_incus_sync_privileged_container_assets_and_unix(client, tmp_path):
    conn = dbmod.get_conn()
    scan(conn, {"192.168.1.210": {"mac": "aa:bb:cc:dd:ee:11"}})
    asset_pk = conn.execute("SELECT id FROM assets WHERE address='192.168.1.210'").fetchone()["id"]
    ep = hv.endpoints(str(incus_config(tmp_path)))[0][0]
    seen = []
    out = hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(INCUS_PATHS, seen),
                           sleep=lambda _s: None)
    assert out["status"] == "ok", out
    assert all(s["method"] == "GET" for s in seen)
    rows = all_events(conn, "integ-incus-incus1")
    posture = [data_of(r) for r in rows if r["kind"] == "hv.posture"]
    assert any(p["code"] == "privileged-container" and p["instance"] == "priv" for p in posture)
    priv = [r for r in rows if r["kind"] == "hv.posture" and data_of(r)["code"] == "privileged-container"][0]
    assert data_of(priv)["asset_id"] == f"asset:{asset_pk}" and priv["target"] == f"asset:{asset_pk}"
    versions = [data_of(r) for r in rows if r["kind"] == "hv.version"]
    assert versions[0] == {"product": "incus", "version": "6.0.0"}
    # unix socket endpoint uses the same adapter with a ledger url on the socket
    ep2 = hv.endpoints(str(incus_config(tmp_path, "unix:///var/lib/incus/unix.socket")))[0][0]
    seen2 = []
    out = hv.sync_endpoint(conn, ep2, _uid(conn), client_factory=make_factory(INCUS_PATHS, seen2),
                           sleep=lambda _s: None)
    assert out["status"] == "ok"
    assert seen2 and seen2[0]["path"] == "/1.0"
    rows = conn.execute(
        "SELECT * FROM ledger WHERE host='localhost' AND url LIKE 'unix:///var/lib/incus/unix.socket/%'"
    ).fetchall()
    assert rows and all(r["status"] == "ok" for r in rows)
    assert any(r["url"].endswith("/1.0") for r in rows)


def test_incus_reports_a_removed_instance_once(client, tmp_path):
    conn = dbmod.get_conn()
    ep = hv.endpoints(str(incus_config(tmp_path)))[0][0]
    path = next(p for p in INCUS_PATHS if "/instances" in p)

    def sync(overrides):
        hv.sync_endpoint(conn, ep, _uid(conn), client_factory=make_factory(INCUS_PATHS, [], overrides),
                         sleep=lambda _s: None)
        return sum(data_of(r)["change"] == "guest-removed" for r in all_events(conn) if r["kind"] == "hv.change")

    assert sync({}) == 0
    first = sync({path: {"metadata": []}})
    assert first >= 1 and sync({path: {"metadata": []}}) == first


# ------------------------------------------------------------------ page

def test_integrations_page_hypervisor_basic_and_advanced_views(admin_client, tmp_path, monkeypatch):
    page = admin_client.get("/integrations")
    assert page.status_code == 200 and "Not configured" in page.text
    cfg = pve_config(tmp_path)
    monkeypatch.setenv("PHOTOPHORE_HYPERVISORS", str(cfg))
    conn = dbmod.get_conn()
    store.record_integration_events(conn, "proxmox-pve1", [
        ("hv.posture", "medium", "192.168.1.50", "Guest web NIC net0 has firewall=0",
         {"source": "hypervisor", "code": "nic-firewall-off", "fix": "Set firewall=1 on the NIC."})])
    findings.derive(conn)
    basic = admin_client.get("/integrations?hv_view=basic")
    assert basic.status_code == 200
    assert "pve1" in basic.text and "Top findings" in basic.text
    assert "Guest web NIC net0 has firewall=0" in basic.text
    assert "Raw events" not in basic.text
    adv = admin_client.get("/integrations?hv_view=advanced")
    assert "Raw events" in adv.text and "integ-proxmox-pve1" in adv.text
    assert "hv.posture" in adv.text and "192.168.1.10:8006" in adv.text
    assert TOKEN not in adv.text and TOKEN not in basic.text
    # sync route needs CSRF and an endpoint, and monkeypatched sync makes no call
    called = []
    monkeypatch.setattr(hv, "sync_endpoint", lambda *_a, **_kw: called.append(1) or {"status": "ok"})
    csrf = csrf_of(admin_client)
    assert admin_client.post("/integrations/hypervisors/proxmox/pve1/sync",
                             data={"csrf": "bad"}).status_code == 403
    r = admin_client.post("/integrations/hypervisors/proxmox/pve1/sync",
                          data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and called == [1]
    assert admin_client.post("/integrations/hypervisors/proxmox/nope/sync",
                             data={"csrf": csrf}).status_code == 404


def test_hypervisor_event_kinds_are_integration_only_contract():
    import sys
    root = Path(__file__).resolve().parent.parent
    if str(root / "sdk") not in sys.path:
        sys.path.insert(0, str(root / "sdk"))
    from photophore_sdk import contract
    assert set(hv.EVENT_KINDS) <= set(store.INTEGRATION_EVENT_KINDS)
    assert set(contract.INTEGRATION_EVENTS) == set(store.INTEGRATION_EVENT_KINDS)
    assert not set(hv.EVENT_KINDS) & set(store.EVENT_KINDS)


def test_load_all_skips_only_the_bad_hypervisor_block(tmp_path):
    cfg = _config(tmp_path, '''
[[hypervisor]]
kind = "incus"
name = "good"
url = "unix:///var/lib/incus/unix.socket"

[[hypervisor]]
kind = "incus"
name = "bad"
url = "http://8.8.8.8:8443"
''')
    with pytest.raises(hvconfig.HypervisorConfigError, match="not a local or private"):
        hv.load_endpoints(str(cfg))
    eps, errors = hv.load_all(str(cfg))
    assert [ep.label for ep in eps] == ["incus-good"]
    assert len(errors) == 1 and "host 8.8.8.8:8443" in errors[0]


def test_hypervisor_sync_derives_findings_in_route_and_sync_all(admin_client, tmp_path, monkeypatch):
    conn = dbmod.get_conn()
    cfg = pve_config(tmp_path)
    monkeypatch.setenv("PHOTOPHORE_HYPERVISORS", str(cfg))

    def sync_that_writes_posture(conn_arg, endpoint, user_id, **_kw):
        store.record_integration_events(conn_arg, endpoint.label, [
            ("hv.posture", "medium", "192.168.1.50", "Guest web NIC net0 has firewall=0",
             {"source": "hypervisor", "code": "nic-firewall-off",
              "fix": "Set firewall=1 on the NIC."})])
        return {"status": "ok", "posture": 1}

    monkeypatch.setattr(hv, "sync_endpoint", sync_that_writes_posture)
    r = admin_client.post("/integrations/hypervisors/proxmox/pve1/sync",
                          data={"csrf": csrf_of(admin_client)}, follow_redirects=False)
    assert r.status_code == 303
    rows = conn.execute("SELECT * FROM findings WHERE kind='hv.posture' AND state='open'").fetchall()
    assert len(rows) == 1 and rows[0]["title"] == "Guest web NIC net0 has firewall=0"

    conn.execute("DELETE FROM findings")
    conn.execute("DELETE FROM events")
    conn.execute("DELETE FROM settings WHERE key='findings.watermark'")
    conn.commit()
    out = hv.sync_all(conn, _uid(conn), path=str(cfg))
    assert out["endpoints"]["proxmox-pve1"]["status"] == "ok"
    rows = conn.execute("SELECT * FROM findings WHERE kind='hv.posture' AND state='open'").fetchall()
    assert len(rows) == 1 and rows[0]["title"] == "Guest web NIC net0 has firewall=0"


def test_hypervisor_timer_script_honours_interval_and_uses_a_real_actor(
        client, tmp_path, monkeypatch):
    import importlib.util
    import sys

    from app import integrations

    conn = dbmod.get_conn()
    _uid(conn)
    uid = hv.system_actor(conn)
    cfg = pve_config(tmp_path)
    monkeypatch.setenv("PHOTOPHORE_HYPERVISORS", str(cfg))
    calls = []

    def fake_proxmox_sync(conn_arg, endpoint, user_id=0, **_kw):
        calls.append((endpoint.label, user_id))
        store.record_integration_run(conn_arg, endpoint.label, store.now_iso(), "ok", {})
        return {"status": "ok"}

    real_proxmox_sync = proxmox.sync
    monkeypatch.setattr(proxmox, "sync", fake_proxmox_sync)
    monkeypatch.setattr(integrations, "run", lambda _conn, name: {"status": "ok", "name": name})
    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "run_integrations_under_test", root / "scripts" / "run_integrations.py")
    script = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = script
    spec.loader.exec_module(script)

    assert script.main([]) == 0
    assert calls == [("proxmox-pve1", uid)]
    assert script.main([]) == 0
    assert calls == [("proxmox-pve1", uid)]
    conn.execute("UPDATE integration_runs SET ended_at=? WHERE name='proxmox-pve1'",
                 ("2026-01-01T00:00:00+00:00",))
    conn.commit()
    assert script.main([]) == 0
    assert calls == [("proxmox-pve1", uid), ("proxmox-pve1", uid)]
    # sync_all with no explicit actor uses the reserved @system user, not a person
    monkeypatch.setattr(proxmox, "sync", real_proxmox_sync)
    seen = []
    out = hv.sync_all(conn, path=str(cfg),
                      client_factory=make_factory(PVE_PATHS, seen), sleep=lambda _s: None)
    assert out["endpoints"]["proxmox-pve1"]["status"] == "ok"
    rows = conn.execute("SELECT DISTINCT user_id FROM ledger").fetchall()
    assert [r["user_id"] for r in rows] == [uid]


def test_client_key_file_mode_and_symlink_are_checked(tmp_path):
    cert = _secret(tmp_path, "client.crt", "CERT", mode=0o600)
    key = _secret(tmp_path, "client.key", "KEY", mode=0o644)

    def text(key_path):
        return f'''
[[hypervisor]]
kind = "incus"
name = "incus1"
url = "https://192.168.1.12:8443"
tls_fingerprint = "{'ef' * 32}"
client_cert_file = "{cert}"
client_key_file = "{key_path}"
'''

    cfg = _config(tmp_path, text(key))
    with pytest.raises(hvconfig.HypervisorConfigError, match="mode 0600"):
        hv.load_endpoints(str(cfg))
    eps, errors = hv.load_all(str(cfg))
    assert eps == [] and len(errors) == 1 and "client_key_file" in errors[0]

    key.chmod(0o600)
    eps, errors = hv.load_all(str(cfg))
    assert errors == [] and eps[0].client_key_file == str(key)

    link = tmp_path / "client-link.key"
    link.symlink_to(key)
    cfg = _config(tmp_path, text(link))
    with pytest.raises(hvconfig.HypervisorConfigError, match="symlink"):
        hv.load_endpoints(str(cfg))


def test_timer_syncs_act_as_the_reserved_system_user(client):
    # Pre-merge review 2026-12-15: timer syncs were credited to the first admin.
    conn = dbmod.get_conn()
    _uid(conn)
    actor = hv.resolve_actor(conn, None)
    row = conn.execute("SELECT username, is_admin FROM users WHERE id=?", (actor,)).fetchone()
    assert row["username"] == "@system" and row["is_admin"] == 0
    assert hv.resolve_actor(conn, None) == actor
    from app import auth as auth_mod
    assert auth_mod.authenticate(conn, "@system", "!") is None
    assert not auth_mod.valid_username("@system")
