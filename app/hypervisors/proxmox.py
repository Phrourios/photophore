"""Proxmox VE read-only integration.

Reads nodes, guests, NICs, guest-agent addresses, firewall options, node
networks, pending updates, node certificates, users, tokens and TFA state
through GET requests only. Logs (syslog and failed tasks) are read only when
syslog=true. Every request goes through app/egress.py and the egress ledger.

Privileges checked against the Proxmox VE API viewer on 2026-12-15:
- Sys.Audit on / and /nodes/{node}: status, firewall options, apt/update, tasks.
- VM.Audit on /vms/{vmid}: guest config, NICs, firewall options, LXC interfaces.
- VM.GuestAgent.Audit on /vms/{vmid}: agent network-get-interfaces.
- Sys.Syslog on /nodes/{node}: syslog (not in PVEAuditor; the PhotophoreAudit
  custom role adds it).
- /access/users and /access/users/{userid}/tfa: Sys.Audit on /access/groups.
"""
from __future__ import annotations

import re
import time

from .. import platform_store as store
from . import common
from . import config as hvconfig

PRODUCT = "pve-manager"
CERT_WARN_DAYS = 21
MAX_NODES = 64
MAX_GUESTS = 500
MAX_USERS = 300
MAX_LOG_PAGES = 1
SYSLOG_LIMIT = 500
TASK_LIMIT = 200
MAX_LOG_LINES = 200
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_AUTH_FAIL_RE = re.compile(r"authentication failure", re.I)
_AUTH_OK_RE = re.compile(r"successful auth for user '?([^'\s]+)'?", re.I)
_USER_RE = re.compile(r"user '?([A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+)'?")


def _data(resp):
    if isinstance(resp, dict) and "data" in resp:
        return resp["data"]
    return resp


def parse_net_string(value, lxc: bool = False) -> dict:
    """Parse one Proxmox netN config string into a small NIC dict."""
    parts: dict[str, str] = {}
    model = ""
    for item in str(value or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            key, _, val = item.partition("=")
            parts[key.strip()] = val.strip()
        else:
            model = item
    mac = parts.get("hwaddr") or parts.get("mac") or ""
    if not mac and not lxc:
        for key in ("virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"):
            if key in parts:
                mac = parts[key]
                model = model or key
                break
    firewall = str(parts.get("firewall", "0")).strip().lower()
    return {
        "mac": mac.lower(),
        "bridge": parts.get("bridge", ""),
        "tag": parts.get("tag", ""),
        "firewall": firewall in ("1", "true", "yes", "on"),
        "model": model,
    }


def guest_nics(config: dict, lxc: bool = False) -> list[dict]:
    """NICs from net0, net1... keys in a guest config."""
    nics = []
    for key in sorted(k for k in config if re.fullmatch(r"net\d+", str(k))):
        nic = parse_net_string(config[key], lxc=lxc)
        nic["name"] = key
        nics.append(nic)
    return nics[:32]


def classify_network(ifaces: list) -> tuple[set, set]:
    """(management bridges, internal-only bridges) from /nodes/{node}/network."""
    by_name = {}
    for iface in ifaces or []:
        if isinstance(iface, dict) and iface.get("iface"):
            by_name[str(iface["iface"])] = iface
    management, internal = set(), set()
    for name, iface in by_name.items():
        if str(iface.get("type", "")).lower() != "bridge":
            continue
        if iface.get("address") or iface.get("cidr") or iface.get("address6"):
            management.add(name)
        ports = str(iface.get("bridge_ports") or "").split()
        ports = [p for p in ports if p not in ("none", "veth")]
        if not ports:
            internal.add(name)
            continue
        physical = [p for p in ports
                    if p in by_name and str(by_name[p].get("type", "")).lower() in ("eth", "bond")]
        if not physical and all(p.startswith(("veth", "tap")) for p in ports):
            internal.add(name)
    return management, internal


def _guest_ips_qemu(resp) -> list[str]:
    data = _data(resp)
    result = data.get("result") if isinstance(data, dict) else data
    if isinstance(result, dict):
        result = result.get("result") if isinstance(result.get("result"), list) else result.get("interfaces", [])
    ips = []
    for item in result if isinstance(result, list) else []:
        if not isinstance(item, dict):
            continue
        for addr in item.get("ip-addresses") or []:
            if not isinstance(addr, dict):
                continue
            ip = str(addr.get("ip-address") or "").strip()
            kind = str(addr.get("ip-address-type") or "").lower()
            if kind == "ipv4" and ip and not ip.startswith("127."):
                ips.append(ip)
    return ips[:16]


def _guest_ips_lxc(resp) -> list[str]:
    data = _data(resp)
    ips = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        for addr in item.get("ip-addresses") or []:
            if isinstance(addr, dict):
                ip = str(addr.get("ip-address") or "").strip()
                if ip and ":" not in ip and not ip.startswith("127."):
                    ips.append(ip)
        for key in ("inet",):
            # inet may be "192.168.1.20/24"
            value = str(item.get(key) or "").split("/")[0].strip()
            if value and ":" not in value and not value.startswith("127."):
                ips.append(value)
    return sorted(set(ips))[:16]


def _disabled(value) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return int(value) == 0
    return str(value).strip().lower() in ("0", "false", "no", "off", "")


def _token_entries(user: dict) -> list[dict]:
    raw = user.get("tokens")
    entries = []
    if isinstance(raw, dict):
        for tokenid, item in raw.items():
            entry = dict(item) if isinstance(item, dict) else {}
            entry.setdefault("tokenid", tokenid)
            entries.append(entry)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                entries.append(item)
    return entries


def _parse_syslog(lines: list, known_ips: set) -> tuple[list, set]:
    """(hv.auth events, updated known root addresses) from syslog lines."""
    events = []
    known = set(known_ips)
    for entry in lines[:MAX_LOG_LINES]:
        text = common.clean_log_line(entry.get("t") if isinstance(entry, dict) else entry)
        if not text:
            continue
        if _AUTH_FAIL_RE.search(text) and ("pveproxy" in text or "pvedaemon" in text or "auth" in text.lower()):
            user = _USER_RE.search(text)
            ip_match = _IPV4_RE.search(text)
            events.append(common.event(
                "hv.auth", "medium", "auth-failure",
                "Proxmox authentication failure",
                {"auth": "failure", "user": user.group(1)[:64] if user else "",
                 "address": ip_match.group(0) if ip_match else "", "line": text[:500],
                 "source": "syslog"}))
            continue
        ok = _AUTH_OK_RE.search(text)
        if ok and ok.group(1).lower() == "root@pam":
            ip_match = _IPV4_RE.search(text)
            ip = ip_match.group(0) if ip_match else ""
            if ip and ip not in known:
                known.add(ip)
                events.append(common.event(
                    "hv.auth", "medium", f"root@pam from {ip}",
                    "Successful root@pam login from a new address",
                    {"auth": "success-new-address", "user": "root@pam", "address": ip,
                     "line": text[:500], "source": "syslog"}))
    return events, known


def sync(conn, endpoint: hvconfig.Endpoint, user_id: int = 0, *,
         client_factory=None, clock=time.monotonic, sleep=time.sleep,
         now: float | None = None) -> dict:
    """One read-only sync of a Proxmox VE endpoint. Returns the run summary."""
    started = store.now_iso()
    now = time.time() if now is None else now
    client = common.ReadOnlyClient(conn, endpoint, user_id, client_factory=client_factory,
                                   clock=clock, sleep=sleep)
    summary = {"nodes": 0, "guests": 0, "nics": 0, "events": 0, "posture": 0, "changes": 0}
    not_checked = []
    try:
        _sync(conn, endpoint, client, summary, not_checked, now)
        status = "ok"
    except common.HypervisorError as exc:
        status = exc.status
        summary["error"] = str(exc)[:300]
    except Exception as exc:  # an endpoint must not take the hub down
        status = "error"
        summary["error"] = f"{type(exc).__name__}: {exc}"[:300]
    if not_checked:
        summary["not_checked"] = sorted(set(not_checked))[:20]
    summary["requests"] = client.requests
    store.record_integration_run(conn, endpoint.label, started, status, summary)
    return {"status": status, **summary}


def _sync(conn, endpoint, client, summary, not_checked, now):
    ts = store.now_iso()
    assets = common.Assets(conn)
    events: list = []
    cursor = common.load_json_setting(conn, common.cursor_key(endpoint), {})
    prev = common.load_json_setting(conn, common.state_key(endpoint), {})
    prev_guests = prev.get("guests") if isinstance(prev.get("guests"), dict) else {}
    prev_tokens = set(prev.get("tokens") or [])
    prev_users = set(prev.get("users") or [])
    prev_nodes = set(prev.get("nodes") or [])
    baseline = not bool(prev)

    nodes_raw = _data(client.get_json("/nodes"))
    nodes = []
    for item in nodes_raw if isinstance(nodes_raw, list) else []:
        if isinstance(item, dict) and isinstance(item.get("node"), str):
            nodes.append(item["node"])
            if len(nodes) >= MAX_NODES:
                break
    if not nodes:
        raise common.HypervisorError("error", "no nodes returned")
    summary["nodes"] = len(nodes)
    if not baseline:
        for node in nodes:
            if node not in prev_nodes:
                events.append(common.event("hv.change", "medium", node, "Node joined the hypervisor",
                                           {"change": "node-joined", "node": node}))
    state_nodes = []

    datacenter_fw = None
    try:
        fw = _data(client.get_json("/cluster/firewall/options"))
        datacenter_fw = _disabled((fw or {}).get("enable")) if isinstance(fw, dict) else None
    except common.HypervisorError as exc:
        if exc.status == "auth_failed":
            not_checked.append("datacenter firewall")
            datacenter_fw = None
        else:
            raise

    resources_raw = _data(client.get_json("/cluster/resources"))
    guests = []
    for item in resources_raw if isinstance(resources_raw, list) else []:
        if isinstance(item, dict) and item.get("type") in ("qemu", "lxc") and item.get("node") and item.get("vmid"):
            guests.append(item)
            if len(guests) >= MAX_GUESTS:
                not_checked.append(f"guests after the first {MAX_GUESTS}")
                break
    summary["guests"] = len(guests)

    if datacenter_fw:
        events.append(common.posture(
            "firewall-disabled", "medium", "cluster",
            "Proxmox datacenter firewall is disabled",
            {"node": "", "scope": "datacenter", "asset_id": ""}))

    for node in nodes:
        state_nodes.append(node)
        # node version and status
        try:
            ver = _data(client.get_json(f"/nodes/{node}/version"))
            version = common.clean_text((ver or {}).get("version"), 60)
            if version:
                release = common.clean_text((ver or {}).get("release"), 20)
                events.append(common.event(
                    "hv.version", "info", node, f"Proxmox VE {version} on {node}",
                    {"product": PRODUCT, "version": version, "release": release, "node": node}))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("node version")
            else:
                raise
        # node firewall
        try:
            fw = _data(client.get_json(f"/nodes/{node}/firewall/options"))
            if isinstance(fw, dict) and _disabled(fw.get("enable")):
                events.append(common.posture(
                    "firewall-disabled", "medium", node,
                    f"Node firewall is disabled on {node}",
                    {"node": node, "scope": "node", "asset_id": ""}))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("node firewall")
            else:
                raise
        # node network
        try:
            ifaces = _data(client.get_json(f"/nodes/{node}/network"))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("node network")
                ifaces = []
            else:
                raise
        management, internal = classify_network(ifaces if isinstance(ifaces, list) else [])
        # pending updates
        try:
            updates = _data(client.get_json(f"/nodes/{node}/apt/update"))
            sec = []
            for item in updates if isinstance(updates, list) else []:
                if not isinstance(item, dict):
                    continue
                section = str(item.get("Section") or "").lower()
                if "security" in section:
                    sec.append(common.clean_text(item.get("Package"), 60))
            if sec:
                events.append(common.posture(
                    "pending-security-updates", "medium", node,
                    f"{len(sec)} pending security update(s) on {node}",
                    {"node": node, "packages": sorted(set(sec))[:20], "count": len(sec)}))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("apt updates")
            else:
                raise
        # certificates
        try:
            certs = _data(client.get_json(f"/nodes/{node}/certificates/info"))
            warn = int(now) + CERT_WARN_DAYS * 86400
            soon = []
            for cert in certs if isinstance(certs, list) else []:
                if not isinstance(cert, dict):
                    continue
                notafter = cert.get("notafter")
                if isinstance(notafter, (int, float)) and notafter < warn:
                    soon.append({"filename": common.clean_text(cert.get("filename"), 80),
                                 "notafter": int(notafter)})
            if soon:
                events.append(common.posture(
                    "node-cert-expiring", "medium", node,
                    f"Node certificate expires within {CERT_WARN_DAYS} days on {node}",
                    {"node": node, "certificates": soon[:10]}))
        except common.HypervisorError as exc:
            if exc.status == "auth_failed":
                not_checked.append("node certificates")
            else:
                raise
        # guests on this node
        for g in [x for x in guests if x.get("node") == node]:
            gtype = str(g.get("type"))
            vmid = int(g.get("vmid"))
            gkey = f"{node}/{gtype}/{vmid}"
            try:
                config = _data(client.get_json(f"/nodes/{node}/{gtype}/{vmid}/config"))
            except common.HypervisorError as exc:
                if exc.status == "auth_failed":
                    not_checked.append("guest config")
                    continue
                raise
            if not isinstance(config, dict):
                config = {}
            lxc = gtype == "lxc"
            nics = guest_nics(config, lxc=lxc)
            ips: list[str] = []
            if g.get("status") == "running":
                try:
                    if lxc:
                        ips = _guest_ips_lxc(client.get_json(f"/nodes/{node}/lxc/{vmid}/interfaces"))
                    else:
                        ips = _guest_ips_qemu(client.get_json(
                            f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces"))
                except common.HypervisorError as exc:
                    if exc.status == "auth_failed":
                        not_checked.append("guest agent addresses")
                    # agent not running or no permission: not fatal
            info = {
                "vmid": vmid, "name": common.clean_text(g.get("name"), 120), "type": gtype,
                "status": common.clean_text(g.get("status"), 20),
                "tags": common.clean_text(g.get("tags"), 120),
                "onboot": str(config.get("onboot", "0")) in ("1", "true", "True"),
                "nics": nics, "ips": ips[:8],
            }
            guest_asset = ""
            if ips or nics:
                guest_asset = assets.upsert(
                    ip=ips[0] if ips else "", mac=nics[0]["mac"] if nics else "", ts=ts)
            for nic in nics:
                summary["nics"] += 1
                asset_id = guest_asset
                mac = nic["mac"]
                if mac and mac in assets.mac_to_address:
                    address = assets.mac_to_address[mac]
                    if address in assets.by_address:
                        asset_id = f"asset:{assets.by_address[address]}"
                nic["asset_id"] = asset_id
                if asset_id and not guest_asset:
                    guest_asset = asset_id
                target = guest_asset or f"{node}/{gtype}/{vmid}"
                if not nic["firewall"] and nic["bridge"] not in internal:
                    events.append(common.posture(
                        "nic-firewall-off", "medium", target,
                        f"Guest {info['name'] or vmid} NIC {nic['name']} on {node} has firewall=0",
                        {"node": node, "vmid": vmid, "guest": info["name"], "nic": nic["name"],
                         "bridge": nic["bridge"], "mac": nic["mac"], "asset_id": guest_asset}))
                if nic["bridge"] and nic["bridge"] in management:
                    events.append(common.posture(
                        "guest-on-management-bridge", "medium", target,
                        f"Guest {info['name'] or vmid} is on management bridge {nic['bridge']}",
                        {"node": node, "vmid": vmid, "guest": info["name"], "nic": nic["name"],
                         "bridge": nic["bridge"], "asset_id": guest_asset}))
            info["asset_id"] = guest_asset
            _guest_changes(events, baseline, prev_guests, gkey, info)
            prev_guests[gkey] = info
            if len(prev_guests) > MAX_GUESTS:
                break
        # logs per node (optional)
        if endpoint.syslog:
            _sync_logs(client, node, cursor, events, summary)
    if not baseline:
        for gkey in sorted(set(prev_guests) - set(
                f"{g['node']}/{g['type']}/{int(g['vmid'])}" for g in guests)):
            events.append(common.event("hv.change", "medium", gkey, "Guest removed from the hypervisor",
                                       {"change": "guest-removed", "guest": gkey}))
            del prev_guests[gkey]  # said once, and new if it comes back

    # users, tokens and TFA
    try:
        users_raw = _data(client.get_json("/access/users", {"full": 1}))
        users = [u for u in (users_raw if isinstance(users_raw, list) else []) if isinstance(u, dict)][:MAX_USERS]
        state_users, state_tokens = [], []
        for user in users:
            userid = common.clean_text(user.get("userid"), 80)
            if not userid:
                continue
            state_users.append(userid)
            if not baseline and userid not in prev_users:
                events.append(common.event("hv.change", "medium", userid, "New hypervisor user",
                                           {"change": "user-added", "user": userid}))
            for token in _token_entries(user):
                tokenid = common.clean_text(token.get("tokenid"), 80)
                full = f"{userid}!{tokenid}"
                state_tokens.append(full)
                if not baseline and full not in prev_tokens:
                    events.append(common.event("hv.change", "medium", full, "New API token",
                                               {"change": "token-added", "token": full}))
                expire = token.get("expire", 0)
                if isinstance(expire, bool) or not isinstance(expire, (int, float)) or int(expire) == 0:
                    events.append(common.posture(
                        "token-no-expiry", "low", full, f"API token {full} has no expiry date",
                        {"user": userid, "tokenid": tokenid}))
                privsep = token.get("privsep", 1)
                if userid == "root@pam" and not bool(privsep):
                    events.append(common.posture(
                        "token-privsep-off", "medium", full,
                        f"API token {full} has privilege separation off on root@pam",
                        {"user": userid, "tokenid": tokenid}))
            try:
                tfa = _data(client.get_json(f"/access/users/{userid}/tfa"))
            except common.HypervisorError:
                not_checked.append("user TFA")
                tfa = None
            if isinstance(tfa, dict):
                has_tfa = bool(tfa.get("types") or tfa.get("user") or tfa.get("realm"))
                if not has_tfa:
                    events.append(common.posture(
                        "user-no-tfa", "low", userid, f"User {userid} has no two-factor authentication",
                        {"user": userid}))
    except common.HypervisorError as exc:
        if exc.status == "auth_failed":
            not_checked.append("users and tokens")
            state_users, state_tokens = list(prev_users), sorted(prev_tokens)
        else:
            raise

    events.append(common.event(
        "hv.inventory", "info", endpoint.label,
        f"{len(nodes)} node(s), {len(guests)} guest(s) read",
        {"kind": endpoint.kind, "nodes": nodes, "guests": len(guests),
         "nics": summary["nics"]}))
    common.save_json_setting(conn, common.state_key(endpoint), {
        "guests": prev_guests, "tokens": sorted(set(state_tokens)),
        "users": sorted(set(state_users)), "nodes": sorted(set(state_nodes)),
    })
    common.save_json_setting(conn, common.cursor_key(endpoint), cursor)
    result = common.record_events(conn, endpoint, events, not_checked, now)
    summary["events"] = result.get("accepted", 0)
    summary["posture"] = sum(1 for e in events if e[0] == "hv.posture")
    summary["changes"] = sum(1 for e in events if e[0] == "hv.change")


def _guest_changes(events, baseline, prev_guests, gkey, info):
    if baseline:
        return
    old = prev_guests.get(gkey)
    if old is None:
        events.append(common.event("hv.change", "medium", gkey, "Guest created on the hypervisor",
                                   {"change": "guest-created", "guest": gkey,
                                    "name": info.get("name", "")}))
        return
    old_nics = old.get("nics") if isinstance(old.get("nics"), list) else []
    if old_nics != info.get("nics"):
        events.append(common.event("hv.change", "low", gkey, "Guest NIC or firewall setting changed",
                                   {"change": "nic-changed", "guest": gkey}))


def _sync_logs(client, node, cursor, events, summary):
    syslog_cursor = cursor.get("syslog") if isinstance(cursor.get("syslog"), dict) else {}
    last_n = int(syslog_cursor.get(node, 0) or 0)
    raw = _data(client.get_json(f"/nodes/{node}/syslog", {"limit": SYSLOG_LIMIT}))
    entries = []
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        n = item.get("n")
        if isinstance(n, int) and not isinstance(n, bool) and n > last_n:
            entries.append(item)
    entries.sort(key=lambda x: int(x.get("n", 0)))
    if len(entries) > MAX_LOG_LINES:
        summary["logs_truncated"] = True
        entries = entries[-MAX_LOG_LINES:]
    if entries:
        last_n = max(last_n, int(entries[-1].get("n", last_n)))
    syslog_cursor[node] = last_n
    cursor["syslog"] = syslog_cursor
    known = set(cursor.get("root_ips") or [])
    auth_events, known = _parse_syslog(entries, known)
    events.extend(auth_events)
    cursor["root_ips"] = sorted(known)[:50]
    # failed tasks
    try:
        tasks = _data(client.get_json(f"/nodes/{node}/tasks", {"limit": TASK_LIMIT}))
    except common.HypervisorError as exc:
        if exc.status == "auth_failed":
            return
        raise
    seen = cursor.get("failed_tasks") if isinstance(cursor.get("failed_tasks"), list) else []
    seen_set = set(seen)
    new_seen = list(seen)
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        upid = str(task.get("upid") or "")
        exitstatus = task.get("exitstatus")
        if not upid or exitstatus in (None, "", "OK"):
            continue
        if upid in seen_set:
            continue
        seen_set.add(upid)
        new_seen.append(upid)
        worker = common.clean_text(task.get("worker_type") or task.get("type"), 60)
        events.append(common.event(
            "hv.task", "medium", node, f"Failed task on {node}: {worker or 'task'}",
            {"node": node, "worker_type": worker, "upid": upid[:80],
             "status": common.clean_text(exitstatus, 200), "user": common.clean_text(task.get("user"), 80)}))
    cursor["failed_tasks"] = new_seen[-200:]
