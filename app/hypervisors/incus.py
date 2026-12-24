"""Incus read-only integration.

Reads the Incus REST API over the local unix socket or over HTTPS with a
client certificate restricted to a read-only project. GET requests only,
through app/egress.py. Endpoints read: /1.0, /1.0/instances, /1.0/networks,
/1.0/profiles and instance state for running instances. Reads security.*
flags, places privileged containers as a finding, and records instances,
networks, profiles and NICs. Incus log streaming is not read in v1.
"""
from __future__ import annotations

import time

from .. import platform_store as store
from . import common
from . import config as hvconfig

PRODUCT = "incus"
MAX_INSTANCES = 300
MAX_NETWORKS = 200
MAX_PROFILES = 200


def _metadata(resp):
    if isinstance(resp, dict):
        if "metadata" in resp:
            return resp["metadata"]
        if "data" in resp:
            return resp["data"]
    return resp


def _flag(config: dict, key: str) -> bool:
    if not isinstance(config, dict):
        return False
    value = config.get(key)
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("true", "1", "yes", "on")


def _instance_config(inst: dict) -> dict:
    expanded = inst.get("expanded_config")
    if isinstance(expanded, dict) and expanded:
        return expanded
    config = inst.get("config")
    return config if isinstance(config, dict) else {}


def _nic_devices(inst: dict) -> list[dict]:
    devices = inst.get("devices")
    if not isinstance(devices, dict):
        return []
    out = []
    for name, dev in sorted(devices.items()):
        if not isinstance(dev, dict) or dev.get("type") != "nic":
            continue
        out.append({
            "name": common.clean_text(name, 40),
            "network": common.clean_text(dev.get("network") or dev.get("parent") or "", 80),
            "nictype": common.clean_text(dev.get("nictype") or "", 40),
            "mac": common.clean_text(dev.get("hwaddr"), 32).lower(),
            "firewall": False,
        })
    return out[:16]


def _state_addresses(state) -> tuple[list[str], dict]:
    md = _metadata(state)
    ips: list[str] = []
    macs: dict[str, str] = {}
    network = md.get("network") if isinstance(md, dict) else None
    if isinstance(network, dict):
        for iface, item in network.items():
            if not isinstance(item, dict):
                continue
            mac = common.clean_text(item.get("hwaddr"), 32).lower()
            for addr in item.get("addresses") or []:
                if not isinstance(addr, dict):
                    continue
                value = str(addr.get("address") or "").strip()
                family = str(addr.get("family") or "").lower()
                scope = str(addr.get("scope") or "").lower()
                if family == "inet" and scope in ("", "global") and value and not value.startswith("127."):
                    ips.append(value)
                    if mac:
                        macs.setdefault(mac, value)
    return sorted(set(ips))[:16], macs


def sync(conn, endpoint: hvconfig.Endpoint, user_id: int = 0, *,
         client_factory=None, clock=time.monotonic, sleep=time.sleep,
         now: float | None = None) -> dict:
    started = store.now_iso()
    client = common.ReadOnlyClient(conn, endpoint, user_id, client_factory=client_factory,
                                   clock=clock, sleep=sleep)
    summary = {"instances": 0, "networks": 0, "profiles": 0, "nics": 0,
               "events": 0, "posture": 0, "changes": 0}
    not_checked: list[str] = []
    try:
        _sync(conn, endpoint, client, summary, not_checked)
        status = "ok"
    except common.HypervisorError as exc:
        status = exc.status
        summary["error"] = str(exc)[:300]
    except Exception as exc:
        status = "error"
        summary["error"] = f"{type(exc).__name__}: {exc}"[:300]
    if not_checked:
        summary["not_checked"] = sorted(set(not_checked))[:20]
    summary["requests"] = client.requests
    store.record_integration_run(conn, endpoint.label, started, status, summary)
    return {"status": status, **summary}


def _sync(conn, endpoint, client, summary, not_checked):
    ts = store.now_iso()
    events: list = []
    assets = common.Assets(conn)
    prev = common.load_json_setting(conn, common.state_key(endpoint), {})
    prev_instances = prev.get("instances") if isinstance(prev.get("instances"), dict) else {}
    baseline = not bool(prev)

    root = _metadata(client.get_json("/1.0"))
    env = root.get("environment") if isinstance(root, dict) else None
    version = common.clean_text((env or {}).get("server_version"), 60) if isinstance(env, dict) else ""
    if version:
        events.append(common.event(
            "hv.version", "info", endpoint.label, f"Incus {version}",
            {"product": PRODUCT, "version": version}))

    instances_raw = _metadata(client.get_json("/1.0/instances", {"recursion": 1}))
    instances = [i for i in (instances_raw if isinstance(instances_raw, list) else [])
                 if isinstance(i, dict)][:MAX_INSTANCES]
    summary["instances"] = len(instances)
    for inst in instances:
        name = common.clean_text(inst.get("name"), 120)
        if not name:
            continue
        config = _instance_config(inst)
        nics = _nic_devices(inst)
        ips: list[str] = []
        mac_ips: dict[str, str] = {}
        status = common.clean_text(inst.get("status"), 20)
        if status == "Running":
            try:
                ips, mac_ips = _state_addresses(
                    client.get_json(f"/1.0/instances/{name}/state"))
            except common.HypervisorError as exc:
                if exc.status == "auth_failed":
                    not_checked.append("instance state")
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
        security = {common.clean_text(k, 80): common.clean_text(v, 80)
                    for k, v in sorted(config.items()) if str(k).startswith("security.")} if isinstance(config, dict) else {}
        privileged = _flag(config, "security.privileged")
        info = {
            "name": name, "type": common.clean_text(inst.get("type"), 20),
            "status": status, "nics": nics, "ips": ips, "asset_id": guest_asset,
            "security": security, "privileged": privileged,
            "profiles": [common.clean_text(p, 80) for p in inst.get("profiles") or []][:16],
        }
        target = guest_asset or name
        if privileged:
            events.append(common.posture(
                "privileged-container", "high", target,
                f"Incus container {name} is privileged",
                {"instance": name, "type": info["type"], "asset_id": guest_asset,
                 "security": security}))
        if not baseline:
            old = prev_instances.get(name)
            if old is None:
                events.append(common.event("hv.change", "medium", name, "Instance created on Incus",
                                           {"change": "guest-created", "guest": name,
                                            "type": info["type"]}))
            else:
                old_nics = old.get("nics") if isinstance(old.get("nics"), list) else []
                if old_nics != nics:
                    events.append(common.event("hv.change", "low", name, "Instance NIC changed on Incus",
                                               {"change": "nic-changed", "guest": name}))
        prev_instances[name] = info

    networks_raw = _metadata(client.get_json("/1.0/networks", {"recursion": 1}))
    networks = []
    for net in networks_raw if isinstance(networks_raw, list) else []:
        if isinstance(net, dict) and net.get("name"):
            networks.append({
                "name": common.clean_text(net.get("name"), 80),
                "type": common.clean_text(net.get("type"), 40),
                "managed": bool(net.get("managed")),
                "config": {common.clean_text(k, 80): common.clean_text(v, 120)
                           for k, v in (net.get("config") or {}).items()
                           if str(k).startswith(("ipv4.", "ipv6.", "bridge.", "security."))}
                if isinstance(net.get("config"), dict) else {},
            })
        if len(networks) >= MAX_NETWORKS:
            break
    profiles_raw = _metadata(client.get_json("/1.0/profiles", {"recursion": 1}))
    profiles = []
    for prof in profiles_raw if isinstance(profiles_raw, list) else []:
        if isinstance(prof, dict) and prof.get("name"):
            cfg = prof.get("config") if isinstance(prof.get("config"), dict) else {}
            profiles.append({
                "name": common.clean_text(prof.get("name"), 80),
                "security": {common.clean_text(k, 80): common.clean_text(v, 80)
                             for k, v in cfg.items() if str(k).startswith("security.")},
            })
        if len(profiles) >= MAX_PROFILES:
            break
    summary["networks"] = len(networks)
    summary["profiles"] = len(profiles)
    if not baseline:
        for name in sorted(set(prev_instances) - {i["name"] for i in instances}):
            events.append(common.event("hv.change", "medium", name, "Instance removed from Incus",
                                       {"change": "guest-removed", "guest": name}))
            del prev_instances[name]  # said once, and new if it comes back
    events.append(common.event(
        "hv.inventory", "info", endpoint.label,
        f"{len(instances)} instance(s), {len(networks)} network(s), {len(profiles)} profile(s) read",
        {"kind": endpoint.kind, "instances": len(instances), "networks": networks[:32],
         "profiles": profiles[:32]}))
    common.save_json_setting(conn, common.state_key(endpoint), {
        "instances": prev_instances,
        "networks": [n["name"] for n in networks],
        "profiles": [p["name"] for p in profiles],
    })
    if len(instances) >= MAX_INSTANCES:
        not_checked.append(f"instances after the first {MAX_INSTANCES}")
    result = common.record_events(conn, endpoint, events, not_checked)
    summary["events"] = result.get("accepted", 0)
    summary["posture"] = sum(1 for e in events if e[0] == "hv.posture")
    summary["changes"] = sum(1 for e in events if e[0] == "hv.change")
