"""libvirt (KVM/QEMU) read-only integration.

Runs virsh with the read-only flag (-r) and fixed argument lists, never a
shell. A local qemu:///system URI works without network. A remote LAN
qemu+tls:// URI is allowed only to a loopback or private address; ssh
transport with keys is refused in v1. Each run writes one egress ledger row
with the URI host and no credentials. Read-only commands only: version,
list, dominfo, domiflist, domifaddr, net-list, net-info, nwfilter-list.
"""
from __future__ import annotations

import re
import shutil
import subprocess

from .. import egress
from .. import platform_store as store
from . import common
from . import config as hvconfig

PRODUCT = "libvirt"
TIMEOUT_S = 20
MAX_GUESTS = 200
MAX_NETWORKS = 64
MAX_NWFILTERS = 200
_VER_RE = re.compile(r"(?:Using library|Compiled against library):\s*libvirt\s+(\S+)")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")


class VirshError(RuntimeError):
    pass


def _run(runner, args) -> str:
    proc = runner(args, capture_output=True, text=True, timeout=TIMEOUT_S)
    if proc.returncode != 0:
        text = (proc.stderr or proc.stdout or "").strip()
        raise VirshError(common.clean_text(text, 200) or f"virsh exit {proc.returncode}")
    return proc.stdout or ""


def parse_version(text: str) -> str:
    match = _VER_RE.search(text or "")
    return common.clean_text(match.group(1), 60) if match else ""


def parse_dominfo(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            out[key.strip().lower()] = value.strip()
    state = out.get("state", "unknown")
    if state.startswith("running"):
        state = "running"
    elif state.startswith("paused"):
        state = "paused"
    elif state.startswith("shut off") or state.startswith("stopped"):
        state = "stopped"
    return {"state": state, "uuid": out.get("uuid", ""),
            "autostart": out.get("autostart", "disable") == "enable"}


def parse_domiflist(text: str) -> list[dict]:
    nics = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] in ("Interface", "----"):
            continue
        if set(parts[0]) <= {"-"}:
            continue
        mac = ""
        for item in parts:
            if _MAC_RE.fullmatch(item):
                mac = item.lower()
                break
        if not mac:
            continue
        nics.append({"name": parts[0], "type": parts[1], "bridge": parts[2],
                     "model": parts[3], "mac": mac, "firewall": False})
    return nics[:32]


def parse_domifaddr(text: str) -> list[str]:
    ips = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "ipv4":
            addr = parts[3].split("/")[0]
            if _IPV4_RE.fullmatch(addr) and not addr.startswith("127."):
                ips.append(addr)
    return sorted(set(ips))[:16]


def parse_net_info(text: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            out[key.strip().lower()] = value.strip()
    return {"bridge": out.get("bridge", ""), "forward": out.get("forwarding", ""),
            "active": out.get("active", "") == "yes"}


def parse_nwfilter_list(text: str) -> list[str]:
    names = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] in ("UUID", "----"):
            continue
        if set(parts[0]) <= {"-"}:
            continue
        names.append(common.clean_text(parts[1], 80))
    return names[:MAX_NWFILTERS]


def sync(conn, endpoint: hvconfig.Endpoint, user_id: int = 0, *,
         runner=subprocess.run, now: float | None = None) -> dict:
    started = store.now_iso()
    summary: dict = {"guests": 0, "nics": 0, "events": 0, "posture": 0, "changes": 0}
    ts = store.now_iso()
    try:
        if runner is subprocess.run and not shutil.which("virsh"):
            raise VirshError("virsh is not installed")
        base = ["virsh", "-r", "-c", endpoint.url]
        text = _run(runner, base + ["version"])
        version = parse_version(text)
        events: list = []
        if version:
            events.append(common.event(
                "hv.version", "info", endpoint.label, f"libvirt {version}",
                {"product": PRODUCT, "version": version}))
        names = [common.clean_text(n, 120) for n in
                 (line.strip() for line in _run(runner, base + ["list", "--all", "--name"]).splitlines())
                 if n][:MAX_GUESTS]
        assets = common.Assets(conn)
        prev = common.load_json_setting(conn, common.state_key(endpoint), {})
        prev_guests = prev.get("guests") if isinstance(prev.get("guests"), dict) else {}
        baseline = not bool(prev)
        for name in names:
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", name):
                continue
            info = parse_dominfo(_run(runner, base + ["dominfo", name]))
            nics = parse_domiflist(_run(runner, base + ["domiflist", name]))
            ips: list[str] = []
            if info["state"] == "running":
                try:
                    ips = parse_domifaddr(_run(runner, base + ["domifaddr", name, "--source", "agent"]))
                except (VirshError, subprocess.SubprocessError):
                    ips = []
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
            info.update({"name": name, "nics": nics, "ips": ips, "asset_id": guest_asset,
                         "tags": ""})
            if not baseline:
                old = prev_guests.get(name)
                if old is None:
                    events.append(common.event("hv.change", "medium", name, "Domain created on libvirt",
                                               {"change": "guest-created", "guest": name}))
                elif common.nic_config(old.get("nics")) != common.nic_config(nics):
                    events.append(common.event("hv.change", "low", name, "Domain NIC changed on libvirt",
                                               {"change": "nic-changed", "guest": name}))
            prev_guests[name] = info
        if not baseline:
            for name in sorted(set(prev_guests) - set(names)):
                events.append(common.event("hv.change", "medium", name, "Domain removed from libvirt",
                                           {"change": "guest-removed", "guest": name}))
                del prev_guests[name]  # said once, and new if it comes back
        net_names = [line.strip() for line in _run(runner, base + ["net-list", "--all", "--name"]).splitlines()
                     if line.strip()][:MAX_NETWORKS]
        networks = []
        for net in net_names:
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", net):
                networks.append({"name": net, **parse_net_info(_run(runner, base + ["net-info", net]))})
        nwfilters = parse_nwfilter_list(_run(runner, base + ["nwfilter-list"]))
        summary["guests"] = len(names)
        events.append(common.event(
            "hv.inventory", "info", endpoint.label,
            f"{len(names)} domain(s), {len(networks)} network(s), {len(nwfilters)} nwfilter(s) read",
            {"kind": endpoint.kind, "guests": len(names), "networks": networks[:32],
             "nwfilters": nwfilters[:50]}))
        common.save_json_setting(conn, common.state_key(endpoint), {
            "guests": prev_guests, "networks": [n["name"] for n in networks],
            "nwfilters": nwfilters[:50],
        })
        result = common.record_events(conn, endpoint, events)
        summary["events"] = result.get("accepted", 0)
        summary["posture"] = sum(1 for e in events if e[0] == "hv.posture")
        summary["changes"] = sum(1 for e in events if e[0] == "hv.change")
        status = "ok"
    except (VirshError, OSError, subprocess.SubprocessError) as exc:
        status = "unreachable"
        summary["error"] = common.clean_text(str(exc), 300)
    except Exception as exc:
        status = "error"
        summary["error"] = f"{type(exc).__name__}: {exc}"[:300]
    ledger_host = endpoint.host or "local"
    url = endpoint.url if endpoint.host else endpoint.url
    egress.ledger(conn, user_id, ledger_host, f"hypervisor {endpoint.label} virsh",
                  method="LIBVIRT", url=url[:300], status=status,
                  note="read-only virsh commands" if status == "ok" else summary.get("error", ""))
    store.record_integration_run(conn, endpoint.label, started, status, summary)
    return {"status": status, **summary}
