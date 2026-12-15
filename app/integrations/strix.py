"""Strix integration: an optional local-only handoff with an external tool.

Strix (usestrix/strix, Apache-2.0) is a separate autonomous pentest tool.
Photophore does not ship, run or depend on Strix. It only does three things:

- exports a scoped target list of owned local web services (download only),
- imports finished run folders read-only from a local runs folder, and
- documents how Strix can call the Photophore MCP server with the observer
  profile.

The import reads run.json and vulnerabilities.json of each completed run,
with size caps and strict JSON parsing. A finding joins the owned asset only
when its target is a local address inside the scanner scope. A public
address, a name or an address outside scope is counted as out_of_scope and
never becomes a finding. The PoC script body is never stored: only its
sha256 and byte length go into the event.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from .. import config
from .. import platform_store as store

NAME = "strix"
TITLE = "Strix"
# Terms of the upstream tool (usestrix/strix). Photophore does not ship it.
LICENSE = "Apache-2.0"
NOTE = "Photophore does not ship, run or depend on Strix. Strix stays a separate external tool."
DESCRIPTION = ("Optional local-only handoff with Strix, an external autonomous pentest tool (Apache-2.0). "
               "Photophore does not ship or run Strix: it exports a scoped target list and imports "
               "finished local run folders read-only.")
SETTINGS: dict = {}
# Host setting only, so a web session can never point the hub at another folder.
HOST_SETTINGS = {
    "runs_dir": ("", "Absolute local path of the Strix runs folder (strix_runs) to import read-only."),
}
EVENTS = ("vuln.validated",)
MAX_RUN_FILE_BYTES = 20 * 1024 * 1024
MAX_FINDINGS = 5000
MAX_POC_DESCRIPTION = 500
MAX_IMPORTED_KEYS = 500
MAX_OUT_OF_SCOPE_LIST = 20
MAX_TARGETS = 2000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_TARGET_FILE_RE = re.compile(r"^targets-(?:none|[0-9a-f]{6,64})\.(txt|json)$")
TARGETS_SCHEMA = "photophore.strix-targets"
TARGETS_VERSION = "1.0"


def out_dir(cfg: dict | None = None) -> Path:
    return config.DATA_DIR / "integrations" / "strix"


def _runs_dir(cfg: dict) -> str:
    return str((cfg or {}).get("runs_dir") or "").strip()


def _clean_text(value, limit: int) -> str:
    """Remote text is data: strip control characters, collapse spaces, cap."""
    if value is None:
        return ""
    text = _CTRL_RE.sub(" ", str(value))
    text = " ".join(text.split())
    return text[:limit]


def _reject_constant(value: str):
    raise ValueError(f"non-finite JSON constant {value}")


def _load_json(path: Path, limit: int = MAX_RUN_FILE_BYTES):
    """Read one capped JSON file strictly. Returns (doc, error, sha256, raw)."""
    try:
        if not path.is_file():
            return None, "file is missing", "", b""
        if path.stat().st_size > limit:
            return None, f"file is larger than {limit} bytes", "", b""
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"file is not readable: {type(exc).__name__}", "", b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "file is not valid UTF-8", hashlib.sha256(raw).hexdigest(), raw
    digest = hashlib.sha256(raw).hexdigest()
    try:
        doc = json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        return None, f"file is not strict JSON: {type(exc).__name__}", digest, raw
    return doc, None, digest, raw


def _event_severity(strix_severity: str) -> str:
    sev = strix_severity.lower()
    if sev in ("critical", "high"):
        return "high"
    if sev == "medium":
        return "medium"
    if sev == "low":
        return "low"
    return "info"


def _one_text(value, limit: int = 200) -> str:
    if isinstance(value, list):
        value = ",".join(str(x) for x in value if x is not None)
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return _clean_text(value, limit)
    return ""


def _cvss(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number != number or number < 0 or number > 10:
        return None
    return round(number, 1)


def _host_of(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").lower()
        except ValueError:
            return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end].lower() if end > 0 else ""
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if port.isdigit():
            return host.lower()
    return text.lower()


def _as_local_ip(value) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host = _host_of(value)
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _parse_networks(items) -> list:
    nets = []
    for item in items or []:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0:
            continue  # refuse a wildcard scope
        if net.version == 4 and not (net.is_private or net.is_loopback):
            continue
        if net.version == 6 and not (net.is_private or net.is_loopback):
            continue
        nets.append(net)
    return nets


def _scope_allows(scope: dict, ip) -> bool:
    if not (ip.is_private or ip.is_loopback):
        return False
    deny = _parse_networks(scope.get("deny"))
    if any(net.version == ip.version and ip in net for net in deny):
        return False
    include = _parse_networks(scope.get("include"))
    if not include:
        return False
    return any(net.version == ip.version and ip in net for net in include)


def current_scope(conn) -> dict:
    """Scope record from the latest scanner discovery run.

    The scanner sends its include ranges in scan.run data.target and its deny
    list in data.excluded. Without a discovery run the include list is empty
    and nothing is in scope.
    """
    row = conn.execute(
        "SELECT e.data FROM events e JOIN sensors s ON s.id=e.sensor_pk "
        "WHERE e.kind='scan.run' AND e.data LIKE '%\"check\":\"discovery\"%' "
        "AND s.kind='scanner' AND s.revoked_at IS NULL ORDER BY e.id DESC LIMIT 1"
    ).fetchone()
    include: list[str] = []
    deny: list[str] = []
    if row is not None:
        try:
            data = json.loads(row["data"])
        except (TypeError, ValueError):
            data = {}
        if isinstance(data, dict):
            raw_include = str(data.get("target") or "")
            include = [x.strip() for x in raw_include.split(",") if x.strip()]
            raw_deny = data.get("excluded") or []
            if isinstance(raw_deny, str):
                raw_deny = raw_deny.split(",")
            if isinstance(raw_deny, list):
                deny = [str(x).strip() for x in raw_deny if str(x).strip()]
    canon = json.dumps({"include": sorted(set(include)), "deny": sorted(set(deny))},
                       separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    return {"include": include, "deny": deny, "scope_id": digest[:12] if include else "",
            "scope_sha256": digest}


def _asset_map(conn) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        rows = conn.execute("SELECT id, address FROM assets WHERE site_id=?", (store.SITE_ID,)).fetchall()
    except Exception:
        rows = []
    for row in rows:
        addr = str(row["address"] or "").strip()
        if addr:
            out[addr] = int(row["id"])
    return out


def _asset_id_for(conn, ip_text: str, assets: dict[str, int], scanned: set[str]) -> str | None:
    """The asset id for an owned local address, or None when it is not owned."""
    if ip_text in assets:
        return f"asset:{assets[ip_text]}"
    for addr, aid in assets.items():
        if _host_of(addr) == ip_text:
            return f"asset:{aid}"
    if ip_text in scanned:
        return ""  # scanned host without an asset row is still owned
    return None


def _run_folders(root: Path) -> list[Path]:
    try:
        return sorted((d for d in root.iterdir() if d.is_dir()), key=lambda p: p.name)
    except OSError:
        return []


def _sync_one(folder: Path, conn, scope: dict, assets: dict[str, int],
              scanned: set[str]) -> tuple[str, dict, list]:
    """Read one run folder. Returns (import_key or '', summary fragment, events)."""
    run_doc, err, run_sha, _raw = _load_json(folder / "run.json")
    if err:
        return "", {"skipped": f"run.json: {err}"}, []
    if not isinstance(run_doc, dict):
        return "", {"skipped": "run.json is not a JSON object"}, []
    run_status = str(run_doc.get("status") or "").strip().lower()
    if run_status != "completed":
        return "", {"skipped": f"run status is {run_status or 'empty'}, not completed"}, []
    vulns_doc, verr, vuln_sha, _vraw = _load_json(folder / "vulnerabilities.json")
    if verr:
        return "", {"skipped": f"vulnerabilities.json: {verr}"}, []
    if not isinstance(vulns_doc, list):
        return "", {"skipped": "vulnerabilities.json is not a JSON list"}, []
    run_id = _clean_text(run_doc.get("run_id") or run_doc.get("run_name") or folder.name, 120)
    import_key = f"{run_id[:80]}|{run_sha[:16]}|{vuln_sha[:16]}"
    accepted = out_of_scope = 0
    out_targets: list[str] = []
    run_events: list = []
    for item in vulns_doc[:MAX_FINDINGS]:
        if not isinstance(item, dict):
            continue
        target_raw = _clean_text(item.get("target") or item.get("endpoint"), 256)
        ip = _as_local_ip(target_raw)
        if ip is None or not _scope_allows(scope, ip):
            out_of_scope += 1
            if len(out_targets) < MAX_OUT_OF_SCOPE_LIST:
                out_targets.append(target_raw[:120])
            continue
        asset_id = _asset_id_for(conn, str(ip), assets, scanned)
        if asset_id is None:
            out_of_scope += 1
            if len(out_targets) < MAX_OUT_OF_SCOPE_LIST:
                out_targets.append(target_raw[:120])
            continue

        title = _clean_text(item.get("title"), 300) or "Strix finding"
        strix_sev = _clean_text(item.get("severity"), 20).lower() or "info"
        finding_id = _clean_text(item.get("id") or item.get("finding_id"), 120)
        endpoint = _clean_text(item.get("endpoint"), 256)
        method = _clean_text(item.get("method"), 16)

        poc = item.get("poc") if isinstance(item.get("poc"), dict) else {}
        script = item.get("poc_script_code")
        if not isinstance(script, str):
            script = poc.get("script_code") if isinstance(poc.get("script_code"), str) else ""
        desc_raw = item.get("poc_description")
        if not isinstance(desc_raw, str):
            desc_raw = poc.get("description") if isinstance(poc.get("description"), str) else ""
        script_bytes = script.encode("utf-8") if script else b""
        poc_sha = hashlib.sha256(script_bytes).hexdigest() if script_bytes else ""
        poc_desc = _clean_text(desc_raw, MAX_POC_DESCRIPTION)

        data = {
            "source": "strix",
            "run_id": run_id,
            "run_name": _clean_text(run_doc.get("run_name") or folder.name, 120),
            "run_status": "completed",
            "finding_id": finding_id,
            "title": title,
            "severity": strix_sev,
            "cvss": _cvss(item.get("cvss")),
            "cwe": _one_text(item.get("cwe"), 200),
            "cve": _one_text(item.get("cve"), 200),
            "target": target_raw,
            "endpoint": endpoint,
            "method": method,
            "asset_id": asset_id,
            "poc_present": bool(script_bytes),
            "poc_sha256": poc_sha,
            "poc_length": len(script_bytes),
            "poc_description": poc_desc,
            "evidence_sha256": vuln_sha,
            "run_record_sha256": run_sha,
        }
        summary = f"Strix validated ({strix_sev}): {title}"[:512]
        run_events.append(("vuln.validated", _event_severity(strix_sev), target_raw or str(ip),
                           summary, data))
        accepted += 1
    return import_key, {"accepted": accepted, "out_of_scope": out_of_scope,
                        "out_of_scope_targets": out_targets}, run_events


def status(conn, cfg: dict) -> dict:
    raw = _runs_dir(cfg)
    out: dict = {"runs_dir": raw, "available": False, "export_dir": str(out_dir(cfg)),
                 "export_files": _export_files(cfg)}
    if not raw:
        out["reason"] = "PHOTOPHORE_STRIX_RUNS_DIR is not set"
        return out
    path = Path(raw)
    if not path.is_absolute():
        out["reason"] = "runs_dir must be an absolute local path"
        return out
    if not path.is_dir():
        out["reason"] = f"runs folder {raw} does not exist"
        return out
    try:
        folders = _run_folders(path)
    except OSError as exc:
        out["reason"] = f"runs folder {raw} cannot be read: {type(exc).__name__}"
        return out
    out["available"] = True
    out["run_folders"] = len(folders)
    return out


def _export_files(cfg: dict | None = None) -> list[str]:
    folder = out_dir(cfg)
    if not folder.is_dir():
        return []
    names = []
    try:
        for path in folder.iterdir():
            if path.is_file() and _TARGET_FILE_RE.match(path.name):
                names.append(path.name)
    except OSError:
        return []
    return sorted(names)


def sync(conn, cfg: dict) -> dict:
    st = status(conn, cfg)
    if not st["available"]:
        return {"_status": "unavailable", "reason": st["reason"]}
    root = Path(_runs_dir(cfg))
    prev = (store.last_integration_run(conn, NAME) or {}).get("summary", {})
    imported_before = {str(k) for k in (prev.get("imported") or [])}
    scope = current_scope(conn)
    assets = _asset_map(conn)
    scanned = {str(h.get("address") or "") for h in store.current_inventory(conn)}
    events: list = []
    imported = set(imported_before)
    runs_imported = 0
    runs_skipped: list[dict] = []
    out_of_scope = 0
    out_targets: list[str] = []
    folders = _run_folders(root)
    for folder in folders:
        key, frag, run_events = _sync_one(folder, conn, scope, assets, scanned)
        if not key:
            runs_skipped.append({"run": folder.name, "reason": frag.get("skipped", "skipped")})
            continue
        if key in imported_before:
            runs_skipped.append({"run": folder.name, "reason": "already imported"})
            continue
        runs_imported += 1
        imported.add(key)
        events.extend(run_events)
        out_of_scope += int(frag.get("out_of_scope", 0))
        for target in frag.get("out_of_scope_targets") or []:
            if len(out_targets) < MAX_OUT_OF_SCOPE_LIST:
                out_targets.append(target)
    if len(runs_skipped) > 50:
        runs_skipped = runs_skipped[:50]
    if events:
        result = store.record_integration_events(conn, NAME, events)
        accepted_events = result.get("accepted", 0)
        rejected = len(result.get("rejected") or [])
    else:
        accepted_events, rejected = 0, 0
    summary = {
        "runs_seen": len(folders),
        "runs_imported": runs_imported,
        "runs_skipped": runs_skipped,
        "events": accepted_events,
        "findings": accepted_events,
        "out_of_scope": out_of_scope,
        "out_of_scope_targets": out_targets,
        "imported": sorted(imported)[-MAX_IMPORTED_KEYS:],
        "scope_id": scope.get("scope_id", ""),
    }
    if rejected:
        summary["events_rejected"] = rejected
    return summary


# ------------------------------------------------------------------ target export

def _web_scheme(port: dict, ai_ports: list) -> str | None:
    """http or https for a web service port, else None."""
    service = str(port.get("service") or "").lower()
    number = port.get("port")
    if not isinstance(number, int) or isinstance(number, bool):
        return None
    if "https" in service or service in ("ssl/http", "https-alt") or number == 443:
        return "https"
    if "http" in service or number in ai_ports or service in ("http-proxy",):
        return "http"
    return None


def export_targets(conn, cfg: dict | None = None, now: str | None = None) -> dict:
    """Write a Strix --target-list file and a sidecar mapping for local web services.

    Only owned local addresses inside the latest scanner scope are included,
    and the deny list wins. Download only: Photophore never starts Strix.
    """
    scope = current_scope(conn)
    assets = _asset_map(conn)
    generated_at = now or store.now_iso()
    rows: list[dict] = []
    seen: set[str] = set()
    if scope.get("scope_id"):
        for host in store.current_inventory(conn):
            address = str(host.get("address") or "").strip()
            ip = _as_local_ip(address)
            if ip is None or not _scope_allows(scope, ip):
                continue
            asset_id = _asset_id_for(conn, str(ip), assets, {address})
            if not asset_id:
                continue
            ai_ports = host.get("ai_ports") if isinstance(host.get("ai_ports"), list) else []
            for port in host.get("ports") or []:
                if not isinstance(port, dict):
                    continue
                scheme = _web_scheme(port, ai_ports)
                if scheme is None:
                    continue
                number = int(port["port"])
                url = f"{scheme}://{address}:{number}"
                if url in seen:
                    continue
                seen.add(url)
                rows.append({"target": url, "asset_id": asset_id, "address": address,
                             "port": number, "scheme": scheme})
                if len(rows) >= MAX_TARGETS:
                    break
            if len(rows) >= MAX_TARGETS:
                break
    rows.sort(key=lambda r: (
        tuple(int(x) for x in r["address"].split(".")) if r["address"].count(".") == 3 else (999,),
        r["port"], r["scheme"]))
    scope_id = scope.get("scope_id") or "none"
    folder = out_dir(cfg)
    folder.mkdir(parents=True, exist_ok=True)
    txt_path = folder / f"targets-{scope_id}.txt"
    json_path = folder / f"targets-{scope_id}.json"
    lines = [
        "# local assets only",
        "# generated by Photophore",
        f"# date: {generated_at}",
    ]
    mapping = []
    for index, row in enumerate(rows, start=1):
        lines.append(row["target"])
        entry = {"line": index, "target": row["target"], "asset_id": row["asset_id"],
                 "address": row["address"], "port": row["port"], "scheme": row["scheme"]}
        mapping.append(entry)
    sidecar = {
        "schema": TARGETS_SCHEMA,
        "schema_version": TARGETS_VERSION,
        "scope_id": scope_id,
        "scope_sha256": scope.get("scope_sha256", ""),
        "generated_at": generated_at,
        "targets": mapping,
    }
    _write_atomic(txt_path, "\n".join(lines) + "\n")
    _write_atomic(json_path, json.dumps(sidecar, indent=2, sort_keys=True) + "\n")
    return {"path": str(txt_path), "sidecar": str(json_path), "targets": len(rows),
            "scope_id": scope_id, "scope_sha256": scope.get("scope_sha256", ""),
            "generated_at": generated_at}


def _write_atomic(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def target_file(cfg: dict | None, filename: str) -> Path | None:
    """One exported target file by name, or None when the name is not allowed."""
    if not _TARGET_FILE_RE.match(filename):
        return None
    return out_dir(cfg) / filename
