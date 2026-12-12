"""Local state: snapshots of each run, the diff between runs, and the outbox (rule S6)."""
import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  ended_at TEXT NOT NULL,
  body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event TEXT NOT NULL,
  created_at REAL NOT NULL
);
"""
KEEP_SNAPSHOTS = 30


class State:
    def __init__(self, state_dir: Path):
        Path(state_dir).mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(Path(state_dir) / "scanner.db")
        self.conn.executescript(SCHEMA)

    # snapshots ------------------------------------------------------------
    def last_snapshot(self) -> dict | None:
        row = self.conn.execute("SELECT body FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        return json.loads(row[0]) if row else None

    def save_snapshot(self, started: str, ended: str, snap: dict) -> None:
        self.conn.execute(
            "INSERT INTO snapshots (started_at, ended_at, body) VALUES (?,?,?)",
            (started, ended, json.dumps(snap, sort_keys=True)),
        )
        self.conn.execute(
            "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)",
            (KEEP_SNAPSHOTS,),
        )
        self.conn.commit()

    # outbox -----------------------------------------------------------------
    def enqueue(self, events: list[dict]) -> None:
        now = time.time()
        self.conn.executemany(
            "INSERT INTO outbox (event, created_at) VALUES (?,?)", [(json.dumps(e), now) for e in events]
        )
        self.conn.commit()

    def pending(self, limit: int) -> list[tuple[int, dict]]:
        rows = self.conn.execute("SELECT id, event FROM outbox ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(r[0], json.loads(r[1])) for r in rows]

    def drop(self, ids: list[int]) -> None:
        self.conn.executemany("DELETE FROM outbox WHERE id=?", [(i,) for i in ids])
        self.conn.commit()

    def outbox_size(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]


def snapshot(hosts: dict, ai: dict) -> dict:
    """Plain data for storage and diffing. hosts: {ip: Host}, ai: {"ip:port": AIService}."""
    return {
        "hosts": {
            ip: {
                "mac": h.mac, "vendor": h.vendor,
                "ports": {str(p.port): {"service": p.service, "product": p.product, "version": p.version,
                                         "confidence": getattr(p, "confidence", 0.0),
                                         "basis": getattr(p, "basis", "")}
                          for p in h.ports.values()},
            }
            for ip, h in hosts.items()
        },
        "ai": {
            key: {
                "service": s.service, "version": s.version, "auth": s.auth, "models": s.models,
                "model_digests": getattr(s, "model_digests", {}), "mcp_tools": s.mcp_tools,
                "findings": {f.code: {"severity": f.severity, "summary": f.summary} for f in s.findings},
            }
            for key, s in ai.items()
        },
    }


def changes(prev: dict | None, cur: dict) -> list[tuple]:
    """Events as (kind, severity, target, summary, data).

    Summaries hold only what the scanner itself knows: addresses, ports,
    counts and check names. Text a remote host controls (banners, versions,
    model names) goes in data fields named raw_*.
    """
    out: list[tuple] = inventory(cur, baseline=prev is None)
    if prev is None:
        for key, s in sorted(cur["ai"].items()):
            out.extend(_ai_new(key, s, baseline=True))
        return out

    ph, ch = prev["hosts"], cur["hosts"]
    for ip in sorted(set(ch) - set(ph)):
        h = ch[ip]
        out.append(("scan.diff", "low", ip, f"new host with {len(h['ports'])} open TCP ports",
                    {"change": "host-new", "mac": h["mac"], "vendor": h["vendor"],
                     "ports": sorted(int(p) for p in h["ports"])}))
    for ip in sorted(set(ph) - set(ch)):
        out.append(("scan.diff", "info", ip, "host no longer answers", {"change": "host-gone", "mac": ph[ip]["mac"]}))
    for ip in sorted(set(ph) & set(ch)):
        pp, cp = ph[ip]["ports"], ch[ip]["ports"]
        for port in sorted(set(cp) - set(pp), key=int):
            out.append(("scan.diff", "low", f"{ip}:{port}", f"port {port}/tcp opened",
                        {"change": "port-open", "service": cp[port]["service"],
                         "raw_product": cp[port]["product"], "raw_version": cp[port]["version"]}))
        for port in sorted(set(pp) - set(cp), key=int):
            out.append(("scan.diff", "info", f"{ip}:{port}", f"port {port}/tcp closed", {"change": "port-closed"}))
        for port in sorted(set(pp) & set(cp), key=int):
            a, b = pp[port], cp[port]
            if (a["product"], a["version"]) != (b["product"], b["version"]) and b["product"]:
                out.append(("scan.diff", "info", f"{ip}:{port}", f"service on port {port}/tcp changed",
                            {"change": "service-changed", "raw_before": f"{a['product']} {a['version']}".strip(),
                             "raw_after": f"{b['product']} {b['version']}".strip()}))

    pa, ca = prev["ai"], cur["ai"]
    for key in sorted(set(ca) - set(pa)):
        out.extend(_ai_new(key, ca[key], baseline=False))
    for key in sorted(set(pa) - set(ca)):
        out.append(("scan.diff", "info", key, f"{pa[key]['service']} no longer found", {"change": "ai-gone"}))
    for key in sorted(set(pa) & set(ca)):
        a, b = pa[key], ca[key]
        name = b["service"]
        if a["auth"] == "required" and b["auth"] == "none":
            out.append(("scan.diff", "high", key, f"{name} stopped asking for authentication",
                        {"change": "auth-lost"}))
        if a["auth"] == "none" and b["auth"] == "required":
            out.append(("scan.diff", "info", key, f"{name} requires authentication again",
                        {"change": "auth-back"}))
        for code in sorted(set(b["findings"]) - set(a["findings"])):
            f = b["findings"][code]
            out.append(("ai.exposure", f["severity"], key, f["summary"], {"service": name, "finding": code}))
        for code in sorted(set(a["findings"]) - set(b["findings"])):
            out.append(("scan.diff", "info", key, f"resolved: {a['findings'][code]['summary']}",
                        {"change": "finding-resolved", "finding": code}))
        if "model_digests" in a and a["model_digests"] != b.get("model_digests") and b.get("model_digests"):
            before, after = a["model_digests"], b["model_digests"]
            changed = sorted(name for name in after if name in before and before[name] != after[name])
            if changed:
                out.append(("scan.diff", "medium", key, f"{name} model digest changed",
                            {"change": "model-digest-changed", "raw_models": "\n".join(changed)[:4096]}))
        if "mcp_tools" in a and a["mcp_tools"] != b.get("mcp_tools") and b.get("mcp_tools"):
            names = sorted(set(b["mcp_tools"]) - set(a["mcp_tools"]))
            out.append(("scan.diff", "medium", key, f"{name} MCP tool list changed",
                        {"change": "mcp-tools-changed", "raw_tools": "\n".join(names)[:4096],
                         "tools": len(b["mcp_tools"])}))
        added = sorted(set(b["models"]) - set(a["models"]))
        removed = sorted(set(a["models"]) - set(b["models"]))
        if added:
            out.append(("scan.diff", "low", key, f"{name} serves {len(added)} new model(s)",
                        {"change": "models-added", "raw_models": "\n".join(added)[:4096]}))
        if removed:
            out.append(("scan.diff", "info", key, f"{name} dropped {len(removed)} model(s)",
                        {"change": "models-removed", "raw_models": "\n".join(removed)[:4096]}))
        if a["version"] != b["version"]:
            out.append(("scan.diff", "info", key, f"{name} version changed",
                        {"change": "ai-version", "raw_before": a["version"], "raw_after": b["version"]}))
    return out


def inventory(cur: dict, baseline: bool) -> list[tuple]:
    """One scan.host event per host on every run: the hub keeps the current
    inventory from these. Banners are remote text, so they go in raw_services,
    one line per port: port, service, product, version, separated by tabs.
    Native fingerprint evidence goes in raw_native as capped JSON."""
    out = []
    label = "baseline: " if baseline else ""
    native = cur.get("native", {})
    for ip, h in sorted(cur["hosts"].items()):
        lines = []
        for port in sorted(h["ports"], key=int):
            p = h["ports"][port]
            ai = cur["ai"].get(f"{ip}:{port}")
            product, version = (ai["service"], ai["version"]) if ai else (p["product"], p["version"])
            clean = [str(x).replace("\t", " ").replace("\n", " ")[:120] for x in (port, p["service"], product, version)]
            lines.append("\t".join(clean))
        ai_ports = sorted(int(k.rsplit(":", 1)[1]) for k in cur["ai"] if k.rsplit(":", 1)[0] == ip)
        data = {"mac": h["mac"], "vendor": h["vendor"], "ports": sorted(int(p) for p in h["ports"]),
                "ai_ports": ai_ports, "raw_services": "\n".join(lines)[:4000]}
        if ip in native:
            data["raw_native"] = json.dumps(native[ip], sort_keys=True)[:4000]
        out.append(("scan.host", "info", ip, f"{label}host up with {len(h['ports'])} open TCP ports", data))
    return out


def _ai_new(key: str, s: dict, baseline: bool) -> list[tuple]:
    label = "baseline: " if baseline else ""
    data = {"service": s["service"], "auth": s["auth"], "raw_version": s["version"][:4096],
            "model_count": len(s["models"]), "raw_models": "\n".join(s["models"])[:4096]}
    out = [("ai.exposure", "info", key,
            f"{label}{s['service']} found, auth {s['auth']}, {len(s['models'])} model(s)", data)]
    for code, f in sorted(s["findings"].items()):
        out.append(("ai.exposure", f["severity"], key, f["summary"], {"service": s["service"], "finding": code}))
    return out
