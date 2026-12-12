"""UFW status without a shell. Read only, and only as root."""
import os
import re
import subprocess

STATUS_RE = re.compile(r"^Status:\s*(\w+)", re.IGNORECASE)
# "11434/tcp    ALLOW    Anywhere" or "11434    ALLOW IN    192.168.1.0/24"
RULE_RE = re.compile(r"^(\d+(?::\d+)?(?:,\d+)*)(?:/(tcp|udp))?(?:\s+\(v6\))?\s+ALLOW(?:\s+IN)?\s+(.+)$",
                    re.IGNORECASE)


def parse(text: str) -> dict:
    """Return {"active": bool, "allows": [{"ports", "protocol", "source"}]}."""
    active = False
    allows = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = STATUS_RE.match(line)
        if match:
            active = match.group(1).lower() == "active"
            continue
        if not active or line.lower().startswith(("to ", "from ", "--")):
            continue
        rule = RULE_RE.match(line)
        if rule:
            source = rule.group(3).strip()
            # Drop the trailing "(v6)" marker for a stable source value.
            source = re.sub(r"\s*\(v6\)$", "", source).strip()
            allows.append({
                "ports": rule.group(1),
                "protocol": (rule.group(2) or "any").lower(),
                "source": source[:80],
            })
    return {"active": active, "allows": allows}


def _ports_in(spec: str) -> list[int]:
    out = []
    for part in spec.split(","):
        if ":" in part:
            low, high = part.split(":", 1)
            if low.isdigit() and high.isdigit():
                out.extend(range(int(low), int(high) + 1))
        elif part.isdigit():
            out.append(int(part))
    return out


def status(ai_ports, runner=None, euid: int | None = None, timeout: float = 10.0) -> dict:
    """{"state": "...", "allows": [...], "ai_allows": [...]}.

    state is one of active, inactive, skipped (not root), unavailable.
    """
    runner = runner or subprocess.run
    euid = os.geteuid() if euid is None else euid
    if euid != 0:
        return {"state": "skipped", "reason": "not root", "allows": [], "ai_allows": []}
    try:
        result = runner(
            ["ufw", "status"],
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"state": "unavailable", "reason": str(exc)[:120], "allows": [], "ai_allows": []}
    if result.returncode != 0:
        return {"state": "unavailable", "reason": (result.stderr or "exit " + str(result.returncode))[:120],
                "allows": [], "ai_allows": []}
    parsed = parse(result.stdout or "")
    ai = set(ai_ports)
    ai_allows = [rule for rule in parsed["allows"] if ai.intersection(_ports_in(rule["ports"]))]
    return {
        "state": "active" if parsed["active"] else "inactive",
        "allows": parsed["allows"],
        "ai_allows": ai_allows,
    }
