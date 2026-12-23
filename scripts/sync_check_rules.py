"""Copy the scanner's AI rules into scripts/check.py, and check.py into web/.

  python scripts/sync_check_rules.py           write both files
  python scripts/sync_check_rules.py --verify  exit 1 when one is out of date

check.py must stay one file that runs on Python 3.9, so it cannot read TOML.
"""
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEEP = ("name", "identify", "version", "models", "auth")


def rendered() -> str:
    checks = tomllib.loads((ROOT / "sensors/scanner/checks/ai.toml").read_text())["check"]
    rules = ",\n".join(json.dumps({k: c[k] for k in KEEP if k in c}) for c in checks)
    block = f'# BEGIN RULES\nRULES = json.loads(r"""[\n{rules}\n]""")\n# END RULES'
    text = (ROOT / "scripts/check.py").read_text()
    out, count = re.subn(r"# BEGIN RULES\n.*?# END RULES", lambda _: block, text, flags=re.S)
    if count != 1:
        raise SystemExit("scripts/check.py has no single RULES block")
    return out


def main() -> int:
    text = rendered()
    targets = [ROOT / "scripts/check.py", ROOT / "web/check.py"]
    if "--verify" in sys.argv[1:]:
        stale = [str(t.relative_to(ROOT)) for t in targets if not t.exists() or t.read_text() != text]
        print("out of date: " + ", ".join(stale) if stale else "current")
        return 1 if stale else 0
    for target in targets:
        target.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
