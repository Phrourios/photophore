"""The four pair features: what turns on when two or three tools meet.

A pair feature is active only on evidence: the file it needs exists and the
run that writes it succeeded. Configuration alone never turns a feature on.
This module is pure: give it the two integration status documents and their
latest run rows, and it returns the four entries the page shows.
"""

ACTIVE, READY, MISSING = "active", "ready", "missing"


def _ok(run: dict | None) -> bool:
    return bool(run) and run.get("status") == "ok"


def _summary(run: dict | None) -> dict:
    return (run or {}).get("summary") or {}


PATH_LEVELS = ("called-from-", "imported-from-")


def _code_evidence(run_summary: dict) -> tuple[int, int, int]:
    """(findings checked against code, findings with a code path, findings not checked).

    'not-covered' is not a clean result: the reach document does not cover the
    ecosystem of the package, so nobody looked.
    """
    counts = run_summary.get("counts") or {}
    levels = counts.get("code_evidence")
    if not isinstance(levels, dict):
        return 0, 0, 0
    checked = paths = unchecked = 0
    for level, n in levels.items():
        level, n = str(level or "").lower(), int(n or 0)
        if level == "not-covered":
            unchecked += n
        elif level:
            checked += n
            paths += n if level.startswith(PATH_LEVELS) else 0
    return checked, paths, unchecked


def _not_checked(run_summary: dict, unchecked: int) -> str:
    source = run_summary.get("reach_source") or {}
    text = (f"{unchecked} {'advisory was' if unchecked == 1 else 'advisories were'} not checked against code: "
            "the reach document does not cover their language.")
    left_out = int(source.get("not_used") or 0)
    if left_out:
        text += f" It is from {source.get('repo') or 'one repository'}; {left_out} other documents were not read."
    return text


def _entry(id, pair, feature, state, number, unit, next_step=""):
    return {"id": id, "pair": pair, "feature": feature, "state": state,
            "number": int(number or 0), "unit": unit, "next_step": next_step}


def evaluate(repograph_status: dict, exploitgraph_status: dict,
             repograph_run: dict | None, exploitgraph_run: dict | None) -> list[dict]:
    repograph_status = repograph_status or {}
    exploitgraph_status = exploitgraph_status or {}
    rg_sum = _summary(repograph_run)
    eg_sum = _summary(exploitgraph_run)

    # Photophore + Repograph: something was compared. An export alone is not
    # drift: a hub showed "active" for a week with no list to compare against.
    exported = _ok(repograph_run) and repograph_status.get("export_present") is True
    listed = int((rg_sum.get("observations") or {}).get("targets", 0) or 0)
    ports_compared = "undeclared_total" in rg_sum
    if exported and (listed or ports_compared):
        pr_state, pr_next = ACTIVE, ""
    elif exported:
        pr_state = READY
        pr_next = ("Send a host list to this hub: run deploy/code-node/code-node-sync.sh on the machine "
                   "that has the Repograph ping map.")
    elif not repograph_status.get("available"):
        pr_state = MISSING
        pr_next = "Install PhrourRepograph and set PHOTOPHORE_REPOGRAPH_STORE_DIR to its store folder."
    else:
        pr_state = READY
        pr_next = "Run the Repograph sync. It writes observed-inventory.json."
    pr = _entry("photophore+repograph", "Photophore + Repograph",
                "Observed inventory and asset drift", pr_state, listed,
                "listed hosts compared", pr_next)

    # Photophore + ExploitGraph: observed versions match advisories.
    matched = len(eg_sum.get("matches") or [])
    recorded = _ok(exploitgraph_run) and exploitgraph_status.get("record_present") is True
    if recorded:
        pe_state, pe_next = ACTIVE, ""
    elif not exploitgraph_status.get("available"):
        pe_state = MISSING
        pe_next = "Install ExploitGraph or set PHOTOPHORE_EXPLOITGRAPH_COMMAND."
    elif not exploitgraph_status.get("osv_present"):
        pe_state = MISSING
        pe_next = "Update the OSV snapshot, or set PHOTOPHORE_EXPLOITGRAPH_OSV_PATH."
    else:
        pe_state = READY
        pe_next = "Run the ExploitGraph sync. It writes assess.json and the SEF record."
    pe = _entry("photophore+exploitgraph", "Photophore + ExploitGraph",
                "Network advisory matching", pe_state, matched,
                "advisories matched", pe_next)

    # Repograph + ExploitGraph: the reach document adds code evidence.
    code_evidence, code_paths, unchecked = _code_evidence(eg_sum)
    reach_read = _ok(exploitgraph_run) and eg_sum.get("reach") is True
    if reach_read and code_evidence > 0 and exploitgraph_status.get("record_present") is True:
        re_state = ACTIVE
        re_next = (f"{code_paths} of {code_evidence} have a code path from an endpoint."
                   if code_paths else f"Repograph checked {code_evidence} and found no code path from an endpoint.")
        if unchecked:
            re_next += " " + _not_checked(eg_sum, unchecked)
    elif not exploitgraph_status.get("available"):
        re_state = MISSING
        re_next = "Install ExploitGraph or set PHOTOPHORE_EXPLOITGRAPH_COMMAND."
    elif not exploitgraph_status.get("reach_present"):
        re_state = MISSING
        re_next = ("Set PHOTOPHORE_EXPLOITGRAPH_REACH_PATH to the file from "
                   "phrour-repograph reach --json.")
    elif not reach_read:
        re_state = READY
        re_next = "Run the ExploitGraph sync with the reach file in place."
    elif unchecked:
        re_state, re_next = READY, _not_checked(eg_sum, unchecked)
    else:
        re_state = READY
        re_next = "ExploitGraph read the reach file but returned no code evidence levels."
    re = _entry("repograph+exploitgraph", "Repograph + ExploitGraph",
                "Code evidence on advisories", re_state, code_evidence,
                "advisories checked against code", re_next)

    # All three: one event carries the network classification, the code
    # evidence level and the SEF record hash.
    chain = int(exploitgraph_status.get("evidence_chain", 0) or 0)
    record_sha = exploitgraph_status.get("record_sha256") or eg_sum.get("record_sha256") or ""
    if chain > 0 and record_sha and exploitgraph_status.get("record_present") is True:
        all_state, all_next = ACTIVE, ""
    else:
        all_state = READY
        all_next = next((e["next_step"] for e in (pr, pe, re) if e["state"] != ACTIVE), "")
        if not all_next:
            all_next = ("Run the chain again with a new match so one event carries the classification, "
                        "the code evidence and the record hash.")
        if not (repograph_status.get("available") and exploitgraph_status.get("available")):
            all_state = MISSING
    allp = _entry("all-three", "Photophore + Repograph + ExploitGraph",
                  "Evidence chain", all_state, chain,
                  "events with the full evidence chain", all_next)

    return [pr, pe, re, allp]
