from __future__ import annotations

from typing import List, Optional
import textwrap

from .rule_catalogue import RULES, _ATTACK_NAMES, _CWE_NAMES

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE VIEWS
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

def list_rules_text(family: str = "") -> str:
    out: List[str] = [f"{'ID':<8} {'SEVERITY':<9} {'CWE':<9} {'ATT&CK':<10} TITLE"]
    for rid in sorted(RULES):
        r = RULES[rid]
        if family and not r["family"].startswith(family):
            continue
        out.append(f"{rid:<8} {r['severity']:<9} {r['cwe']:<9} {r['attack']:<10} {r['title']}")
    out.append("")
    out.append(f"{len(out) - 2} rules")
    return "\n".join(out)

def explain_text(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper())
    if not r:
        cands = [k for k in RULES if rid.upper() in k or rid.lower() in RULES[k]["title"].lower()]
        if len(cands) == 1:
            r = RULES[cands[0]]
        else:
            return None
    cwe_name = _CWE_NAMES.get(r["cwe"], "")
    att_name = _ATTACK_NAMES.get(r["attack"], "")
    lines = [
        f"{r['id']} — {r['title']}",
        f"Severity    : {r['severity']}",
        f"Family      : {r['family']}",
        f"CWE         : {r['cwe']} {cwe_name}",
        f"MITRE ATT&CK: {r['attack']} {att_name}",
        "",
        "Why it matters:",
    ]
    lines += ["  " + ln for ln in textwrap.wrap(r["description"], 76)]
    lines += ["", "Remediation:"]
    lines += ["  " + ln for ln in textwrap.wrap(r["remediation"], 76)]
    return "\n".join(lines)
