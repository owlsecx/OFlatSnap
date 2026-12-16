from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
import hashlib

from .config import CONFIG
from .severity_model import SEVERITIES, _SEV_PENALTY, sev_at_least

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


_GRADES: List[Tuple[int, str]] = [(97, "A+"), (90, "A"), (80, "B"), (70, "C"),
                                  (60, "D"), (45, "E"), (0, "F")]

def grade_for(score: int, findings: List[Dict[str, str]]) -> str:
    sevs = [f["severity"] for f in findings]
    g = "F"
    for th, letter in _GRADES:
        if score >= th:
            g = letter
            break
    order = [x[1] for x in _GRADES]
    if "critical" in sevs and order.index(g) < order.index("E"):
        g = "E"
    if sevs.count("high") >= 3 and order.index(g) < order.index("D"):
        g = "D"
    if g == "A+" and any(s in ("high", "medium") for s in sevs):
        g = "A"
    return g

def score_findings(findings: List[Dict[str, str]]) -> int:
    """100 minus penalties with diminishing returns per repeated rule."""
    pen = 0.0
    seen: Dict[str, int] = {}
    for f in sorted(findings, key=lambda x: -_SEV_PENALTY.get(x["severity"], 0)):
        n = seen.get(f["rule"], 0)
        seen[f["rule"]] = n + 1
        pen += _SEV_PENALTY.get(f["severity"], 0) * (0.5 ** n)
    return max(0, int(round(100 - pen)))

def risk_level(score: int) -> str:
    if score < 45:
        return "CRITICAL"
    if score < 60:
        return "HIGH"
    if score < 80:
        return "MEDIUM"
    if score < 95:
        return "LOW"
    return "MINIMAL"

def finalize(report: Dict[str, Any]) -> Dict[str, Any]:
    """Filter, score every target and compute the overall posture."""
    ignore = set(CONFIG.get("ignore_rules") or [])
    minsev = CONFIG.get("min_severity", "info")
    for t in report["targets"]:
        t["findings"] = dedupe([f for f in t["findings"] if f["rule"] not in ignore])
        t["score"] = score_findings(t["findings"])
        t["grade"] = grade_for(t["score"], t["findings"])
        t["risk"] = risk_level(t["score"])
        t["findings"] = [f for f in t["findings"] if sev_at_least(f["severity"], minsev)
                         or f["severity"] == "pass"]
        t.pop("_eff", None)
    report["system"] = dedupe([f for f in report["system"] if f["rule"] not in ignore
                               and sev_at_least(f["severity"], minsev)])
    scores = [t["score"] for t in report["targets"]]
    if scores:
        avg = sum(scores) / len(scores)
        worst = min(scores)
        base = 0.6 * avg + 0.4 * worst
    else:
        base = 100.0
    sys_pen = score_findings(report["system"])
    overall = int(round(max(0.0, base - (100 - sys_pen) * 0.6)))
    allf = all_findings(report)
    report["score"] = overall
    report["grade"] = grade_for(overall, allf)
    report["risk"] = risk_level(overall)
    counts = {s: 0 for s in SEVERITIES}
    for f in allf:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    report["counts"] = counts
    report["targets"].sort(key=lambda t: (t["score"], t["id"]))
    return report

def dedupe(findings: List[Dict[str, str]]) -> List[Dict[str, str]]:
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Dict[str, str]] = []
    for f in findings:
        k = (f["rule"], f["target"], f["evidence"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def all_findings(report: Dict[str, Any]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = list(report.get("system", []))
    for t in report.get("targets", []):
        out.extend(t["findings"])
    return out

def fingerprint(report: Dict[str, Any]) -> str:
    keys = sorted(f"{f['rule']}|{f['target']}|{f['evidence']}" for f in all_findings(report))
    return hashlib.sha256("\n".join(keys).encode()).hexdigest()[:16]
