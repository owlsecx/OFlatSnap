from __future__ import annotations

from typing import Any, Callable, Dict, List

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": str(f.get("source") or ""),
            "line": 0, "target": str(f.get("target") or ""), "evidence": str(f.get("evidence") or ""),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("remediation") or ""),
            "refs": " / ".join(x for x in (f.get("cwe"), f.get("attack")) if x and x != "-")}


def _groups(rep: Dict[str, Any]) -> List[List[Dict[str, Any]]]:
    return [rep["system"]] + [t["findings"] for t in rep["targets"]]


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for group in _groups(rep) for f in group if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants; run_audit() scores it afterwards."""
    wanted = lambda group: [f for f in group if f["severity"] == "pass" or keep(_plain(f))]
    return dict(rep, system=wanted(rep["system"]),
                targets=[dict(t, findings=wanted(t["findings"])) for t in rep["targets"]])


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": "", "score": rep["score"], "grade": rep["grade"],
            "targets": [[t["kind"], t["id"], f"{t['grade']} ({t['score']})"] for t in rep["targets"]], "notes": []}
