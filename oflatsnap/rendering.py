from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
from typing import Any, Dict, List
import csv
import hashlib
import io
import json
import re

from .identity_constants import __author__, __edition__, __license__, __version__, __website__
from .colour_design_system import C, color
from .rule_catalogue import RULES
from .scoring import all_findings
from .severity_model import SEVERITIES, _SARIF_LEVEL, _SARIF_SCORE, _SEV_COLOR, _SEV_RANK, sev_label
from .ui_primitives import print_header, section, table

# ═══════════════════════════════════════════════════════════════
# REPORT RENDERERS
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

def _grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def render_console(report: Dict[str, Any], verbose: bool = True) -> None:
    print_header(f"OFlatSnap Report — {report['generated']}")
    g = report["grade"]
    print()
    print(f"  Overall score : {color(str(report['score']) + '/100', _grade_color(g))}   "
          f"Grade: {color(g, _grade_color(g))}   Risk: {color(report['risk'], _grade_color(g))}")
    c = report["counts"]
    print(f"  Findings      : " + "  ".join(
        color(f"{s}={c.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES if s != "pass"))
    print(f"  Targets       : {len(report['targets'])}    Fingerprint: {report['fingerprint']}")
    if report["targets"]:
        section("Per-app risk")
        rows = []
        for t in report["targets"]:
            worst = max((f["severity"] for f in t["findings"]), key=lambda s: _SEV_RANK.get(s, 0),
                        default="pass")
            rows.append([t["kind"], t["id"], t["scope"], str(t["score"]),
                         color(t["grade"], _grade_color(t["grade"])), str(len(t["findings"])),
                         color(worst, _SEV_COLOR.get(worst, C.WHITE))])
        table(["Kind", "App", "Scope", "Score", "Grade", "#", "Worst"], rows)
    if report["system"]:
        section("System / remotes / overrides")
        for f in report["system"]:
            _print_finding(f, verbose)
    for t in report["targets"]:
        if not t["findings"]:
            continue
        section(f"{t['kind']}: {t['id']}  [{t['scope']}]  score {t['score']} ({t['grade']})")
        for f in sorted(t["findings"], key=lambda x: -_SEV_RANK.get(x["severity"], 0)):
            _print_finding(f, verbose)
    print(accepted_text(report), end="")

def _print_finding(f: Dict[str, str], verbose: bool) -> None:
    print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
    print(f"  │     {color('evidence:', C.DIM)} {f['evidence']}")
    if f.get("detail"):
        print(f"  │     {color('detail  :', C.DIM)} {f['detail']}")
    if verbose:
        print(f"  │     {color('fix     :', C.DIM)} {color(f['remediation'], C.GREEN)}")
        print(f"  │     {color(f['cwe'] + ' · ATT&CK ' + f['attack'], C.DIM)}"
              + (color('  · ' + f['source'], C.DIM) if f.get('source') else ""))

def render_txt(report: Dict[str, Any]) -> str:
    out: List[str] = []
    bar = "=" * 72
    out.append(bar)
    out.append(f"OFlatSnap {__edition__} — Flatpak & Snap Sandbox Audit")
    out.append(f"Author: {__author__}  |  {__website__}  |  License: {__license__}")
    out.append(bar)
    out.append(f"Generated   : {report['generated']}")
    out.append(f"Host        : {report.get('host', '')}")
    out.append(f"Score/Grade : {report['score']}/100  {report['grade']}  ({report['risk']})")
    out.append("Counts      : " + ", ".join(f"{k}={v}" for k, v in report["counts"].items() if k != "pass"))
    out.append(f"Fingerprint : {report['fingerprint']}")
    out.append("")
    out.append("PER-APP RISK")
    out.append("-" * 72)
    for t in report["targets"]:
        out.append(f"  {t['score']:>3}  {t['grade']:<2}  {t['kind']:<7} {t['scope']:<8} {t['id']}")
    for title, flist in [("SYSTEM FINDINGS", report["system"])] + [
            (f"{t['kind'].upper()}: {t['id']} [{t['scope']}] score {t['score']} ({t['grade']})",
             t["findings"]) for t in report["targets"]]:
        if not flist:
            continue
        out.append("")
        out.append(title)
        out.append("-" * 72)
        for f in flist:
            out.append(f"  [{f['severity'].upper()}] {f['rule']} {f['title']}")
            out.append(f"      evidence : {f['evidence']}")
            if f.get("detail"):
                out.append(f"      detail   : {f['detail']}")
            out.append(f"      fix      : {f['remediation']}")
            out.append(f"      refs     : {f['cwe']} | MITRE ATT&CK {f['attack']}")
            if f.get("source"):
                out.append(f"      source   : {f['source']}")
    out.append("")
    return "\n".join(out) + accepted_text(report)

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def render_md(report: Dict[str, Any]) -> str:
    out: List[str] = []
    out.append("# OFlatSnap — Flatpak & Snap Sandbox Audit")
    out.append("")
    out.append(f"*{__edition__} · {__author__} · {__website__}*")
    out.append("")
    out.append(f"- **Generated:** {report['generated']}")
    out.append(f"- **Overall score:** {report['score']}/100 — **Grade {report['grade']}** ({report['risk']})")
    out.append("- **Findings:** " + ", ".join(f"{k}: {v}" for k, v in report["counts"].items() if k != "pass"))
    out.append(f"- **Fingerprint:** `{report['fingerprint']}`")
    out.append("")
    out.append("## Per-app risk")
    out.append("")
    out.append("| Kind | App | Scope | Score | Grade | Findings |")
    out.append("|---|---|---|---:|:---:|---:|")
    for t in report["targets"]:
        out.append(f"| {t['kind']} | `{_md_escape(t['id'])}` | {t['scope']} | {t['score']} | "
                   f"{t['grade']} | {len(t['findings'])} |")
    groups = [("System, remotes & overrides", report["system"])]
    groups += [(f"{t['kind']}: `{t['id']}` ({t['grade']}, {t['score']})", t["findings"])
               for t in report["targets"]]
    for title, flist in groups:
        if not flist:
            continue
        out.append("")
        out.append(f"## {title}")
        out.append("")
        out.append("| Severity | Rule | Title | Evidence | CWE | ATT&CK | Remediation |")
        out.append("|---|---|---|---|---|---|---|")
        for f in flist:
            out.append(f"| {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | "
                       f"`{_md_escape(f['evidence'])}` | {f['cwe']} | {f['attack']} | "
                       f"{_md_escape(f['remediation'])} |")
    out.append("")
    return "\n".join(out) + accepted_text(report, "md")

def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str, ensure_ascii=False)

def render_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "target", "scope", "app_score", "app_grade", "severity", "rule",
                "title", "evidence", "detail", "cwe", "attack", "remediation", "source"])
    for f in report["system"]:
        w.writerow(["system", f["target"], "", "", "", f["severity"], f["rule"], f["title"],
                    f["evidence"], f.get("detail", ""), f["cwe"], f["attack"],
                    f["remediation"], f.get("source", "")])
    for t in report["targets"]:
        for f in t["findings"]:
            w.writerow([t["kind"], t["id"], t["scope"], t["score"], t["grade"], f["severity"],
                        f["rule"], f["title"], f["evidence"], f.get("detail", ""), f["cwe"],
                        f["attack"], f["remediation"], f.get("source", "")])
    return buf.getvalue()

def render_sarif(report: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in all_findings(report)})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["remediation"], "markdown": f"**Remediation:** {r['remediation']}"},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": ["security", r["family"], r["cwe"], "ATT&CK:" + r["attack"]],
                           "security-severity": _SARIF_SCORE[r["severity"]],
                           "cwe": r["cwe"], "mitre-attack": r["attack"]},
        })
    results = []
    for f in all_findings(report):
        loc = f.get("source") or f["target"]
        uri = loc if loc.startswith("/") else loc.replace(" ", "_")
        results.append({
            "ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['title']} — {f['target']}: {f['evidence']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {"oflatsnap/v1": hashlib.sha1(
                f"{f['rule']}|{f['target']}|{f['evidence']}".encode()).hexdigest()},
            "properties": {"target": f["target"], "severity": f["severity"]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OFlatSnap", "version": __version__,
                                "informationUri": f"https://{__website__}",
                                "rules": rules}},
            "results": results,
            "properties": {"score": report["score"], "grade": report["grade"]},
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)

RENDERERS = {"txt": render_txt, "md": render_md, "json": render_json,
             "csv": render_csv, "sarif": render_sarif,
    "html": report_to_html,
}
_EXT = {"txt": "txt", "md": "md", "json": "json", "csv": "csv", "sarif": "sarif", "html": "html"}
