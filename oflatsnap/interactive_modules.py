from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .audit_orchestration import nothing_found
from .recognise import why_unknown
from .accepted import load_accepted
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from .identity_constants import __author__, __edition__, __license__, __website__
from .audit_orchestration import run_audit
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import DEMO_EXPECTED, _secret_leak_check, run_demo
from .hardened_templates import GLOBAL_TEMPLATE, render_hardening
from .rendering import RENDERERS, _EXT, render_console
from .rule_catalogue import RULES
from .rule_catalogue_views import explain_text
from .save_helpers import offer_save
from .severity_model import SEVERITIES, _SEV_COLOR, _SEV_PENALTY
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def offer_export(report: Dict[str, Any]) -> None:
    """Format picker → 4-option save chooser."""
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    fmts = [("1", "txt", "TXT"), ("2", "md", "Markdown"), ("3", "json", "JSON"),
            ("4", "csv", "CSV"), ("5", "sarif", "SARIF 2.1.0"), ("6", "html", "HTML"), ("7", "harden", "Hardening plan (.sh)")]
    for k, _f, lbl in fmts:
        print(f"  {color('[' + k + ']', C.GREEN)}  {lbl}")
    ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    sel = next((f for k, f, _l in fmts if k == ch), "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    if sel == "harden":
        offer_save(render_hardening(report), f"oflatsnap-harden-{ts}.sh", ask_first=False)
        return
    offer_save(RENDERERS[sel](report), f"oflatsnap-{ts}.{_EXT[sel]}", ask_first=False)

def _audit_and_show(opts: Dict[str, Any], label: str) -> None:
    accepted = []
    if CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    for key in ("snap_list", "snap_connections"):
        why = why_unknown(Path(opts[key]).expanduser()) if opts.get(key) else ""
        if why:
            err(f"Not graded: {opts[key]}: {why}")
            return
    rep = spinner_run(lambda: run_audit(opts, accepted), label)
    if nothing_found(rep):
        warn("Nothing to audit: no Flatpak or Snap application, setting or export found.")
        return
    _LAST["report"] = rep
    render_console(rep, verbose=True)
    offer_export(rep)

def module_full() -> None:
    print_header("Full Audit — Flatpak + Snap (this system)")
    info("Read-only: parses metadata, overrides, repo config, snap.yaml and state.json.")
    _audit_and_show({"flatpak": True, "snap": True}, "auditing")

def module_flatpak() -> None:
    print_header("Flatpak Audit")
    root = ask("Root (alternate image mount point)", CONFIG["flatpak_root"])
    home = ask("Home directory for user installation", CONFIG["home_dir"])
    _audit_and_show({"flatpak": True, "snap": False, "flatpak_root": root, "home": home},
                    "auditing flatpak")

def module_snap() -> None:
    print_header("Snap Audit")
    hint("Leave exports empty to read snapd state / snap.yaml directly.")
    sl = ask("`snap list` export file", "")
    sc = ask("`snap connections` export file", "")
    sd = ask("snapd directory", CONFIG["snapd_dir"])
    opts: Dict[str, Any] = {"flatpak": False, "snap": True, "snapd_dir": sd}
    if sl:
        opts["snap_list"] = sl
    if sc:
        opts["snap_connections"] = sc
    _audit_and_show(opts, "auditing snap")

def module_exports() -> None:
    print_header("Audit Text Exports Directory")
    hint("Directory may contain: metadata / *.metadata, overrides/, repo config,")
    hint("snap-list.txt, snap-connections.txt, *.snap.yaml, state.json")
    d = ask("Export directory", str(Path.cwd()))
    if not Path(d).expanduser().is_dir():
        err("Not a directory."); return
    _audit_and_show({"flatpak": True, "snap": True, "export_dir": d,
                     "flatpak_root": "/nonexistent-oflatsnap", "snapd_dir": "/nonexistent-oflatsnap",
                     "snap_mount_dir": "/nonexistent-oflatsnap"}, "auditing exports")

def module_harden() -> None:
    print_header("Hardened Override Templates")
    rep = _LAST.get("report")
    print(f"  {color('[1]', C.GREEN)}  Plan from last audit" + ("" if rep else color("  (none yet)", C.DIM)))
    print(f"  {color('[2]', C.GREEN)}  Deny-by-default global Flatpak override")
    ch = input(color("  [»] Choose [1]: ", C.CYAN)).strip() or "1"
    if ch == "2":
        print(color(GLOBAL_TEMPLATE, C.WHITE))
        offer_save(GLOBAL_TEMPLATE, "global")
        return
    if not rep:
        warn("Run an audit first."); return
    plan = render_hardening(rep)
    print(color(plan, C.WHITE))
    offer_save(plan, "oflatsnap-harden.sh")

def module_rules() -> None:
    print_header(f"Rule Catalogue ({len(RULES)} rules)")
    fam = ask("Filter by family prefix (flatpak / snap / blank)", "")
    rows = [[rid, color(r["severity"], _SEV_COLOR[r["severity"]]), r["cwe"], r["attack"], r["title"]]
            for rid, r in sorted(RULES.items()) if not fam or r["family"].startswith(fam)]
    table(["ID", "Severity", "CWE", "ATT&CK", "Title"], rows, max_col=60)

def module_explain() -> None:
    print_header("Explain Rule")
    rid = ask("Rule id (e.g. FP-040, SN-026) or keyword", "")
    txt = explain_text(rid) if rid else None
    if not txt:
        err("Unknown rule."); return
    print()
    for ln in txt.splitlines():
        print("  " + ln)

def module_demo() -> None:
    print_header("Demo / Self-test")
    rep, missed = spinner_run(lambda: run_demo(), "demo")
    _LAST["report"] = rep
    render_console(rep, verbose=False)
    print()
    if missed:
        err(f"Missed expected detections: {', '.join(missed)}")
    else:
        ok(f"All {len(DEMO_EXPECTED)} expected detections found.")
    if _secret_leak_check(rep):
        ok("Secrets masked in report output.")
    else:
        err("Secret leaked into report output!")
    offer_export(rep)

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OFlatSnap; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oflatsnap-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(keys, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k:<16} = {color(str(CONFIG.get(k)), C.CYAN)}")
        print(f"  {color('[R]', C.ORANGE)}  Restore defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = input(color("  [»] Edit #: ", C.CYAN)).strip().upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        raw = ask(f"New value for {k}", str(cur) if not isinstance(cur, list) else ",".join(cur))
        try:
            if isinstance(cur, bool):
                val: Any = raw.lower() in ("1", "true", "yes", "y", "on")
            elif isinstance(cur, int):
                val = int(raw)
            elif isinstance(cur, list):
                val = [x.strip() for x in raw.split(",") if x.strip()]
            else:
                val = raw
        except ValueError:
            err("Invalid value."); continue
        if k in ("min_severity", "fail_on") and val not in SEVERITIES + ["none"]:
            err(f"Must be one of {SEVERITIES + ['none']}"); continue
        CONFIG[k] = val
        if save_config(CONFIG):
            ok(f"Saved → {_CONFIG_FILE}")

def module_about() -> None:
    print_header("About OFlatSnap")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for sev in ("critical", "high", "medium", "low"):
        print(f"  │ {sev:<9} {color('■' * (_SEV_PENALTY[sev] // 2), _SEV_COLOR[sev])} -{_SEV_PENALTY[sev]}")
    print()
    hint("Repeated rules on the same app count with halving weight.")
    hint("Any critical caps a grade at E; ≥3 highs cap it at D.")
    hint("Overall = 0.6×average + 0.4×worst app, minus system/remote penalties.")
    hint("OFlatSnap never modifies Flatpak or Snap state; templates are suggestions.")
