from __future__ import annotations

from .audit_orchestration import nothing_found
from .recognise import known_only
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import load_accepted
from .colour_design_system import set_no_color
from pathlib import Path
from typing import Any, Dict, List, Optional
import argparse
import sys

from .identity_constants import __edition__, __website__
from .audit_orchestration import run_audit
from .config import CONFIG
from .demo_selftest import DEMO_EXPECTED, _secret_leak_check, run_demo
from .hardened_templates import GLOBAL_TEMPLATE, render_hardening
from .rendering import RENDERERS, render_console, render_txt
from .rule_catalogue_views import explain_text, list_rules_text
from .scoring import all_findings
from .severity_model import SEVERITIES, sev_at_least

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OFlatSnap --all                              audit Flatpak + Snap on this host
  OFlatSnap --flatpak-only --format md -o fp.md
  OFlatSnap --snap-only --snap-list list.txt --snap-connections conn.txt
  OFlatSnap --export-dir ./exports --format sarif -o oflatsnap.sarif
  OFlatSnap --flatpak-root /mnt/image --home /home/alice
  OFlatSnap --all --fail-on high               CI gate (exit 2)
  OFlatSnap --all -o report.html --accept accepted.json
  OFlatSnap --all --baseline old.json          what is new, what was resolved
  OFlatSnap --harden plan.sh                   hardened override plan
  OFlatSnap --global-template                  deny-by-default global override
  OFlatSnap --list-rules | --explain FP-040 | --demo

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 demo missed a detection
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out and out != "-":
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written: {p}", file=sys.stderr)
        except OSError as e:
            print(f"[!] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OFlatSnap",
        description="OFlatSnap — offline, read-only Flatpak & Snap sandbox permission auditor "
                    f"({__edition__}, {__website__})",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"OFlatSnap {__edition__}")
    g = p.add_argument_group("scope")
    g.add_argument("--all", action="store_true", help="audit Flatpak and Snap (default)")
    g.add_argument("--flatpak-only", action="store_true", help="only audit Flatpak")
    g.add_argument("--snap-only", action="store_true", help="only audit Snap")
    f = p.add_argument_group("flatpak inputs")
    f.add_argument("--flatpak-root", metavar="DIR", help="alternate root (mounted image)")
    f.add_argument("--home", metavar="DIR", help="home directory for user installation")
    f.add_argument("--metadata", action="append", metavar="FILE",
                   help="extra metadata / `flatpak info --show-permissions` export (repeatable)")
    f.add_argument("--export-dir", metavar="DIR", help="directory of text exports (both families)")
    s = p.add_argument_group("snap inputs")
    s.add_argument("--snap-list", metavar="FILE", help="`snap list --all` text export")
    s.add_argument("--snap-connections", metavar="FILE", help="`snap connections --all` text export")
    s.add_argument("--snap-state", metavar="FILE", help="snapd state.json copy")
    s.add_argument("--snap-yaml", action="append", metavar="FILE", help="snap.yaml file (repeatable)")
    s.add_argument("--snapd-dir", metavar="DIR", help="snapd state dir (default /var/lib/snapd)")
    s.add_argument("--snap-mount-dir", metavar="DIR", help="snap mount dir (default /snap)")
    s.add_argument("--use-cli", action="store_true",
                   help="query `snap list/connections` if no export given (read-only)")
    o = p.add_argument_group("output")
    o.add_argument("--format", choices=sorted(RENDERERS) + ["console"], default="console")
    o.add_argument("-o", "--output", metavar="FILE",
                   help="write the report to a file; its ending decides the format")
    o.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    o.add_argument("--baseline", metavar="OLD.json",
                   help="audit, then show what is new and what was resolved since a saved report")
    o.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    o.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    o.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["none"],
                   help="exit 2 if any finding is at or above this severity")
    o.add_argument("--ignore-rule", action="append", metavar="ID", help="suppress a rule (repeatable)")
    o.add_argument("--no-mask", action="store_true", help="do not mask secrets (not recommended)")
    o.add_argument("--brief", action="store_true", help="console: omit remediation lines")
    o.add_argument("-q", "--quiet", action="store_true", help="only print score line")
    t = p.add_argument_group("tools")
    t.add_argument("--list-rules", nargs="?", const="", metavar="FAMILY", help="print rule catalogue")
    t.add_argument("--explain", metavar="RULE", help="explain a rule")
    t.add_argument("--demo", action="store_true", help="run self-test on built-in fixtures (exit 3 on miss)")
    t.add_argument("--harden", nargs="?", const="-", metavar="FILE", help="emit hardening plan")
    t.add_argument("--global-template", action="store_true", help="print hardened global override")
    return p

def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_mask:
        CONFIG["mask_secrets"] = False
    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity
    if args.ignore_rule:
        CONFIG["ignore_rules"] = list(CONFIG.get("ignore_rules") or []) + [r.upper() for r in args.ignore_rule]
    if args.use_cli:
        CONFIG["use_cli"] = True
    if args.no_color:
        set_no_color(True)
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    if args.format == "console" and by_name in RENDERERS:
        args.format = by_name
    fmt = "txt" if args.format == "console" else args.format
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.list_rules is not None:
        return _emit(list_rules_text(args.list_rules), None)
    if args.explain:
        txt = explain_text(args.explain)
        if not txt:
            print(f"[!] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, None)
    if args.global_template:
        return _emit(GLOBAL_TEMPLATE, args.output)
    if args.demo:
        rep, missed = run_demo()
        leak_ok = _secret_leak_check(rep)
        if args.format != "console" or args.output:
            _emit(RENDERERS[fmt](rep), args.output)
        elif not args.quiet:
            render_console(rep, verbose=not args.brief)
        print(f"[demo] expected={len(DEMO_EXPECTED)} detected={len(DEMO_EXPECTED) - len(missed)} "
              f"missed={','.join(missed) or 'none'} secrets_masked={leak_ok} "
              f"score={rep['score']} grade={rep['grade']}", file=sys.stderr)
        return 3 if (missed or not leak_ok) else 0
    do_fp = not args.snap_only
    do_sn = not args.flatpak_only
    opts: Dict[str, Any] = {
        "flatpak": do_fp, "snap": do_sn,
        "flatpak_root": args.flatpak_root, "home": args.home,
        "metadata": args.metadata or [], "export_dir": args.export_dir,
        "snap_list": args.snap_list, "snap_connections": args.snap_connections,
        "snap_state": args.snap_state, "snap_yaml": args.snap_yaml or [],
        "snapd_dir": args.snapd_dir, "snap_mount_dir": args.snap_mount_dir,
    }
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List = []
    for key in ("metadata", "snap_yaml"):
        opts[key] = known_only(opts[key], skipped)
    for key in ("snap_list", "snap_connections", "snap_state"):
        opts[key] = (known_only([opts[key]] if opts[key] else [], skipped) or [None])[0]
    for p, why in skipped:
        print(f"[ERROR] not graded: {p} ({why})", file=sys.stderr)
    if args.export_dir and not Path(args.export_dir).expanduser().is_dir():
        print(f"[ERROR] not a directory: {args.export_dir}", file=sys.stderr)
        return 1
    if args.flatpak_root and not Path(args.flatpak_root).expanduser().is_dir():
        print(f"[ERROR] not a directory: {args.flatpak_root}", file=sys.stderr)
        return 1
    rep = run_audit(opts, accepted)
    if nothing_found(rep):
        print("[ERROR] nothing to audit: no Flatpak or Snap application, setting or export found", file=sys.stderr)
        return 1
    rep["min_severity"] = CONFIG.get("min_severity", "info")
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), rep)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 1 if skipped else 0
    if args.harden is not None:
        rc = _emit(render_hardening(rep), args.harden) or rc
    if args.quiet:
        print(f"score={rep['score']} grade={rep['grade']} risk={rep['risk']} "
              f"findings={len(all_findings(rep))}")
    elif args.format == "console":
        if args.output:
            rc = _emit(render_txt(rep), args.output) or rc
        elif args.harden in (None, "") or args.harden != "-":
            render_console(rep, verbose=not args.brief)
    else:
        rc = _emit(RENDERERS[args.format](rep), args.output) or rc
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        if any(sev_at_least(f["severity"], fail_on) for f in all_findings(rep)):
            print(f"[!] fail-on {fail_on}: threshold reached (score {rep['score']}, "
                  f"grade {rep['grade']})", file=sys.stderr)
            return 2
    return rc
