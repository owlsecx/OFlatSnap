from __future__ import annotations

from .accepted import apply_accepted
from pathlib import Path
from typing import Any, Dict, List, Optional
import os
import time

from .identity_constants import __edition__, __version__
from .config import CONFIG
from .finding_model import read_text
from .flatpak_analysis import scan_flatpak
from .scoring import dedupe, finalize, fingerprint
from .snap_analysis import scan_snap
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def nothing_found(report: Dict[str, Any]) -> bool:
    """True if neither an application nor a setting of Flatpak or Snap was there to judge."""
    return not report["targets"] and all(f["rule"] in ("GEN-001", "GEN-002") for f in report["system"])


def run_audit(opts: Dict[str, Any], accepted: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    """Run the requested Flatpak / Snap audits and return a finalized report."""
    t0 = time.time()
    report: Dict[str, Any] = {
        "tool": "OFlatSnap", "version": __version__, "edition": __edition__,
        "generated": stamp(), "host": os.uname().nodename if hasattr(os, "uname") else "",
        "targets": [], "system": [], "inputs": {},
    }
    do_fp = opts.get("flatpak", True)
    do_sn = opts.get("snap", True)
    if do_fp:
        fp = scan_flatpak(opts.get("flatpak_root") or CONFIG["flatpak_root"],
                          opts.get("home") or CONFIG["home_dir"],
                          opts.get("metadata") or [], opts.get("export_dir"))
        report["targets"].extend(fp["targets"])
        report["system"].extend(fp["system"])
        report["inputs"]["flatpak_runtimes"] = fp["runtimes"]
        report["inputs"]["flatpak_remotes"] = fp["remotes"]
    if do_sn:
        lt = read_text(Path(opts["snap_list"]).expanduser()) if opts.get("snap_list") else None
        ct = read_text(Path(opts["snap_connections"]).expanduser()) if opts.get("snap_connections") else None
        st = read_text(Path(opts["snap_state"]).expanduser()) if opts.get("snap_state") else None
        sn = scan_snap(lt, ct, opts.get("snapd_dir") or CONFIG["snapd_dir"],
                       opts.get("snap_mount_dir") or CONFIG["snap_mount_dir"],
                       opts.get("snap_yaml") or [], st, opts.get("export_dir"))
        report["targets"].extend(sn["targets"])
        report["system"].extend(sn["system"])
    report["elapsed"] = round(time.time() - t0, 3)
    if accepted:
        report = apply_accepted(report, accepted)
        report["accepted"] = dedupe(report["accepted"])
    finalize(report)
    report["fingerprint"] = fingerprint(report)
    return report
