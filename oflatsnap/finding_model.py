from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Tuple
import re

from .config import CONFIG
from .rule_catalogue import RULES
from .secret_masking import mask_text

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


def finding(rule_id: str, target: str, evidence: str, source: str = "",
            severity: Optional[str] = None, detail: str = "") -> Dict[str, str]:
    """Build a finding from a catalogue rule. Evidence is secret-masked."""
    r = RULES[rule_id]
    return {
        "rule": rule_id,
        "severity": severity or r["severity"],
        "family": r["family"],
        "title": r["title"],
        "target": target,
        "evidence": mask_text(evidence),
        "source": source,
        "detail": mask_text(detail),
        "cwe": r["cwe"],
        "attack": r["attack"],
        "remediation": r["remediation"].replace("<app>", target).replace("<snap>", target),
    }

def _ver_tuple(v: str) -> Tuple[int, ...]:
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts) if parts else (0,)

def _file_mode_issue(path: Path) -> bool:
    """True when file is group- or world-writable."""
    try:
        return bool(path.stat().st_mode & 0o022)
    except OSError:
        return False

def read_text(path: Path, errors_out: Optional[List[str]] = None) -> Optional[str]:
    """Read a text file safely (size-capped, never follows into devices)."""
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > int(CONFIG.get("max_file_bytes", 4194304)):
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        if errors_out is not None:
            errors_out.append(str(path))
        return None
    except OSError:
        return None
