from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*\[(?:Application|Runtime|Context|Instance|Environment|Build|ExtensionOf|Extra\ Data|(?:Session|System)\ Bus\ Policy|Extension\s[^\]]+|core|remote\s[^\]]+|Flatpak\ Repo)\] | ^\s*Name\s+Version\s+Rev | ^\s*Interface\s+Plug\s+Slot | "(?:snaps|data)"\s*: | ^(?:name|confinement|apps|plugs|slots|grade|base)\s*:""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no Flatpak or Snap setting in it"


def known_only(paths, skipped: List[Tuple[str, str]]) -> List[str]:
    """The files that can be graded; the others go to `skipped` with the reason."""
    out = []
    for p in paths or []:
        why = why_unknown(Path(p).expanduser())
        if why:
            skipped.append((str(p), why))
        else:
            out.append(p)
    return out
