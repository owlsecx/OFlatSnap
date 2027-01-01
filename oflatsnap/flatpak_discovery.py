from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Set, Tuple

from .finding_model import read_text
from .flatpak_keyfile import parse_keyfile

# ═══════════════════════════════════════════════════════════════
# FLATPAK DISCOVERY
# ═══════════════════════════════════════════════════════════════


def _rootify(root: str, path: str) -> Path:
    """Join an absolute path under an alternate root (offline images)."""
    r = Path(root or "/")
    return r / path.lstrip("/") if str(r) != "/" else Path(path)

def flatpak_installations(root: str, home: str) -> List[Tuple[str, Path]]:
    """Return [(scope, installation dir)] — system, user and extra installs."""
    out: List[Tuple[str, Path]] = []
    sysdir = _rootify(root, "/var/lib/flatpak")
    out.append(("system", sysdir))
    user_home = Path(home) if str(root or "/") == "/" else _rootify(root, home)
    out.append(("user", user_home / ".local/share/flatpak"))
    conf_dir = _rootify(root, "/etc/flatpak/installations.d")
    try:
        for conf in sorted(conf_dir.glob("*.conf")):
            txt = read_text(conf) or ""
            sec, _ = parse_keyfile(txt)
            for name, kv in sec.items():
                p = kv.get("Path")
                if p:
                    out.append((f"extra:{name.replace('Installation ', '').strip(chr(34))}",
                                _rootify(root, p)))
    except OSError:
        pass
    seen: Set[str] = set()
    uniq: List[Tuple[str, Path]] = []
    for scope, p in out:
        if str(p) not in seen:
            seen.add(str(p))
            uniq.append((scope, p))
    return uniq

def find_app_metadata(inst: Path) -> List[Tuple[str, Path]]:
    """[(app id, metadata path)] for an installation directory."""
    found: Dict[str, Path] = {}
    appdir = inst / "app"
    if not appdir.is_dir():
        return []
    try:
        for app in sorted(appdir.iterdir()):
            if not app.is_dir():
                continue
            cur = app / "current" / "active" / "metadata"
            if cur.is_file():
                found[app.name] = cur
                continue
            for cand in sorted(app.glob("*/*/active/metadata")):
                found[app.name] = cand
                break
    except OSError:
        pass
    return sorted(found.items())

def find_overrides(inst: Path) -> Dict[str, Path]:
    od = inst / "overrides"
    out: Dict[str, Path] = {}
    if od.is_dir():
        try:
            for f in sorted(od.iterdir()):
                if f.is_file() and not f.name.startswith("."):
                    out[f.name] = f
        except OSError:
            pass
    return out

def find_installed_runtimes(inst: Path) -> Set[str]:
    out: Set[str] = set()
    rd = inst / "runtime"
    try:
        for p in rd.glob("*/*/*"):
            if p.is_dir():
                out.add(f"{p.parent.parent.name}/{p.parent.name}/{p.name}")
    except OSError:
        pass
    return out
