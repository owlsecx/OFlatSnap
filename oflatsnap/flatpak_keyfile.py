from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .secret_masking import is_secret_key, mask_text, mask_value

# ═══════════════════════════════════════════════════════════════
# FLATPAK KEYFILE PARSER
# ═══════════════════════════════════════════════════════════════


def parse_keyfile(text: str) -> Tuple[Dict[str, Dict[str, str]], List[str]]:
    """Parse a GLib keyfile (metadata / overrides / repo config).

    Returns ({section: {key: value}}, [parse problems]). Duplicate keys keep the
    last value, matching GLib behaviour. Locale keys (Name[de]) are kept as is.
    """
    sections: Dict[str, Dict[str, str]] = {}
    problems: List[str] = []
    cur: Optional[str] = None
    for ln_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip()
            sections.setdefault(cur, {})
            continue
        if "=" not in line:
            problems.append(f"line {ln_no}: not key=value")
            continue
        if cur is None:
            problems.append(f"line {ln_no}: key outside section")
            continue
        k, v = line.split("=", 1)
        sections[cur][k.strip()] = v.strip()
    return sections, problems

def split_list(value: str) -> List[str]:
    """Split a keyfile list value (semicolon-separated, trailing ; allowed)."""
    out: List[str] = []
    for item in (value or "").split(";"):
        item = item.strip()
        if item:
            out.append(item)
    return out

def _fs_parse(token: str) -> Tuple[str, str]:
    """'~/Music:ro' → ('~/Music', 'ro'); default mode rw."""
    neg = token.startswith("!")
    t = token[1:] if neg else token
    mode = "rw"
    m = re.match(r"^(.*?):(ro|rw|create)$", t)
    if m:
        t, mode = m.group(1), m.group(2)
    t = t.rstrip("/") or "/"
    return ("!" + t if neg else t), mode

def empty_perms() -> Dict[str, Dict[str, str]]:
    """Permission set: category → item → origin (file that granted it)."""
    return {"shared": {}, "sockets": {}, "devices": {}, "features": {},
            "filesystems": {}, "fsmode": {}, "persistent": {}, "session": {},
            "system": {}, "env": {}, "unset_env": {}}

def perms_from_sections(sec: Dict[str, Dict[str, str]], origin: str) -> Dict[str, Dict[str, str]]:
    """Extract a delta permission set ('!' items are kept for negation)."""
    p = empty_perms()
    ctx = sec.get("Context", {})
    for cat, key in (("shared", "shared"), ("sockets", "sockets"),
                     ("devices", "devices"), ("features", "features"),
                     ("persistent", "persistent")):
        for item in split_list(ctx.get(key, "")):
            p[cat][item] = origin
    for item in split_list(ctx.get("filesystems", "")):
        path, mode = _fs_parse(item)
        p["filesystems"][path] = origin
        p["fsmode"][path] = mode
    for name, pol in sec.get("Session Bus Policy", {}).items():
        p["session"][name] = pol
    for name, pol in sec.get("System Bus Policy", {}).items():
        p["system"][name] = pol
    for k, v in sec.get("Environment", {}).items():
        p["env"][k] = v
    for item in split_list(ctx.get("unset-environment", "")):
        p["unset_env"][item] = origin
    return p

def merge_perms(base: Dict[str, Dict[str, str]], delta: Dict[str, Dict[str, str]],
                origin: str) -> Tuple[Dict[str, Dict[str, str]], List[str], List[str]]:
    """Apply an override delta onto a permission set.

    Returns (merged, widened, narrowed) where widened/narrowed are human
    descriptions of what the override changed.
    """
    out = {k: dict(v) for k, v in base.items()}
    widened: List[str] = []
    narrowed: List[str] = []
    for cat in ("shared", "sockets", "devices", "features", "persistent"):
        for item in delta[cat]:
            if item.startswith("!"):
                real = item[1:]
                if real in out[cat]:
                    out[cat].pop(real, None)
                    narrowed.append(f"{cat}=!{real}")
            elif item not in out[cat]:
                out[cat][item] = origin
                widened.append(f"{cat}={item}")
    for path in delta["filesystems"]:
        mode = delta["fsmode"].get(path, "rw")
        if path.startswith("!"):
            real = path[1:]
            if real in out["filesystems"]:
                out["filesystems"].pop(real, None)
                out["fsmode"].pop(real, None)
                narrowed.append(f"filesystems=!{real}")
            continue
        prev = out["fsmode"].get(path)
        if prev is None or (prev == "ro" and mode != "ro"):
            widened.append(f"filesystems={path}:{mode}")
        elif prev != "ro" and mode == "ro":
            narrowed.append(f"filesystems={path}:ro")
        out["filesystems"][path] = origin
        out["fsmode"][path] = mode
    for bus in ("session", "system"):
        for name, pol in delta[bus].items():
            if pol == "none":
                if name in out[bus]:
                    narrowed.append(f"{bus}-bus {name}=none")
                out[bus].pop(name, None)
            else:
                if out[bus].get(name) != pol:
                    widened.append(f"{bus}-bus {name}={pol}")
                out[bus][name] = pol
    for k, v in delta["env"].items():
        if v == "":
            out["env"].pop(k, None)
        else:
            if out["env"].get(k) != v:
                widened.append(f"env {k}")
            out["env"][k] = v
    for k in delta["unset_env"]:
        out["env"].pop(k, None)
        out["unset_env"][k] = origin
    return out, widened, narrowed

def describe_perms(p: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """JSON-friendly summary of an effective permission set (env masked)."""
    env = {}
    for k, v in p["env"].items():
        env[k] = mask_value(v) if is_secret_key(k) else mask_text(v)
    return {
        "shared": sorted(p["shared"]),
        "sockets": sorted(p["sockets"]),
        "devices": sorted(p["devices"]),
        "features": sorted(p["features"]),
        "filesystems": sorted(f"{k}:{p['fsmode'].get(k, 'rw')}" for k in p["filesystems"]),
        "persistent": sorted(p["persistent"]),
        "session_bus": dict(sorted(p["session"].items())),
        "system_bus": dict(sorted(p["system"].items())),
        "environment": env,
    }
