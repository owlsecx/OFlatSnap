from __future__ import annotations

from typing import Any, Dict, List
import json

# ═══════════════════════════════════════════════════════════════
# SNAP TEXT EXPORT PARSERS
# ═══════════════════════════════════════════════════════════════


def _split_columns(header: str, line: str) -> Dict[str, str]:
    """Split a whitespace table row; last column absorbs remaining text."""
    cols = header.split()
    parts = line.split(None, len(cols) - 1)
    while len(parts) < len(cols):
        parts.append("")
    return {cols[i].lower(): parts[i] for i in range(len(cols))}

def parse_snap_list(text: str) -> List[Dict[str, Any]]:
    """Parse `snap list` (optionally `--all`) output."""
    out: List[Dict[str, Any]] = []
    header = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lower().startswith("name") and "rev" in line.lower():
            header = line
            continue
        if not header:
            continue
        row = _split_columns(header, line)
        pub = row.get("publisher", "")
        verified = "✓" in pub or "**" in pub or pub.endswith("*")
        star = "✪" in pub or "**" in pub
        pub_clean = pub.replace("✓", "").replace("✪", "").replace("*", "").strip()
        notes = [n.strip() for n in row.get("notes", "").split(",") if n.strip() and n.strip() != "-"]
        out.append({"name": row.get("name", ""), "version": row.get("version", ""),
                    "rev": row.get("rev", ""), "tracking": row.get("tracking", ""),
                    "publisher": pub_clean, "verified": verified, "starred": star,
                    "notes": notes})
    return out

def parse_snap_connections(text: str) -> List[Dict[str, str]]:
    """Parse `snap connections` (or `--all`) output."""
    out: List[Dict[str, str]] = []
    header = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lower().startswith("interface") and "plug" in line.lower():
            header = line
            continue
        if not header:
            continue
        row = _split_columns(header, line)
        plug = row.get("plug", "")
        slot = row.get("slot", "")
        if slot in ("", "-"):
            continue  # declared but disconnected
        snap = plug.split(":", 1)[0] if ":" in plug else plug
        out.append({"interface": row.get("interface", ""), "plug": plug, "slot": slot,
                    "snap": snap, "notes": row.get("notes", "-")})
    return out

def parse_snapd_state(text: str) -> Dict[str, Dict[str, Any]]:
    """Extract per-snap security state from /var/lib/snapd/state.json."""
    out: Dict[str, Dict[str, Any]] = {}
    try:
        data = json.loads(text)
    except ValueError:
        return out
    snaps = (data.get("data") or {}).get("snaps") or {}
    if not isinstance(snaps, dict):
        return out
    for name, st in snaps.items():
        if not isinstance(st, dict):
            continue
        seq = st.get("sequence") or []
        cur = st.get("current", "")
        cur_info: Dict[str, Any] = {}
        for s in seq:
            if isinstance(s, dict) and str(s.get("revision", "")) == str(cur):
                cur_info = s
        if not cur_info and seq and isinstance(seq[-1], dict):
            cur_info = seq[-1]
        out[name] = {
            "revision": str(cur or cur_info.get("revision", "")),
            "snap_id": cur_info.get("snap-id", ""),
            "devmode": bool(st.get("devmode")),
            "jailmode": bool(st.get("jailmode")),
            "classic": bool(st.get("classic")),
            "trymode": bool(st.get("trymode")),
            "unaliased": bool(st.get("unaliased")),
            "channel": st.get("channel", "") or st.get("tracking-channel", ""),
            "active": st.get("active", True),
        }
    conf = (data.get("data") or {}).get("config") or {}
    core = conf.get("core") or conf.get("system") or {}
    exp = core.get("experimental") if isinstance(core, dict) else None
    out["__system__"] = {"experimental": exp if isinstance(exp, dict) else {}}
    return out
