from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import shutil
import subprocess

from .config import CONFIG
from .finding_model import _file_mode_issue, finding, read_text
from .flatpak_analysis import new_target
from .knowledge_base import SENSITIVE_HOST_WRITE, SNAP_AUTOCONNECT, SNAP_BENIGN, SNAP_IFACES, SNAP_UPGRADE_SEV
from .rule_catalogue import RULES
from .snap_parsers import parse_snap_connections, parse_snap_list, parse_snapd_state
from .yaml_reader import parse_yaml

# ═══════════════════════════════════════════════════════════════
# SNAP ANALYSIS
# ═══════════════════════════════════════════════════════════════


def _snap_yaml_plugs(doc: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Normalise plugs: name → {interface, attrs...}; includes app/hook plugs."""
    plugs: Dict[str, Dict[str, Any]] = {}
    top = doc.get("plugs") or {}
    if isinstance(top, list):
        for p in top:
            if isinstance(p, str):
                plugs[p] = {"interface": p}
    elif isinstance(top, dict):
        for name, attrs in top.items():
            if isinstance(attrs, dict):
                a = dict(attrs)
                a.setdefault("interface", name)
                plugs[name] = a
            elif isinstance(attrs, str):
                plugs[name] = {"interface": attrs}
            else:
                plugs[name] = {"interface": name}
    for section in ("apps", "hooks"):
        block = doc.get(section) or {}
        if not isinstance(block, dict):
            continue
        for _n, app in block.items():
            if not isinstance(app, dict):
                continue
            for p in app.get("plugs") or []:
                if isinstance(p, str) and p not in plugs:
                    plugs[p] = {"interface": p}
    return plugs

def analyze_snap_yaml(doc: Dict[str, Any], path: str) -> Tuple[str, List[Dict[str, str]], Dict[str, Any]]:
    name = str(doc.get("name") or Path(path).parent.parent.name or "unknown")
    out: List[Dict[str, str]] = []
    conf = str(doc.get("confinement") or "strict")
    grade = str(doc.get("grade") or "stable")
    if conf == "devmode":
        out.append(finding("SN-001", name, "snap.yaml confinement: devmode", path))
    elif conf == "classic":
        out.append(finding("SN-002", name, "snap.yaml confinement: classic", path))
    if grade == "devel":
        out.append(finding("SN-008", name, "snap.yaml grade: devel", path))
    plugs = _snap_yaml_plugs(doc)
    for pname, attrs in plugs.items():
        iface = str(attrs.get("interface", pname))
        if iface == "system-files":
            writes = attrs.get("write") or []
            reads = attrs.get("read") or []
            if isinstance(writes, str):
                writes = [writes]
            if isinstance(reads, str):
                reads = [reads]
            bad = [w for w in writes if any(str(w) == s or str(w).startswith(s + "/") or str(w) == "/"
                                            for s in SENSITIVE_HOST_WRITE + ["/"])]
            if bad:
                out.append(finding("SN-043", name, f"plug {pname} write: {bad}", path))
            if "/" in [str(r) for r in reads]:
                out.append(finding("SN-024", name, f"plug {pname} read: [/]", path, severity="critical"))
        if iface == "personal-files":
            paths = (attrs.get("read") or []) + (attrs.get("write") or []) if isinstance(
                attrs.get("read") or [], list) and isinstance(attrs.get("write") or [], list) else []
            sens = [p for p in paths if any(s in str(p) for s in (".ssh", ".gnupg", ".aws", ".kube",
                                                                   ".password-store", ".mozilla"))]
            if sens:
                out.append(finding("SN-028", name, f"plug {pname} paths: {sens}", path, severity="critical"))
        if iface == "home" and str(attrs.get("read", "")) == "all":
            out.append(finding("SN-044", name, f"plug {pname} read: all", path))
    hooks = doc.get("hooks") or {}
    if isinstance(hooks, dict):
        for hname, h in hooks.items():
            hp = (h or {}).get("plugs") if isinstance(h, dict) else None
            danger = [p for p in (hp or []) if SNAP_IFACES.get(str(p)) and
                      RULES[SNAP_IFACES[str(p)]]["severity"] in ("critical", "high")]
            if danger:
                out.append(finding("SN-062", name, f"hook {hname} plugs: {danger}", path))
    apps = doc.get("apps") or {}
    if isinstance(apps, dict):
        for aname, a in apps.items():
            if isinstance(a, dict) and a.get("daemon") and not a.get("daemon-scope") \
                    and conf != "classic":
                if not doc.get("system-usernames"):
                    out.append(finding("SN-063", name, f"app {aname} daemon: {a.get('daemon')}", path))
    meta = {"confinement": conf, "grade": grade, "version": str(doc.get("version", "")),
            "base": str(doc.get("base", "")), "plugs": sorted(plugs)}
    return name, out, meta

def _iface_rule(iface: str) -> Optional[str]:
    if iface in SNAP_IFACES:
        return SNAP_IFACES[iface]
    if iface in SNAP_BENIGN:
        return None
    return "SN-050"

def find_snap_yamls(snapd_dir: str, mount_dir: str) -> List[Path]:
    out: List[Path] = []
    md = Path(mount_dir)
    try:
        for p in sorted(md.glob("*/current/meta/snap.yaml")):
            out.append(p)
    except OSError:
        pass
    sd = Path(snapd_dir)
    for pattern in ("snaps/*/meta/snap.yaml", "seed/**/snap.yaml", "**/meta/snap.yaml"):
        try:
            for p in sorted(sd.glob(pattern)):
                if p not in out:
                    out.append(p)
        except OSError:
            pass
    return out[:500]

def _assertion_names(snapd_dir: str) -> Optional[Set[str]]:
    """snap-ids that have a snap-declaration assertion, or None if store absent."""
    base = Path(snapd_dir) / "assertions" / "asserts-v0" / "snap-declaration"
    if not base.is_dir():
        return None
    ids: Set[str] = set()
    try:
        for p in base.rglob("*"):
            if p.is_dir():
                ids.add(p.name)
    except OSError:
        pass
    return ids

def scan_snap(list_text: Optional[str] = None, conn_text: Optional[str] = None,
              snapd_dir: str = "/var/lib/snapd", mount_dir: str = "/snap",
              yaml_files: Optional[List[str]] = None, state_text: Optional[str] = None,
              export_dir: Optional[str] = None) -> Dict[str, Any]:
    """Audit Snap packages from text exports, snap.yaml files and snapd state."""
    unreadable: List[str] = []
    system: List[Dict[str, str]] = []
    targets: Dict[str, Dict[str, Any]] = {}
    yfiles: List[Path] = [Path(y).expanduser() for y in (yaml_files or [])]
    if export_dir:
        ed = Path(export_dir).expanduser()
        for p in sorted(ed.rglob("*")):
            if not p.is_file():
                continue
            low = p.name.lower()
            if low in ("snap.yaml",) or low.endswith(".snap.yaml"):
                yfiles.append(p)
            elif "snap-list" in low or low == "snap_list.txt" or low == "snaplist.txt":
                list_text = (list_text or "") + "\n" + (read_text(p, unreadable) or "")
            elif "snap-connections" in low or "connections" in low and "snap" in low:
                conn_text = (conn_text or "") + "\n" + (read_text(p, unreadable) or "")
            elif low == "state.json":
                state_text = read_text(p, unreadable)
    if CONFIG.get("use_cli") and shutil.which("snap"):
        if list_text is None:
            list_text = run_readonly(["snap", "list", "--all"])
        if conn_text is None:
            conn_text = run_readonly(["snap", "connections", "--all"])
    if state_text is None:
        sp = Path(snapd_dir) / "state.json"
        state_text = read_text(sp, unreadable)
    state = parse_snapd_state(state_text) if state_text else {}

    def tgt(name: str, path: str = "") -> Dict[str, Any]:
        if name not in targets:
            targets[name] = new_target("snap", name, "system", path)
            targets[name]["info"] = {"notes": [], "interfaces": []}
        return targets[name]

    for y in yfiles or find_snap_yamls(snapd_dir, mount_dir):
        txt = read_text(y, unreadable)
        if txt is None:
            continue
        try:
            doc = parse_yaml(txt)
        except Exception:  # noqa: BLE001 — defensive: malformed YAML
            system.append(finding("GEN-004", str(y), "unparseable snap.yaml", str(y)))
            continue
        if not isinstance(doc, dict):
            continue
        name, fnd, meta = analyze_snap_yaml(doc, str(y))
        if name in (CONFIG.get("ignore_apps") or []):
            continue
        t = tgt(name, str(y))
        t["findings"].extend(fnd)
        t["info"].update(meta)
        if _file_mode_issue(y):
            t["findings"].append(finding("SN-061", name, f"mode {oct(y.stat().st_mode & 0o777)}", str(y)))
    risky_mode: Set[str] = set()
    if list_text:
        for row in parse_snap_list(list_text):
            name = row["name"]
            if not name or name in (CONFIG.get("ignore_apps") or []):
                continue
            t = tgt(name, "snap list")
            t["info"].update({"version": row["version"], "rev": row["rev"],
                              "tracking": row["tracking"], "publisher": row["publisher"],
                              "verified": row["verified"]})
            t["info"]["notes"] = row["notes"]
            notes = set(row["notes"])
            if "devmode" in notes and not any(f["rule"] == "SN-001" for f in t["findings"]):
                t["findings"].append(finding("SN-001", name, "snap list Notes: devmode", "snap list"))
                risky_mode.add(name)
            if "classic" in notes and not any(f["rule"] == "SN-002" for f in t["findings"]):
                t["findings"].append(finding("SN-002", name, "snap list Notes: classic", "snap list"))
            if "try" in notes:
                t["findings"].append(finding("SN-004", name, "snap list Notes: try", "snap list"))
                risky_mode.add(name)
            if "jailmode" in notes:
                t["findings"].append(finding("SN-005", name, "snap list Notes: jailmode", "snap list"))
            if "disabled" in notes:
                t["findings"].append(finding("SN-010", name, f"rev {row['rev']} disabled", "snap list"))
            if row["rev"].startswith("x"):
                t["findings"].append(finding("SN-003", name, f"Rev {row['rev']} (installed --dangerous)",
                                             "snap list"))
                risky_mode.add(name)
            elif row["publisher"] in ("", "-"):
                t["findings"].append(finding("SN-006", name, "publisher '-' (no store assertion)",
                                             "snap list"))
            elif not row["verified"] and row["publisher"] not in ("canonical",):
                t["findings"].append(finding("SN-007", name, f"publisher {row['publisher']}", "snap list"))
            tr = row["tracking"].lower()
            if any(ch in tr for ch in ("edge", "beta")):
                t["findings"].append(finding("SN-009", name, f"tracking {row['tracking']}", "snap list"))
    for name, st in state.items():
        if name == "__system__":
            for flag, val in (st.get("experimental") or {}).items():
                if val in (True, "true") and flag in ("parallel-instances", "user-daemons",
                                                      "snapd-snap", "hotplug", "quota-groups"):
                    continue
                if val in (True, "true"):
                    system.append(finding("SN-060", "snapd", f"experimental.{flag}=true", "state.json"))
            continue
        if name in (CONFIG.get("ignore_apps") or []):
            continue
        t = tgt(name, "state.json")
        if st["devmode"] and not any(f["rule"] == "SN-001" for f in t["findings"]):
            t["findings"].append(finding("SN-001", name, "state.json devmode=true", "state.json"))
            risky_mode.add(name)
        if st["trymode"] and not any(f["rule"] == "SN-004" for f in t["findings"]):
            t["findings"].append(finding("SN-004", name, "state.json trymode=true", "state.json"))
            risky_mode.add(name)
        if st["revision"].startswith("x") and not any(f["rule"] == "SN-003" for f in t["findings"]):
            t["findings"].append(finding("SN-003", name, f"revision {st['revision']}", "state.json"))
            risky_mode.add(name)
        elif not st["snap_id"] and not st["revision"].startswith("x") \
                and not any(f["rule"] in ("SN-006", "SN-003") for f in t["findings"]):
            t["findings"].append(finding("SN-006", name, "no snap-id in state (unasserted)", "state.json"))
    decl = _assertion_names(snapd_dir)
    if decl is not None:
        for name, st in state.items():
            if name != "__system__" and st.get("snap_id") and st["snap_id"] not in decl:
                t = tgt(name)
                t["findings"].append(finding("SN-006", name, f"snap-id {st['snap_id']} has no "
                                             "snap-declaration assertion", "assertions"))
    if conn_text:
        for c in parse_snap_connections(conn_text):
            name = c["snap"]
            if not name or name in (CONFIG.get("ignore_apps") or []):
                continue
            t = tgt(name, "snap connections")
            iface = c["interface"]
            t["info"].setdefault("interfaces", []).append(f"{iface} ({c['plug']} → {c['slot']})")
            rid = _iface_rule(iface)
            ev = f"{c['plug']} → {c['slot']} [{c['notes']}]"
            sev = SNAP_UPGRADE_SEV.get(iface)
            if rid:
                t["findings"].append(finding(rid, name, f"{iface}: {ev}", "snap connections"))
            elif sev:
                t["findings"].append(finding("SN-050", name, f"{iface}: {ev}", "snap connections",
                                             severity=sev))
            danger = rid and RULES[rid]["severity"] in ("critical", "high")
            if danger and "manual" in c["notes"] and iface not in SNAP_AUTOCONNECT:
                t["findings"].append(finding("SN-042", name, f"{iface} connected manually", "snap connections"))
            if danger and name in risky_mode:
                t["findings"].append(finding("SN-048", name, f"{iface} on devmode/try/dangerous snap",
                                             "snap connections"))
    for u in unreadable[:20]:
        system.append(finding("GEN-003", "snap", u, u))
    if not targets:
        system.append(finding("GEN-002", "snap", f"snapd_dir={snapd_dir}"))
    return {"targets": list(targets.values()), "system": system}

def run_readonly(cmd: List[str]) -> Optional[str]:
    """Run a whitelisted, read-only query command (snap list / connections)."""
    allowed = {("snap", "list"), ("snap", "connections"), ("flatpak", "list"),
               ("flatpak", "remotes"), ("flatpak", "info")}
    if len(cmd) < 2 or (cmd[0], cmd[1]) not in allowed:
        return None
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None
