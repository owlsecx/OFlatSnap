from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import fnmatch
import re

from .config import CONFIG
from .finding_model import _file_mode_issue, _ver_tuple, finding, read_text
from .flatpak_discovery import _rootify, find_app_metadata, find_installed_runtimes, find_overrides, flatpak_installations
from .flatpak_keyfile import describe_perms, empty_perms, merge_perms, parse_keyfile, perms_from_sections
from .knowledge_base import CONTAINER_SOCKETS, CREDENTIAL_PATHS, ESCAPE_PATHS, LINKER_ENV, OFFLINE_APP_HINTS, RUNTIME_DB, SENSITIVE_DBUS_SESSION, SENSITIVE_DBUS_SYSTEM, TLS_WEAKEN_ENV, _KDE5_EOL_RE
from .secret_masking import _URL_CRED_RE, is_secret_key, mask_text, mask_value

# ═══════════════════════════════════════════════════════════════
# FLATPAK ANALYSIS
# ═══════════════════════════════════════════════════════════════


_XDG_MEDIA = ["xdg-documents", "xdg-pictures", "xdg-music", "xdg-videos",
              "xdg-desktop", "xdg-templates", "xdg-public-share"]

def _norm_fs(token: str) -> str:
    """Normalise filesystem tokens for comparison (~ forms, home/ prefix)."""
    t = token.strip()
    if t == "home" or t == "~":
        return "~"
    if t.startswith("home/"):
        return "~/" + t[5:]
    return t

def _covers(granted: str, target: str) -> bool:
    """True if a granted path equals or is a parent directory of target."""
    g = _norm_fs(granted).rstrip("/")
    t = _norm_fs(target).rstrip("/")
    return t == g or t.startswith(g + "/")

def is_offline_app(app_id: str) -> bool:
    extra = CONFIG.get("offline_apps", []) or []
    low = app_id.lower()
    for hint_ in list(OFFLINE_APP_HINTS) + list(extra):
        if hint_ and hint_.lower() in low:
            return True
    return False

def runtime_status(runtime: str) -> Tuple[str, str]:
    """Return (status, explanation): status ∈ eol/near/ok/unknown/missing."""
    if not runtime:
        return "missing", "no runtime= key"
    parts = runtime.split("/")
    name = parts[0]
    branch = parts[2] if len(parts) >= 3 else (parts[1] if len(parts) == 2 else "")
    db = RUNTIME_DB.get(name)
    if name in ("org.kde.Platform", "org.kde.Sdk") and _KDE5_EOL_RE.match(branch or ""):
        return "eol", f"{name} {branch} (Qt 5.15 runtimes are end-of-life)"
    if not db:
        return "unknown", f"{name} not in runtime database"
    if not branch or not re.match(r"^\d", branch):
        return "unknown", f"{name} branch '{branch}' not versioned"
    if _ver_tuple(branch) < _ver_tuple(db["eol_below"]):
        return "eol", f"{db['vendor']} {branch} < oldest supported {db['eol_below']}"
    if db.get("near_eol") and _ver_tuple(branch) == _ver_tuple(db["near_eol"]):
        return "near", f"{db['vendor']} {branch} is the oldest supported branch"
    return "ok", f"{db['vendor']} {branch} supported"

def _fs_findings(app: str, p: Dict[str, Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    fs = p["filesystems"]
    mode = p["fsmode"]
    media_rw: List[str] = []
    for tok, origin in fs.items():
        m = mode.get(tok, "rw")
        rw = m != "ro"
        n = _norm_fs(tok)
        ev = f"filesystems={tok}" + ("" if m == "rw" else f":{m}")
        if n == "host":
            out.append(finding("FP-001", app, ev, origin,
                               severity=None if rw else "high"))
            continue
        if n == "host-os":
            out.append(finding("FP-002", app, ev, origin)); continue
        if n == "host-etc":
            out.append(finding("FP-003", app, ev, origin)); continue
        if n == "~":
            out.append(finding("FP-004" if rw else "FP-005", app, ev, origin)); continue
        if n in ("/", "/dev", "/sys", "/proc") or n.startswith("/proc/") or n.startswith("/sys/"):
            out.append(finding("FP-008", app, ev, origin)); continue
        if (_covers(n, "/var/lib/flatpak") or _covers(n, "~/.local/share/flatpak")
                or _covers(n, "xdg-data/flatpak") or n.startswith("/var/lib/flatpak")
                or n.startswith("~/.local/share/flatpak")):
            if rw:
                out.append(finding("FP-014", app, ev, origin)); continue
        if any(_covers(n, s) or _covers(s, n) and n.endswith("sock") for s in CONTAINER_SOCKETS):
            out.append(finding("FP-015", app, ev, origin)); continue
        if n in ("xdg-config", "xdg-data", "xdg-cache") and rw:
            out.append(finding("FP-009", app, ev, origin)); continue
        if rw and any(_covers(n, e) for e in ESCAPE_PATHS):
            hit = [e for e in ESCAPE_PATHS if _covers(n, e)]
            out.append(finding("FP-006", app, ev, origin, detail="covers: " + ", ".join(hit[:5])))
            continue
        cred = [c for c in CREDENTIAL_PATHS if _covers(n, c)]
        if cred:
            out.append(finding("FP-007", app, ev, origin, detail="covers: " + ", ".join(cred[:5])))
            continue
        if any(_covers(x, n) or n == x for x in ("/media", "/run/media", "/mnt")):
            out.append(finding("FP-010", app, ev, origin)); continue
        if n in ("xdg-run", "/run", "/var/run") or n.startswith("/run/user"):
            out.append(finding("FP-011", app, ev, origin)); continue
        if n == "xdg-download" and rw:
            out.append(finding("FP-012", app, ev, origin)); continue
        if m == "create" and not n.startswith("xdg-") and not n.startswith("~"):
            out.append(finding("FP-013", app, ev, origin)); continue
        if n in _XDG_MEDIA and rw:
            media_rw.append(tok)
    if media_rw:
        out.append(finding("FP-016", app, "filesystems=" + ";".join(sorted(media_rw)),
                           fs.get(media_rw[0], "")))
    return out

def _device_socket_findings(app: str, p: Dict[str, Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    d = p["devices"]
    for dev, rid in (("all", "FP-020"), ("kvm", "FP-021"), ("shm", "FP-022"),
                     ("input", "FP-023"), ("usb", "FP-024")):
        if dev in d:
            out.append(finding(rid, app, f"devices={dev}", d[dev]))
    s = p["sockets"]
    if "x11" in s and "wayland" not in s:
        out.append(finding("FP-030", app, "sockets=x11 (no wayland)", s["x11"]))
    elif "x11" in s and "wayland" in s:
        out.append(finding("FP-030", app, "sockets=x11;wayland (x11 always mounted — "
                           "use fallback-x11)", s["x11"], severity="medium"))
    elif "fallback-x11" in s and "wayland" in s:
        out.append(finding("FP-031", app, "sockets=wayland;fallback-x11", s["fallback-x11"]))
    elif "fallback-x11" in s and "wayland" not in s:
        out.append(finding("FP-030", app, "sockets=fallback-x11 without wayland (behaves as x11)",
                           s["fallback-x11"]))
    for sock, rid in (("session-bus", "FP-032"), ("system-bus", "FP-033"),
                      ("ssh-auth", "FP-034"), ("gpg-agent", "FP-035"), ("pcsc", "FP-036"),
                      ("cups", "FP-037"), ("pulseaudio", "FP-038"),
                      ("inherit-wayland-socket", "FP-039")):
        if sock in s:
            out.append(finding(rid, app, f"sockets={sock}", s[sock]))
    return out

def _dbus_findings(app: str, p: Dict[str, Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for name, pol in sorted(p["session"].items()):
        if pol not in ("talk", "own"):
            continue
        ev = f"[Session Bus Policy] {name}={pol}"
        if name.startswith("org.freedesktop.impl.portal"):
            out.append(finding("FP-044", app, ev)); continue
        if name in ("org.freedesktop.portal.Flatpak",):
            if "devel" in p["features"] or "host" in p["filesystems"]:
                out.append(finding("FP-049", app, ev + " + devel/host grant"))
            continue
        rid = SENSITIVE_DBUS_SESSION.get(name)
        if rid is None:
            for pat, r in SENSITIVE_DBUS_SESSION.items():
                if "*" in pat and fnmatch.fnmatch(name, pat):
                    rid = r
                    break
        if rid is None and name.endswith(".*"):
            base = name[:-2]
            for known, r in SENSITIVE_DBUS_SESSION.items():
                if known.startswith(base + ".") or known == base:
                    rid = r
                    break
        if rid:
            out.append(finding(rid, app, ev))
        if "*" in name and name.count(".") <= 2:
            out.append(finding("FP-041", app, ev))
        if pol == "own":
            own_ok = (name.startswith(app) or name.startswith("org.mpris.MediaPlayer2." + app)
                      or name.startswith("org.kde.StatusNotifierItem"))
            if not own_ok:
                out.append(finding("FP-046", app, ev))
    for name, pol in sorted(p["system"].items()):
        if pol not in ("talk", "own"):
            continue
        ev = f"[System Bus Policy] {name}={pol}"
        rid = SENSITIVE_DBUS_SYSTEM.get(name)
        if rid:
            out.append(finding(rid, app, ev))
        if "*" in name:
            out.append(finding("FP-041", app, ev))
    return out

def _misc_findings(app: str, p: Dict[str, Dict[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if "network" in p["shared"] and is_offline_app(app):
        out.append(finding("FP-050", app, "shared=network", p["shared"]["network"],
                           detail="app classified as offline utility"))
    if "ipc" in p["shared"] and "x11" not in p["sockets"] and "fallback-x11" not in p["sockets"]:
        out.append(finding("FP-051", app, "shared=ipc without X11", p["shared"]["ipc"]))
    for feat, rid in (("devel", "FP-052"), ("multiarch", "FP-053"),
                      ("bluetooth", "FP-054"), ("canbus", "FP-055")):
        if feat in p["features"]:
            out.append(finding(rid, app, f"features={feat}", p["features"][feat]))
    for k, v in sorted(p["env"].items()):
        if k in LINKER_ENV and v:
            out.append(finding("FP-056", app, f"[Environment] {k}={mask_text(v)}"))
        if is_secret_key(k) and v and not k.endswith(("_FILE", "_PATH", "_DIR")):
            out.append(finding("FP-057", app, f"[Environment] {k}={mask_value(v)}"))
        if k in TLS_WEAKEN_ENV:
            want = TLS_WEAKEN_ENV[k]
            if want == "*" or v == want:
                out.append(finding("FP-058", app, f"[Environment] {k}={mask_text(v)}"))
    for item, origin in p["persistent"].items():
        t = item.strip()
        if t in (".", "./", "~"):
            out.append(finding("FP-060", app, f"persistent={t}", origin)); continue
        if t.startswith("/") or ".." in t.split("/"):
            out.append(finding("FP-062", app, f"persistent={t}", origin)); continue
        first = t.split("/")[0]
        if first in (".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config",
                     ".local", ".password-store", ".netrc", ".pki"):
            out.append(finding("FP-061", app, f"persistent={t}", origin))
    return out

def analyze_flatpak_perms(app: str, p: Dict[str, Dict[str, str]]) -> List[Dict[str, str]]:
    """Run every permission rule against an effective permission set."""
    return (_fs_findings(app, p) + _device_socket_findings(app, p)
            + _dbus_findings(app, p) + _misc_findings(app, p))

_GLOBAL_DANGER = ("FP-001", "FP-002", "FP-004", "FP-006", "FP-014", "FP-020",
                  "FP-032", "FP-033", "FP-040", "FP-043", "FP-052", "FP-056")

def analyze_remotes(text: str, origin: str) -> List[Dict[str, str]]:
    """Audit an OSTree repo/config for remote verification issues."""
    out: List[Dict[str, str]] = []
    sec, _ = parse_keyfile(text)
    for name, kv in sec.items():
        m = re.match(r'^remote\s+"(.+)"$', name)
        if not m:
            continue
        rname = m.group(1)
        tgt = f"remote:{rname}"
        url = kv.get("url", "")
        gv = kv.get("gpg-verify", "true").lower()
        gvs = kv.get("gpg-verify-summary", "true").lower()
        if gv in ("false", "0", "no"):
            out.append(finding("FP-080", tgt, "gpg-verify=false", origin, detail=f"url={url}"))
        if gvs in ("false", "0", "no") and not kv.get("collection-id"):
            out.append(finding("FP-081", tgt, "gpg-verify-summary=false", origin))
        if url.lower().startswith("http://"):
            out.append(finding("FP-082", tgt, f"url={url}", origin))
        if _URL_CRED_RE.search(url):
            out.append(finding("FP-083", tgt, f"url={url}", origin))
        if kv.get("xa.disable", "false").lower() == "true":
            out.append(finding("FP-084", tgt, "xa.disable=true", origin))
        trusted = any(h in url for h in ("flathub.org", "dl.flathub.org", "registry.fedoraproject.org",
                                         "nightly.gnome.org", "cdn.kde.org", "flatpak.elementary.io"))
        if url and not trusted and not kv.get("xa.filter"):
            out.append(finding("FP-085", tgt, f"url={url} (no xa.filter)", origin))
    return out

def analyze_flatpakrepo(text: str, origin: str) -> List[Dict[str, str]]:
    """Audit a .flatpakrepo file (e.g. /etc/flatpak/remotes.d)."""
    out: List[Dict[str, str]] = []
    sec, _ = parse_keyfile(text)
    kv = sec.get("Flatpak Repo", {})
    if not kv:
        return out
    tgt = "remote:" + (kv.get("Title") or Path(origin).stem)
    url = kv.get("Url", "")
    if not kv.get("GPGKey"):
        out.append(finding("FP-080", tgt, "no GPGKey= in .flatpakrepo", origin, detail=f"url={url}"))
    if url.lower().startswith("http://"):
        out.append(finding("FP-082", tgt, f"Url={url}", origin))
    if _URL_CRED_RE.search(url):
        out.append(finding("FP-083", tgt, f"Url={url}", origin))
    return out

def new_target(kind: str, tid: str, scope: str, path: str) -> Dict[str, Any]:
    return {"kind": kind, "id": tid, "scope": scope, "path": path,
            "findings": [], "score": 100, "grade": "A+", "info": {}}

def scan_flatpak(root: str = "/", home: str = "", metadata_files: Optional[List[str]] = None,
                 export_dir: Optional[str] = None) -> Dict[str, Any]:
    """Discover and audit Flatpak apps, overrides and remotes."""
    home = home or str(Path.home())
    unreadable: List[str] = []
    targets: List[Dict[str, Any]] = []
    system_findings: List[Dict[str, str]] = []
    overrides: List[Tuple[str, str, Path]] = []      # (scope, name, path)
    metas: List[Tuple[str, str, Path]] = []          # (scope, app id, path)
    repo_cfgs: List[Tuple[str, Path]] = []
    runtimes: Set[str] = set()
    for scope, inst in flatpak_installations(root, home):
        for app_id, mp in find_app_metadata(inst):
            metas.append((scope, app_id, mp))
        for name, op in find_overrides(inst).items():
            overrides.append((scope, name, op))
        rc = inst / "repo" / "config"
        if rc.is_file():
            repo_cfgs.append((scope, rc))
        runtimes |= find_installed_runtimes(inst)
    rd = _rootify(root, "/etc/flatpak/remotes.d")
    flatpakrepos: List[Path] = []
    try:
        flatpakrepos = sorted(rd.glob("*.flatpakrepo"))
    except OSError:
        pass
    for mf in metadata_files or []:
        p = Path(mf).expanduser()
        metas.append(("export", "", p))
    if export_dir:
        ed = Path(export_dir).expanduser()
        for p in sorted(ed.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ed).parts
            if "overrides" in rel[:-1]:
                overrides.append(("export", p.name, p)); continue
            if p.name == "config" or p.suffix == ".repo-config":
                repo_cfgs.append(("export", p)); continue
            if p.suffix == ".flatpakrepo":
                flatpakrepos.append(p); continue
            if p.name == "metadata" or p.suffix in (".metadata", ".flatpak-info", ".perms"):
                metas.append(("export", "", p))
    # Overrides by scope: global + per app
    ov_index: Dict[Tuple[str, str], Tuple[Path, Dict[str, Dict[str, str]]]] = {}
    for scope, name, op in overrides:
        txt = read_text(op, unreadable)
        if txt is None:
            continue
        sec, probs = parse_keyfile(txt)
        if probs and not sec:
            system_findings.append(finding("GEN-004", name, "; ".join(probs[:3]), str(op)))
            continue
        ov_scope = "user" if scope == "user" else "system"
        if scope == "export":
            ov_scope = "user" if "user" in str(op).lower() else "system"
        delta = perms_from_sections(sec, f"override:{ov_scope}:{name}")
        ov_index[(ov_scope, name)] = (op, delta)
        if _file_mode_issue(op):
            system_findings.append(finding("FP-073", name, f"mode {oct(op.stat().st_mode & 0o777)}", str(op)))
        if name == "global":
            g = analyze_flatpak_perms("global", empty_perms_merge(delta))
            for f in g:
                if f["rule"] in _GLOBAL_DANGER or f["severity"] in ("critical", "high"):
                    system_findings.append(finding("FP-070", "global", f["evidence"], str(op),
                                                   detail=f"{f['rule']}: {f['title']}"))
    seen_apps: Set[str] = set()
    for scope, app_id, mp in metas:
        txt = read_text(mp, unreadable)
        if txt is None:
            continue
        sec, probs = parse_keyfile(txt)
        if not sec:
            system_findings.append(finding("GEN-004", str(mp), "; ".join(probs[:3]) or "empty", str(mp)))
            continue
        appsec = sec.get("Application") or sec.get("Runtime") or {}
        aid = appsec.get("name") or app_id or mp.stem.replace(".metadata", "")
        if "Runtime" in sec and "Application" not in sec:
            continue  # runtime metadata, not an app
        if aid in [a for a in (CONFIG.get("ignore_apps") or [])]:
            continue
        key = f"{scope}:{aid}"
        if key in seen_apps:
            continue
        seen_apps.add(key)
        t = new_target("flatpak", aid, scope, str(mp))
        base = empty_perms_merge(perms_from_sections(sec, "metadata"))
        eff = base
        applied: List[str] = []
        order = [("system", "global"), ("system", aid), ("user", "global"), ("user", aid)]
        for ok_key in order:
            if ok_key not in ov_index:
                continue
            op, delta = ov_index[ok_key]
            eff, wid, nar = merge_perms(eff, delta, f"override:{ok_key[0]}:{ok_key[1]}")
            applied.append(str(op))
            if ok_key[1] != "global":
                if wid:
                    t["findings"].append(finding("FP-071", aid, ", ".join(wid[:8]), str(op)))
                if nar:
                    t["findings"].append(finding("FP-072", aid, ", ".join(nar[:8]), str(op)))
        t["findings"].extend(analyze_flatpak_perms(aid, eff))
        rt = appsec.get("runtime", "")
        st, why = runtime_status(rt)
        if st == "eol":
            t["findings"].append(finding("FP-090", aid, f"runtime={rt}", str(mp), detail=why))
        elif st == "near":
            t["findings"].append(finding("FP-092", aid, f"runtime={rt}", str(mp), detail=why))
        elif st == "missing":
            t["findings"].append(finding("FP-091", aid, "runtime= missing", str(mp)))
        if _file_mode_issue(mp):
            t["findings"].append(finding("FP-093", aid, f"mode {oct(mp.stat().st_mode & 0o777)}", str(mp)))
        ext = [s for s in sec if s.startswith("Extension ")]
        if ext and ("host" in eff["filesystems"] or "~" in [_norm_fs(x) for x in eff["filesystems"]]
                    or "home" in eff["filesystems"]):
            t["findings"].append(finding("FP-094", aid, ", ".join(ext[:4]), str(mp)))
        t["info"] = {"runtime": rt, "runtime_status": st, "overrides": applied,
                     "permissions": describe_perms(eff),
                     "manifest_permissions": describe_perms(base)}
        t["_eff"] = eff
        targets.append(t)
    installed_ids = {t["id"] for t in targets}
    for (sc, name), (op, _d) in ov_index.items():
        if name != "global" and name not in installed_ids and targets:
            system_findings.append(finding("FP-074", name, f"override without installed app ({sc})", str(op)))
    for scope, rc in repo_cfgs:
        txt = read_text(rc, unreadable)
        if txt is not None:
            system_findings.extend(analyze_remotes(txt, str(rc)))
    for fr in flatpakrepos:
        txt = read_text(fr, unreadable)
        if txt is not None:
            system_findings.extend(analyze_flatpakrepo(txt, str(fr)))
    for u in unreadable[:20]:
        system_findings.append(finding("GEN-003", "flatpak", u, u))
    if not targets and not repo_cfgs:
        system_findings.append(finding("GEN-001", "flatpak", f"root={root} home={home}"))
    return {"targets": targets, "system": system_findings,
            "runtimes": sorted(runtimes), "remotes": [str(r) for _, r in repo_cfgs]}

def empty_perms_merge(delta: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
    """Apply a delta onto an empty set (drops negations)."""
    merged, _, _ = merge_perms(empty_perms(), delta, "metadata")
    for cat in ("shared", "sockets", "devices", "features", "persistent"):
        for k, v in delta[cat].items():
            if not k.startswith("!"):
                merged[cat][k] = v
    for k, v in delta["filesystems"].items():
        if not k.startswith("!"):
            merged["filesystems"][k] = v
            merged["fsmode"][k] = delta["fsmode"].get(k, "rw")
    return merged
