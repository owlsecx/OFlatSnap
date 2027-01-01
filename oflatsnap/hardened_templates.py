from __future__ import annotations

from typing import Any, Dict, List, Tuple
import re

from .identity_constants import __version__, __website__
from .flatpak_keyfile import _fs_parse
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


_FP_FIX: Dict[str, List[str]] = {
    "FP-001": ["--nofilesystem=host"], "FP-002": ["--nofilesystem=host-os"],
    "FP-003": ["--nofilesystem=host-etc"], "FP-004": ["--nofilesystem=home"],
    "FP-005": ["--nofilesystem=home"], "FP-020": ["--nodevice=all", "--device=dri"],
    "FP-021": ["--nodevice=kvm"], "FP-022": ["--nodevice=shm"], "FP-023": ["--nodevice=input"],
    "FP-024": ["--nodevice=usb"],
    "FP-030": ["--nosocket=x11", "--socket=wayland", "--socket=fallback-x11"],
    "FP-032": ["--nosocket=session-bus"], "FP-033": ["--nosocket=system-bus"],
    "FP-034": ["--nosocket=ssh-auth"], "FP-035": ["--nosocket=gpg-agent"],
    "FP-036": ["--nosocket=pcsc"], "FP-037": ["--nosocket=cups"],
    "FP-039": ["--nosocket=inherit-wayland-socket"],
    "FP-040": ["--no-talk-name=org.freedesktop.Flatpak"],
    "FP-043": ["--no-talk-name=org.freedesktop.systemd1"],
    "FP-050": ["--unshare=network"], "FP-051": ["--unshare=ipc"],
    "FP-052": ["--disallow=devel"], "FP-053": ["--disallow=multiarch"],
    "FP-054": ["--disallow=bluetooth"], "FP-055": ["--disallow=canbus"],
}

def _fs_token_of(evidence: str) -> str:
    m = re.search(r"filesystems=([^\s(]+)", evidence)
    if not m:
        return ""
    return _fs_parse(m.group(1))[0]

def flatpak_hardening(t: Dict[str, Any]) -> Tuple[List[str], str]:
    """Return (flatpak override CLI flags, keyfile override content)."""
    flags: List[str] = []
    ctx: Dict[str, List[str]] = {"filesystems": [], "sockets": [], "devices": [],
                                 "shared": [], "features": []}
    sess: List[str] = []
    sysb: List[str] = []
    unset: List[str] = []
    for f in t["findings"]:
        rid = f["rule"]
        if rid in _FP_FIX:
            for fl in _FP_FIX[rid]:
                if fl not in flags:
                    flags.append(fl)
        elif rid in ("FP-006", "FP-007", "FP-008", "FP-009", "FP-010", "FP-011",
                     "FP-013", "FP-014", "FP-015"):
            tok = _fs_token_of(f["evidence"])
            if tok:
                fl = f"--nofilesystem={tok}"
                if fl not in flags:
                    flags.append(fl)
        elif rid in ("FP-041", "FP-042", "FP-044", "FP-046", "FP-047", "FP-045", "FP-049"):
            m = re.search(r"\] (\S+)=", f["evidence"])
            if m:
                bus = "--no-talk-name" if "Session" in f["evidence"] else "--no-system-talk-name"
                fl = f"{bus}={m.group(1)}"
                if fl not in flags:
                    flags.append(fl)
        elif rid in ("FP-056", "FP-057", "FP-058"):
            m = re.search(r"\] ([A-Za-z_][A-Za-z0-9_]*)=", f["evidence"])
            if m:
                fl = f"--unset-env={m.group(1)}"
                if fl not in flags:
                    flags.append(fl)
    for fl in flags:
        k, _, v = fl.partition("=")
        if k == "--nofilesystem":
            ctx["filesystems"].append("!" + v)
        elif k == "--nosocket":
            ctx["sockets"].append("!" + v)
        elif k == "--socket":
            ctx["sockets"].append(v)
        elif k == "--nodevice":
            ctx["devices"].append("!" + v)
        elif k == "--device":
            ctx["devices"].append(v)
        elif k == "--unshare":
            ctx["shared"].append("!" + v)
        elif k == "--disallow":
            ctx["features"].append("!" + v)
        elif k == "--no-talk-name":
            sess.append(v)
        elif k == "--no-system-talk-name":
            sysb.append(v)
        elif k == "--unset-env":
            unset.append(v)
    lines = [f"# OFlatSnap hardened override for {t['id']}",
             f"# Generated {stamp()} — install to ~/.local/share/flatpak/overrides/{t['id']}",
             "# (or /var/lib/flatpak/overrides/ for all users). Review before applying.",
             "[Context]"]
    for k, v in ctx.items():
        if v:
            lines.append(f"{k}={';'.join(v)};")
    if unset:
        lines.append(f"unset-environment={';'.join(unset)};")
    if sess:
        lines.append("")
        lines.append("[Session Bus Policy]")
        for n in sess:
            lines.append(f"{n}=none")
    if sysb:
        lines.append("")
        lines.append("[System Bus Policy]")
        for n in sysb:
            lines.append(f"{n}=none")
    return flags, "\n".join(lines) + "\n"

def snap_hardening(t: Dict[str, Any]) -> List[str]:
    cmds: List[str] = []
    name = t["id"]
    for f in t["findings"]:
        rid = f["rule"]
        if rid in ("SN-001", "SN-003", "SN-004", "SN-048"):
            c = f"sudo snap remove {name}   # then: sudo snap install {name}  (signed, strict)"
        elif rid == "SN-002":
            c = f"# classic snap {name}: verify publisher or replace with a strict alternative"
        elif rid.startswith("SN-0") and f["family"] == "snap-iface":
            m = re.match(r"^([a-z0-9-]+): (\S+)", f["evidence"])
            if not m:
                continue
            c = f"sudo snap disconnect {m.group(2)}"
        elif rid == "SN-009":
            c = f"sudo snap refresh --stable {name}"
        elif rid == "SN-010":
            c = f"sudo snap remove {name} --revision=<disabled-rev>"
        else:
            continue
        if c not in cmds:
            cmds.append(c)
    return cmds

def render_hardening(report: Dict[str, Any]) -> str:
    out: List[str] = ["#!/bin/sh",
                      "# OFlatSnap hardening plan — REVIEW EVERY LINE BEFORE RUNNING.",
                      f"# Generated {stamp()} by OFlatSnap {__version__} ({__website__})",
                      "# Nothing below is executed by OFlatSnap; it is a suggested plan.",
                      "set -eu", ""]
    gl = [f for f in report["system"] if f["rule"] == "FP-070"]
    if gl:
        out.append("# ── Global override weakens all apps — inspect and reset:")
        out.append("#   cat /var/lib/flatpak/overrides/global ~/.local/share/flatpak/overrides/global")
        out.append("# flatpak override --user --reset   # resets *all* user overrides")
        out.append("")
    for f in report["system"]:
        if f["rule"] in ("FP-080", "FP-081", "FP-082"):
            rn = f["target"].split(":", 1)[-1]
            if f["rule"] == "FP-080":
                out.append(f"sudo flatpak remote-modify --gpg-verify --gpg-import=<KEY> {rn}")
            elif f["rule"] == "FP-081":
                out.append(f"sudo flatpak remote-modify --gpg-verify-summary {rn}")
            else:
                out.append(f"# switch {rn} to https: sudo flatpak remote-modify --url=https://... {rn}")
    for t in report["targets"]:
        if t["kind"] == "flatpak":
            flags, kf = flatpak_hardening(t)
            if not flags:
                continue
            scope = "--system" if t["scope"] == "system" else "--user"
            out.append("")
            out.append(f"# ── {t['id']}  (score {t['score']}, grade {t['grade']})")
            out.append(f"flatpak override {scope} {' '.join(flags)} {t['id']}")
            out.append("# equivalent keyfile:")
            for ln in kf.splitlines():
                out.append("#   " + ln)
        else:
            cmds = snap_hardening(t)
            if not cmds:
                continue
            out.append("")
            out.append(f"# ── snap {t['id']}  (score {t['score']}, grade {t['grade']})")
            out.extend(cmds)
    out.append("")
    out.append("# ── Baseline: deny-by-default global override template (opt-in)")
    out.append("# [Context]")
    out.append("# filesystems=!host;!host-os;!host-etc;!home;")
    out.append("# devices=!all;")
    out.append("# sockets=!session-bus;!system-bus;!x11;fallback-x11;")
    out.append("# features=!devel;")
    out.append("# [Session Bus Policy]")
    out.append("# org.freedesktop.Flatpak=none")
    out.append("# org.freedesktop.secrets=none")
    out.append("# org.freedesktop.systemd1=none")
    return "\n".join(out) + "\n"

GLOBAL_TEMPLATE = """# OFlatSnap — hardened GLOBAL Flatpak override (deny-by-default)
# Save as ~/.local/share/flatpak/overrides/global  (user)
#      or /var/lib/flatpak/overrides/global        (system, all users)
# Then grant back per app with: flatpak override --user --filesystem=... <app>
[Context]
filesystems=!host;!host-os;!host-etc;!home;
devices=!all;!kvm;!input;
sockets=!session-bus;!system-bus;!ssh-auth;!gpg-agent;!x11;fallback-x11;
features=!devel;!multiarch;
persistent=

[Session Bus Policy]
org.freedesktop.Flatpak=none
org.freedesktop.secrets=none
org.freedesktop.systemd1=none
org.gnome.keyring=none
org.kde.kwalletd5=none
org.kde.kwalletd6=none

[System Bus Policy]
org.freedesktop.systemd1=none
org.freedesktop.login1=none
org.freedesktop.UDisks2=none
"""
