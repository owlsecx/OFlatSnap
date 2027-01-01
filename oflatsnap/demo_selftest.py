from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import json
import tempfile

from .audit_orchestration import run_audit
from .config import CONFIG
from .rendering import render_json
from .scoring import all_findings

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_FILES: Dict[str, str] = {
    "var/lib/flatpak/app/org.example.Shady/current/active/metadata": """[Application]
name=org.example.Shady
runtime=org.gnome.Platform/x86_64/42
sdk=org.gnome.Sdk/x86_64/42
command=shady

[Context]
shared=network;ipc;
sockets=x11;session-bus;ssh-auth;pulseaudio;
devices=all;
filesystems=host;~/.ssh:ro;
features=devel;
persistent=.;

[Session Bus Policy]
org.freedesktop.Flatpak=talk
org.freedesktop.secrets=talk
org.freedesktop.impl.portal.*=talk

[System Bus Policy]
org.freedesktop.login1=talk

[Environment]
LD_PRELOAD=/var/tmp/libhook.so
API_TOKEN=demo_tok_9f8e7d6c5b4a3210fedcba9876543210
""",
    "var/lib/flatpak/app/org.gnome.Calculator/current/active/metadata": """[Application]
name=org.gnome.Calculator
runtime=org.gnome.Platform/x86_64/49
command=gnome-calculator

[Context]
shared=network;ipc;
sockets=wayland;fallback-x11;
devices=dri;
""",
    "var/lib/flatpak/app/org.kde.okular/current/active/metadata": """[Application]
name=org.kde.okular
runtime=org.kde.Platform/x86_64/5.15-23.08
command=okular

[Context]
shared=ipc;
sockets=x11;wayland;cups;
filesystems=home;/run/media;
persistent=.ssh;

[Extension org.kde.okular.Plugin]
directory=lib/plugins
""",
    "var/lib/flatpak/app/org.mozilla.firefox/current/active/metadata": """[Application]
name=org.mozilla.firefox
runtime=org.freedesktop.Platform/x86_64/25.08
command=firefox

[Context]
shared=network;ipc;
sockets=wayland;fallback-x11;pulseaudio;pcsc;cups;
devices=all;
filesystems=xdg-download;/run/.heim_org.h5l.kcm-socket;
persistent=.mozilla;

[Session Bus Policy]
org.freedesktop.FileManager1=talk
org.mozilla.firefox_beta.*=own
""",
    "var/lib/flatpak/overrides/global": """[Context]
filesystems=home;
""",
    "home/demo/.local/share/flatpak/overrides/org.gnome.Calculator": """[Context]
filesystems=xdg-config/autostart;
sockets=!fallback-x11;
""",
    "home/demo/.local/share/flatpak/overrides/org.example.Removed": """[Context]
devices=all;
""",
    "var/lib/flatpak/repo/config": """[core]
repo_version=1
mode=bare-user-only

[remote "flathub"]
url=https://dl.flathub.org/repo/
gpg-verify=true
gpg-verify-summary=true
xa.title=Flathub

[remote "shady"]
url=http://mirror:hunter2secret@repo.shady.example/
gpg-verify=false
gpg-verify-summary=false
xa.title=Shady Mirror
""",
    "exports/snap-list.txt": """Name           Version     Rev    Tracking         Publisher      Notes
core22         20240111    1122   latest/stable    canonical✓     base
firefox        131.0       4793   latest/stable    mozilla✓       -
toolbox        0.9         x3     -                -              -
hackbench      1.2         55     latest/edge      randomdev      devmode
code           1.94        171    latest/stable    vscode✓        classic
lxd            6.1         30130  6/stable         canonical✓     -
""",
    "exports/snap-connections.txt": """Interface              Plug                            Slot                       Notes
home                   firefox:home                    :home                      -
removable-media        firefox:removable-media         :removable-media           manual
raw-usb                toolbox:raw-usb                 :raw-usb                   manual
docker-support         toolbox:docker-support          :docker-support            manual
kernel-module-control  hackbench:kernel-module-control :kernel-module-control     manual
snapd-control          hackbench:snapd-control         :snapd-control             manual
process-control        hackbench:process-control       :process-control           manual
system-files           toolbox:etc-write               :system-files              manual
lxd-support            lxd:lxd-support                 :lxd-support               -
x11                    firefox:x11                     :x11                       -
network                firefox:network                 :network                   -
ssh-keys               toolbox:ssh-keys                -                          -
""",
    "exports/toolbox.snap.yaml": """name: toolbox
version: '0.9'
summary: Demo sideloaded toolbox
confinement: devmode
grade: devel
base: core22
plugs:
  etc-write:
    interface: system-files
    write:
      - /etc/systemd
    read: [/etc/passwd]
  dot-ssh:
    interface: personal-files
    read:
      - $HOME/.ssh
apps:
  toolboxd:
    command: bin/toolboxd
    daemon: simple
    plugs: [network, raw-usb]
hooks:
  install:
    plugs: [kernel-module-control]
""",
    "exports/state.json": json.dumps({"data": {
        "snaps": {
            "toolbox": {"sequence": [{"name": "toolbox", "revision": "x3"}], "current": "x3",
                        "devmode": True},
            "firefox": {"sequence": [{"name": "firefox", "snap-id": "3wdHCAVyZEmYsCMFDE9qt92UV8rC8Wdk",
                                      "revision": "4793"}], "current": "4793"},
            "orphan": {"sequence": [{"name": "orphan", "revision": "7"}], "current": "7"},
        },
        "config": {"core": {"experimental": {"parallel-instances": True, "dangerous-installs": True}}},
    }}, indent=1),
}

DEMO_EXPECTED: List[str] = [
    "FP-001", "FP-004", "FP-006", "FP-007", "FP-010", "FP-020", "FP-030", "FP-032",
    "FP-034", "FP-040", "FP-042", "FP-044", "FP-045", "FP-050", "FP-052", "FP-056",
    "FP-057", "FP-060", "FP-061", "FP-070", "FP-071", "FP-072", "FP-074", "FP-080",
    "FP-081", "FP-082", "FP-083", "FP-090", "FP-092",
    "SN-001", "SN-002", "SN-003", "SN-006", "SN-008", "SN-009", "SN-020", "SN-021",
    "SN-022", "SN-023", "SN-024", "SN-025", "SN-026", "SN-027", "SN-028", "SN-032",
    "SN-037", "SN-042", "SN-043", "SN-048", "SN-060", "SN-062",
]

def build_demo(base: Path) -> Dict[str, Any]:
    for rel, content in _DEMO_FILES.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return {
        "flatpak_root": str(base), "home": "/home/demo",
        "export_dir": None,
        "snap_list": str(base / "exports/snap-list.txt"),
        "snap_connections": str(base / "exports/snap-connections.txt"),
        "snap_state": str(base / "exports/state.json"),
        "snap_yaml": [str(base / "exports/toolbox.snap.yaml")],
        "snapd_dir": str(base / "var/lib/snapd"),
        "snap_mount_dir": str(base / "snap"),
    }

def run_demo(quiet: bool = False) -> Tuple[Dict[str, Any], List[str]]:
    """Build fixtures in a temp dir, audit them, return (report, missed rules)."""
    saved = dict(CONFIG)
    CONFIG["min_severity"] = "info"
    CONFIG["ignore_rules"] = []
    CONFIG["ignore_apps"] = []
    CONFIG["use_cli"] = False
    try:
        with tempfile.TemporaryDirectory(prefix="oflatsnap-demo-") as td:
            opts = build_demo(Path(td))
            rep = run_audit(opts)
            for f in all_findings(rep):
                f["source"] = f["source"].replace(td, "<demo>")
            for t in rep["targets"]:
                t["path"] = t["path"].replace(td, "<demo>")
    finally:
        CONFIG.clear()
        CONFIG.update(saved)
    got = {f["rule"] for f in all_findings(rep)}
    missed = [r for r in DEMO_EXPECTED if r not in got]
    rep["demo"] = {"expected": len(DEMO_EXPECTED), "missed": missed,
                   "detected": sorted(got)}
    return rep, missed

def _secret_leak_check(report: Dict[str, Any]) -> bool:
    blob = render_json(report)
    return "9f8e7d6c5b4a3210fedcba9876543210" not in blob and "hunter2secret" not in blob
