from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════


#
# Each rule: id, severity, family, title, CWE, MITRE ATT&CK technique,
# description (why it matters) and remediation (how to fix). Rules are
# referenced by findings; the catalogue drives --list-rules / --explain
# and the SARIF "rules" array.

RULES: Dict[str, Dict[str, str]] = {}

_ATTACK_NAMES: Dict[str, str] = {
    "T1611":     "Escape to Host",
    "T1068":     "Exploitation for Privilege Escalation",
    "T1548":     "Abuse Elevation Control Mechanism",
    "T1552":     "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.004": "Unsecured Credentials: Private Keys",
    "T1555":     "Credentials from Password Stores",
    "T1056.001": "Input Capture: Keylogging",
    "T1113":     "Screen Capture",
    "T1123":     "Audio Capture",
    "T1125":     "Video Capture",
    "T1005":     "Data from Local System",
    "T1025":     "Data from Removable Media",
    "T1083":     "File and Directory Discovery",
    "T1057":     "Process Discovery",
    "T1082":     "System Information Discovery",
    "T1049":     "System Network Connections Discovery",
    "T1546":     "Event Triggered Execution",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1547":     "Boot or Logon Autostart Execution",
    "T1547.006": "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking",
    "T1055.008": "Process Injection: Ptrace System Calls",
    "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
    "T1553":     "Subvert Trust Controls",
    "T1553.004": "Subvert Trust Controls: Install Root Certificate",
    "T1557":     "Adversary-in-the-Middle",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1070.006": "Indicator Removal: Timestomp",
    "T1529":     "System Shutdown/Reboot",
    "T1136":     "Create Account",
    "T1098":     "Account Manipulation",
    "T1041":     "Exfiltration Over C2 Channel",
    "T1052":     "Exfiltration Over Physical Medium",
    "T1200":     "Hardware Additions",
    "T1610":     "Deploy Container",
    "T1021":     "Remote Services",
    "T1559":     "Inter-Process Communication",
    "T1559.001": "Inter-Process Communication: Component Object Model / D-Bus",
    "T1654":     "Log Enumeration",
    "T1027":     "Obfuscated Files or Information",
    "T1609":     "Container Administration Command",
}

_CWE_NAMES: Dict[str, str] = {
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-269": "Improper Privilege Management",
    "CWE-272": "Least Privilege Violation",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-284": "Improper Access Control",
    "CWE-285": "Improper Authorization",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-668": "Exposure of Resource to Wrong Sphere",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-494": "Download of Code Without Integrity Check",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-426": "Untrusted Search Path",
    "CWE-427": "Uncontrolled Search Path Element",
    "CWE-653": "Improper Isolation or Compartmentalization",
    "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
    "CWE-912": "Hidden Functionality",
    "CWE-1188": "Initialization of a Resource with an Insecure Default",
    "CWE-16":  "Configuration",
    "CWE-20":  "Improper Input Validation",
}

def _r(rid: str, sev: str, family: str, title: str, cwe: str, attack: str,
       desc: str, fix: str) -> None:
    RULES[rid] = {
        "id": rid, "severity": sev, "family": family, "title": title,
        "cwe": cwe, "attack": attack, "description": desc, "remediation": fix,
    }

# ── Flatpak: filesystem access ───────────────────────────────────
_r("FP-001", "critical", "flatpak-fs", "Full host filesystem access (filesystems=host)", "CWE-250", "T1611",
   "The app can read and write almost every file on the host, including other users' data "
   "reachable by your UID, dotfiles and autostart entries. The sandbox is effectively disabled.",
   "Remove 'host' and grant only the portal (FileChooser) or a narrow path: "
   "flatpak override --user --nofilesystem=host <app>")
_r("FP-002", "critical", "flatpak-fs", "Host OS directories exposed (filesystems=host-os)", "CWE-668", "T1611",
   "host-os maps /usr, /bin, /lib and friends into the sandbox at /run/host. It exposes the "
   "host's binaries and libraries and widens the attack surface for sandbox escape.",
   "flatpak override --user --nofilesystem=host-os <app>")
_r("FP-003", "high", "flatpak-fs", "Host /etc exposed (filesystems=host-etc)", "CWE-200", "T1082",
   "host-etc lets the app read /etc on the host: user lists, network configuration, "
   "service secrets with weak permissions and other system configuration.",
   "flatpak override --user --nofilesystem=host-etc <app>")
_r("FP-004", "high", "flatpak-fs", "Read/write access to entire home directory (filesystems=home)",
   "CWE-732", "T1546.004",
   "Write access to $HOME lets a compromised app plant ~/.bashrc, ~/.profile, "
   "~/.config/autostart or ~/.local/share/flatpak/overrides entries — a reliable sandbox escape.",
   "Replace with xdg-documents / xdg-download or use portals; at minimum add ':ro'. "
   "flatpak override --user --nofilesystem=home <app>")
_r("FP-005", "medium", "flatpak-fs", "Read-only access to entire home directory (filesystems=home:ro)",
   "CWE-200", "T1552.001",
   "Even read-only, home access exposes SSH keys, browser profiles, password databases and "
   "cloud credentials to the app.",
   "Grant only the XDG directories the app needs, or rely on the document portal.")
_r("FP-006", "critical", "flatpak-fs", "Write access to sandbox escape paths", "CWE-732", "T1547",
   "The app can write to locations that control code executed outside the sandbox "
   "(~/.bashrc, ~/.profile, ~/.config/autostart, ~/.config/systemd, ~/.local/bin, "
   "~/.local/share/flatpak). Writing there escapes the sandbox on next login.",
   "Remove the grant: flatpak override --user --nofilesystem=<path> <app>")
_r("FP-007", "high", "flatpak-fs", "Access to credential stores (~/.ssh, ~/.gnupg, keyrings, cloud CLIs)",
   "CWE-522", "T1552.004",
   "The app can read private keys or credential caches (~/.ssh, ~/.gnupg, ~/.aws, ~/.kube, "
   "~/.docker, ~/.local/share/keyrings, ~/.password-store).",
   "Remove the filesystem grant; use socket=ssh-auth / gpg-agent only if strictly required.")
_r("FP-008", "high", "flatpak-fs", "Access to raw device tree or root paths (/, /dev, /sys, /proc)",
   "CWE-668", "T1611",
   "Granting '/', /dev, /sys or /proc exposes host kernel interfaces and devices.",
   "Remove the filesystem entry; use device= grants (dri) for GPU access instead.")
_r("FP-009", "medium", "flatpak-fs", "Write access to xdg-config / xdg-data (shared host config)",
   "CWE-732", "T1546",
   "xdg-config and xdg-data map host ~/.config and ~/.local/share; write access lets the app "
   "tamper with other apps' configuration, including autostart and MIME handlers.",
   "Restrict to a sub-directory (xdg-config/<app>) or add ':ro'.")
_r("FP-010", "medium", "flatpak-fs", "Removable media / mount points exposed (/media, /run/media, /mnt)",
   "CWE-668", "T1025",
   "The app can read and write any USB stick or mounted volume — a data-theft and "
   "malware-spreading vector.",
   "Use the FileChooser portal; flatpak override --user --nofilesystem=/run/media <app>")
_r("FP-011", "medium", "flatpak-fs", "Host runtime directory exposed (xdg-run broad / /run)", "CWE-668", "T1559",
   "Broad xdg-run or /run access exposes sockets of other services (docker.sock, "
   "dbus, pipewire, systemd user bus) that bypass Flatpak's filtering.",
   "Grant only the specific socket path the app needs, e.g. xdg-run/pipewire-0.")
_r("FP-012", "low", "flatpak-fs", "Download directory write access (xdg-download)", "CWE-276", "T1005",
   "Common and usually legitimate, but a compromised app can drop files users may execute.",
   "Consider ':ro' or the FileChooser portal if the app does not save downloads.")
_r("FP-013", "medium", "flatpak-fs", "Filesystem grant with ':create' on host path", "CWE-276", "T1546",
   "':create' makes Flatpak create the path on the host if it does not exist, letting the "
   "app shape host directory layout.",
   "Drop ':create' and pre-create only the directory the app actually needs.")
_r("FP-014", "high", "flatpak-fs", "Access to /var/lib/flatpak or Flatpak override directories", "CWE-732", "T1611",
   "Write access to Flatpak's own state or overrides lets the app grant itself or other apps "
   "arbitrary permissions.",
   "Remove the grant immediately and inspect overrides for tampering.")
_r("FP-015", "high", "flatpak-fs", "Access to container runtime sockets (docker / podman)", "CWE-250", "T1610",
   "Access to docker.sock or podman sockets is equivalent to root (or full-user) code execution "
   "on the host.",
   "Remove the filesystem grant to the container runtime socket.")
_r("FP-016", "low", "flatpak-fs", "Broad XDG directory write access (documents / pictures / music / videos)",
   "CWE-276", "T1005",
   "Usually legitimate; review whether write is needed or ':ro' suffices.",
   "Use ':ro' or the document portal where possible.")

# ── Flatpak: devices ─────────────────────────────────────────────
_r("FP-020", "high", "flatpak-device", "All devices exposed (devices=all)", "CWE-250", "T1200",
   "devices=all exposes every node in /dev — webcams, microphones, USB, input devices, "
   "/dev/kvm and serial ports.",
   "Use devices=dri for GPU; flatpak override --user --nodevice=all --device=dri <app>")
_r("FP-021", "medium", "flatpak-device", "KVM device exposed (devices=kvm)", "CWE-250", "T1611",
   "/dev/kvm grants hardware virtualization; a kernel KVM bug becomes a host escape path.",
   "Only grant to virtualization tools that need it.")
_r("FP-022", "low", "flatpak-device", "Shared memory device (devices=shm)", "CWE-668", "T1559",
   "/dev/shm sharing lets the app exchange data with host processes outside the sandbox.",
   "Prefer features=per-app-dev-shm or remove the grant.")
_r("FP-023", "medium", "flatpak-device", "Input devices exposed (devices=input)", "CWE-668", "T1056.001",
   "/dev/input exposure allows reading raw keyboard and mouse events — keylogging.",
   "Remove devices=input unless the app is a game controller tool.")
_r("FP-024", "medium", "flatpak-device", "USB devices exposed (devices=usb)", "CWE-668", "T1200",
   "Raw USB access lets the app talk to any USB device, including security keys and storage.",
   "Restrict with --usb=<vendor>:<product> enumerables (Flatpak ≥1.15.11) or remove.")

# ── Flatpak: sockets ─────────────────────────────────────────────
_r("FP-030", "high", "flatpak-socket", "X11 socket without Wayland fallback (sockets=x11)", "CWE-653", "T1056.001",
   "X11 has no client isolation: any X client can keylog, screenshot and inject input into "
   "every other window. Without wayland, the app always runs on X11.",
   "Use sockets=wayland;fallback-x11; — flatpak override --user --nosocket=x11 "
   "--socket=fallback-x11 --socket=wayland <app>")
_r("FP-031", "info", "flatpak-socket", "X11 fallback with Wayland (fallback-x11)", "CWE-653", "T1113",
   "Good practice: X11 is only used when no Wayland compositor is available.",
   "No action needed.")
_r("FP-032", "critical", "flatpak-socket", "Unfiltered D-Bus session bus (sockets=session-bus)",
   "CWE-284", "T1559.001",
   "Full session-bus access bypasses xdg-dbus-proxy filtering: the app can call "
   "org.freedesktop.Flatpak, systemd --user, keyrings and any desktop service — a "
   "trivial sandbox escape.",
   "flatpak override --user --nosocket=session-bus <app> and add explicit --talk-name entries.")
_r("FP-033", "high", "flatpak-socket", "Unfiltered D-Bus system bus (sockets=system-bus)", "CWE-284", "T1068",
   "The app can talk to any system service (systemd, NetworkManager, udisks, PolicyKit, "
   "packagekit) and exploit polkit misconfigurations.",
   "flatpak override --user --nosocket=system-bus <app>; use --system-talk-name for specific names.")
_r("FP-034", "high", "flatpak-socket", "SSH agent socket exposed (sockets=ssh-auth)", "CWE-522", "T1552.004",
   "The app can use every key loaded into ssh-agent to authenticate to remote hosts.",
   "Remove ssh-auth unless the app is an SSH client; use agent confirmation (ssh-add -c).")
_r("FP-035", "medium", "flatpak-socket", "GPG agent socket exposed (sockets=gpg-agent)", "CWE-522", "T1552.004",
   "The app can request signatures/decryption from your gpg-agent.",
   "Remove gpg-agent unless required; configure pinentry confirmation.")
_r("FP-036", "medium", "flatpak-socket", "Smart-card daemon exposed (sockets=pcsc)", "CWE-668", "T1552",
   "Access to pcscd lets the app use smart cards / YubiKeys present in the system.",
   "Remove pcsc unless the app is a smart-card tool.")
_r("FP-037", "low", "flatpak-socket", "CUPS printing socket exposed (sockets=cups)", "CWE-668", "T1005",
   "Direct CUPS access bypasses the print portal and exposes printer queues.",
   "Prefer the Print portal; remove sockets=cups.")
_r("FP-038", "low", "flatpak-socket", "PulseAudio socket (microphone access)", "CWE-668", "T1123",
   "PulseAudio access implies microphone capture without a portal prompt.",
   "Acceptable for media apps; remove for apps that do not handle audio.")
_r("FP-039", "info", "flatpak-socket", "Inherit Wayland security context (inherit-wayland-socket)",
   "CWE-653", "T1113",
   "The app inherits the parent's Wayland socket instead of a sandboxed security context.",
   "Remove inherit-wayland-socket unless the app is a nested compositor.")

# ── Flatpak: D-Bus names ─────────────────────────────────────────
_r("FP-040", "critical", "flatpak-dbus", "Sandbox escape via org.freedesktop.Flatpak (flatpak-spawn --host)",
   "CWE-269", "T1611",
   "talk-name=org.freedesktop.Flatpak gives access to the Development interface: "
   "'flatpak-spawn --host' runs arbitrary commands on the host, unsandboxed.",
   "flatpak override --user --no-talk-name=org.freedesktop.Flatpak <app>")
_r("FP-041", "high", "flatpak-dbus", "Wildcard D-Bus talk/own name", "CWE-284", "T1559.001",
   "A wildcard (e.g. org.freedesktop.*, org.kde.*) grants access to many services, "
   "including unexpected privileged ones.",
   "Replace wildcards with the exact bus names the app needs.")
_r("FP-042", "high", "flatpak-dbus", "Access to secret / keyring services", "CWE-522", "T1555",
   "Direct access to org.freedesktop.secrets / org.gnome.keyring / org.kde.kwalletd "
   "can expose every secret in the user's keyring, not only the app's own.",
   "Use the Secret portal (org.freedesktop.portal.Secret) instead of direct keyring access.")
_r("FP-043", "high", "flatpak-dbus", "Access to systemd (org.freedesktop.systemd1)", "CWE-269", "T1543.002",
   "systemd1 lets the app start transient units outside the sandbox — a host code-execution path.",
   "flatpak override --user --no-talk-name=org.freedesktop.systemd1 <app>")
_r("FP-044", "high", "flatpak-dbus", "Portal implementation bypass (org.freedesktop.impl.portal.*)",
   "CWE-693", "T1548",
   "Talking to backend portal implementations bypasses the user-facing permission dialogs.",
   "Talk only to org.freedesktop.portal.* frontends.")
_r("FP-045", "medium", "flatpak-dbus", "Privileged system-bus names (login1, PolicyKit, UDisks, NetworkManager)",
   "CWE-269", "T1548",
   "These services can mount disks, change networks, suspend/power-off or request elevation.",
   "Remove --system-talk-name for privileged services unless essential.")
_r("FP-046", "medium", "flatpak-dbus", "Owns well-known bus names outside its own namespace", "CWE-284", "T1557",
   "Owning names outside the app ID namespace allows impersonating other services "
   "(e.g. notification daemons, MPRIS players, keyrings).",
   "Restrict own-name to the app ID prefix.")
_r("FP-047", "medium", "flatpak-dbus", "Screen / input control services (org.gnome.Shell, kwin, ScreenSaver)",
   "CWE-668", "T1113",
   "Direct compositor/shell interfaces can take screenshots, inject input or unlock sessions.",
   "Use the Screenshot / ScreenCast / RemoteDesktop portals instead.")
_r("FP-048", "low", "flatpak-dbus", "Access to org.freedesktop.Notifications directly", "CWE-693", "T1559.001",
   "Direct notifications bypass the Notification portal; low risk, mostly UX spoofing.",
   "Use org.freedesktop.portal.Notification.")
_r("FP-049", "high", "flatpak-dbus", "Access to org.freedesktop.portal.Flatpak with host-command intent",
   "CWE-269", "T1611",
   "Combined with filesystem or devel grants the app may escalate via sub-sandbox tricks "
   "(historic CVE-2021-21261 class).",
   "Keep Flatpak updated (≥1.10.0) and remove unnecessary grants.")

# ── Flatpak: shared / features / env / persist ───────────────────
_r("FP-050", "medium", "flatpak-share", "Network access on an app expected to be offline", "CWE-272", "T1041",
   "An offline utility (calculator, viewer, editor) has shared=network. A compromised or "
   "malicious build could exfiltrate local data.",
   "flatpak override --user --unshare=network <app>")
_r("FP-051", "low", "flatpak-share", "Host IPC namespace shared (shared=ipc)", "CWE-653", "T1559",
   "shared=ipc is needed for X11 MIT-SHM; it weakens isolation of SysV IPC.",
   "Drop ipc when the app runs on Wayland only.")
_r("FP-052", "high", "flatpak-feature", "Development feature enabled (features=devel, ptrace)",
   "CWE-250", "T1055.008",
   "features=devel allows ptrace and perf syscalls inside the sandbox; with other grants it "
   "eases process injection.",
   "flatpak override --user --disallow=devel <app>")
_r("FP-053", "low", "flatpak-feature", "Multi-arch execution enabled (features=multiarch)", "CWE-693", "T1027",
   "Allows executing 32-bit / foreign-arch binaries, enlarging seccomp attack surface.",
   "Disallow unless needed: flatpak override --user --disallow=multiarch <app>")
_r("FP-054", "low", "flatpak-feature", "Bluetooth sockets enabled (features=bluetooth)", "CWE-668", "T1200",
   "AF_BLUETOOTH sockets let the app talk to nearby devices.",
   "flatpak override --user --disallow=bluetooth <app>")
_r("FP-055", "medium", "flatpak-feature", "CAN bus sockets enabled (features=canbus)", "CWE-668", "T1200",
   "AF_CAN sockets give access to vehicle / industrial CAN buses.",
   "flatpak override --user --disallow=canbus <app>")
_r("FP-056", "high", "flatpak-env", "Dynamic linker hijack variable in environment (LD_PRELOAD / LD_LIBRARY_PATH)",
   "CWE-427", "T1574.006",
   "Setting LD_PRELOAD/LD_LIBRARY_PATH in metadata or overrides loads code from a "
   "potentially writable path.",
   "Remove the variable: flatpak override --user --unset-env=LD_PRELOAD <app>")
_r("FP-057", "high", "flatpak-env", "Secret value stored in Flatpak environment", "CWE-798", "T1552.001",
   "Environment variables in metadata/overrides are world-readable files; secrets there leak.",
   "Remove the variable and use the Secret portal or an app-private config file.")
_r("FP-058", "medium", "flatpak-env", "Proxy / TLS trust override in environment", "CWE-345", "T1557",
   "Variables such as SSL_CERT_FILE, NODE_TLS_REJECT_UNAUTHORIZED=0, http_proxy redirect or "
   "weaken TLS validation.",
   "Remove TLS-weakening variables.")
_r("FP-060", "high", "flatpak-persist", "Persist covers the whole home (persistent=.)", "CWE-668", "T1005",
   "persistent=. bind-mounts the per-app data dir over all of $HOME, confusing isolation and "
   "frequently combined with home access.",
   "Persist only specific app directories, e.g. persistent=.myapp")
_r("FP-061", "high", "flatpak-persist", "Persist path targets sensitive dotfiles (.ssh, .gnupg, .config)",
   "CWE-522", "T1552.004",
   "Persisting sensitive host dotfile names makes credentials end up in ~/.var/app with "
   "unclear lifecycle and backup exposure.",
   "Remove persistent entries for credential directories.")
_r("FP-062", "medium", "flatpak-persist", "Persist path is absolute or escapes with '..'", "CWE-20", "T1083",
   "persistent= must be relative to $HOME; absolute or '..' paths are invalid and indicate "
   "tampering or misconfiguration.",
   "Fix the persistent= entry to a simple relative name.")

# ── Flatpak: overrides ───────────────────────────────────────────
_r("FP-070", "critical", "flatpak-override", "Global override weakens every Flatpak app", "CWE-1188", "T1562.001",
   "An entry in overrides/global grants a dangerous permission (host fs, session-bus, "
   "org.freedesktop.Flatpak, devices=all) to ALL installed apps.",
   "Remove the global override: flatpak override --reset (review first) or edit overrides/global.")
_r("FP-071", "medium", "flatpak-override", "Override widens app permissions beyond its manifest",
   "CWE-269", "T1548",
   "A local override grants a permission the upstream manifest did not request.",
   "Review the override; remove it with flatpak override --user --reset <app> if unexpected.")
_r("FP-072", "info", "flatpak-override", "Override restricts app permissions (hardening present)",
   "CWE-272", "T1562.001",
   "An override removes permissions — good hardening.",
   "No action needed.")
_r("FP-073", "medium", "flatpak-override", "Override file writable by non-owner", "CWE-732", "T1562.001",
   "Override files that are group/world-writable allow other users to grant permissions.",
   "chmod 0644 the override file and ensure root/user ownership.")
_r("FP-074", "low", "flatpak-override", "Orphan override (no matching installed app)", "CWE-16", "T1546",
   "An override exists for an app that is not installed; it will silently apply if the app "
   "is later installed.",
   "Remove stale overrides.")

# ── Flatpak: remotes / runtimes ──────────────────────────────────
_r("FP-080", "critical", "flatpak-remote", "Remote without GPG verification (gpg-verify=false)",
   "CWE-347", "T1195.002",
   "Commits from this remote are not signature-checked. A network attacker or compromised "
   "mirror can push arbitrary code that runs on every update.",
   "flatpak remote-modify --gpg-verify --gpg-import=<key> <remote>")
_r("FP-081", "high", "flatpak-remote", "Remote summary not verified (gpg-verify-summary=false)",
   "CWE-345", "T1195.002",
   "Unsigned summaries allow downgrade / freeze attacks and ref redirection.",
   "flatpak remote-modify --gpg-verify-summary <remote> (or use collection-ids).")
_r("FP-082", "high", "flatpak-remote", "Remote uses plain HTTP", "CWE-319", "T1557",
   "Metadata travels in cleartext; combined with weak verification it enables MITM.",
   "Switch to an https:// URL: flatpak remote-modify --url=https://... <remote>")
_r("FP-083", "high", "flatpak-remote", "Credentials embedded in remote URL", "CWE-522", "T1552.001",
   "repo/config is readable by all users; embedded basic-auth credentials leak.",
   "Remove credentials from the URL and use an authenticator (Flatpak ≥1.7).")
_r("FP-084", "low", "flatpak-remote", "Disabled remote still configured", "CWE-16", "T1195.002",
   "A disabled remote can be re-enabled silently; remove unused remotes.",
   "flatpak remote-delete <remote>")
_r("FP-085", "medium", "flatpak-remote", "Remote filter missing on third-party remote", "CWE-829", "T1195.002",
   "Third-party remotes can serve runtimes that shadow trusted ones; filters limit what "
   "can be installed from them.",
   "Add a filter file: flatpak remote-modify --filter=<file> <remote>")
_r("FP-090", "high", "flatpak-runtime", "End-of-life runtime", "CWE-1104", "T1068",
   "The runtime no longer receives security updates; libraries such as glibc, OpenSSL, "
   "WebKit and Mesa accumulate unpatched CVEs.",
   "Update the app to a version built on a supported runtime or uninstall it; "
   "run flatpak uninstall --unused afterwards.")
_r("FP-091", "low", "flatpak-runtime", "Runtime declaration missing or unparseable", "CWE-20", "T1195.002",
   "Metadata without a valid runtime= line cannot be checked for support status.",
   "Reinstall the app from a trusted remote.")
_r("FP-092", "info", "flatpak-runtime", "Runtime approaching end of life", "CWE-1104", "T1068",
   "The runtime branch is the oldest still-supported release and will be EOL soon.",
   "Plan an update to the newest runtime branch.")
_r("FP-093", "medium", "flatpak-app", "Metadata file writable by non-owner", "CWE-732", "T1562.001",
   "A group/world-writable metadata file lets other users change the app's permissions.",
   "Reinstall the app or chmod 0644 the metadata file.")
_r("FP-094", "info", "flatpak-app", "Extension point with broad permissions", "CWE-829", "T1195.002",
   "Extensions run with the app's permissions; untrusted extensions inherit them.",
   "Install extensions only from trusted remotes.")

# ── Snap: confinement & install mode ─────────────────────────────
_r("SN-001", "critical", "snap-confinement", "Snap installed in devmode", "CWE-693", "T1611",
   "devmode disables AppArmor/seccomp enforcement: violations are only logged. The snap "
   "runs effectively unconfined.",
   "snap remove <snap> && snap install <snap> (without --devmode); report to publisher.")
_r("SN-002", "high", "snap-confinement", "Classic (unconfined) snap", "CWE-250", "T1611",
   "Classic snaps run without a sandbox, with full access to the system like a traditional "
   "package. Trust rests entirely on the publisher.",
   "Prefer strictly confined alternatives; keep classic snaps only from verified publishers.")
_r("SN-003", "critical", "snap-confinement", "Sideloaded snap (--dangerous, unsigned 'x' revision)",
   "CWE-494", "T1195.002",
   "Revisions starting with 'x' were installed with --dangerous: no store signature, no "
   "assertion, no automatic security updates.",
   "Reinstall from the store or sign with a brand store; snap remove <snap> --revision=xN")
_r("SN-004", "high", "snap-confinement", "Snap installed in try mode", "CWE-494", "T1195.002",
   "'snap try' mounts an unpacked directory that can be modified at any time without signature.",
   "Remove the try-mode snap; install a signed build.")
_r("SN-005", "medium", "snap-confinement", "Jailmode override", "CWE-16", "T1562.001",
   "jailmode forces strict confinement on a devmode snap; often a sign of debugging leftovers.",
   "Install the strict release instead.")
_r("SN-006", "high", "snap-assert", "Unsigned / missing snap assertions", "CWE-347", "T1553",
   "No snap-declaration or snap-revision assertion was found for this snap; its integrity and "
   "publisher cannot be verified.",
   "snap known snap-revision snap-id=<id>; reinstall from the store if missing.")
_r("SN-007", "low", "snap-assert", "Publisher not verified (no ✓ / ** badge)", "CWE-345", "T1195.002",
   "The publisher identity is not verified by the store.",
   "Prefer snaps from verified or starred publishers; review the source.")
_r("SN-008", "medium", "snap-confinement", "Snap grade 'devel'", "CWE-16", "T1195.002",
   "grade: devel snaps are not production quality and cannot be released to stable.",
   "Track a stable channel build with grade: stable.")
_r("SN-009", "low", "snap-confinement", "Tracking edge/beta channel", "CWE-1104", "T1195.002",
   "Pre-release channels receive less review and may ship debugging grants.",
   "snap refresh --stable <snap>")
_r("SN-010", "info", "snap-confinement", "Disabled snap revision present", "CWE-16", "T1546",
   "Disabled snaps keep their data and can be re-enabled.",
   "snap remove <snap> if no longer needed.")

# ── Snap: interfaces ─────────────────────────────────────────────
_r("SN-020", "medium", "snap-iface", "home interface connected", "CWE-732", "T1005",
   "Read/write access to non-hidden files in $HOME (and with 'all' hidden via read: all).",
   "snap disconnect <snap>:home")
_r("SN-021", "medium", "snap-iface", "removable-media interface connected", "CWE-668", "T1025",
   "Access to /media, /run/media and /mnt — every USB stick and mounted volume.",
   "snap disconnect <snap>:removable-media")
_r("SN-022", "high", "snap-iface", "raw-usb interface connected", "CWE-250", "T1200",
   "Raw access to all USB devices, including security keys, storage and HID.",
   "snap disconnect <snap>:raw-usb")
_r("SN-023", "critical", "snap-iface", "docker-support interface connected", "CWE-250", "T1611",
   "docker-support grants near-unconfined privileges required to run containers; equivalent "
   "to root.",
   "Only connect for the official docker snap: snap disconnect <snap>:docker-support")
_r("SN-024", "high", "snap-iface", "system-files interface connected", "CWE-668", "T1552.001",
   "Grants access to specific host paths outside the snap (e.g. /etc, /var); scope depends on "
   "the plug attributes.",
   "Review the read/write paths; snap disconnect <snap>:<plug>")
_r("SN-025", "critical", "snap-iface", "kernel-module-control interface connected", "CWE-250", "T1547.006",
   "Lets the snap insert/remove kernel modules — full kernel code execution.",
   "snap disconnect <snap>:kernel-module-control")
_r("SN-026", "critical", "snap-iface", "snapd-control interface connected", "CWE-269", "T1548",
   "snapd-control can install snaps, connect interfaces and manage the system — equivalent "
   "to root.",
   "snap disconnect <snap>:snapd-control")
_r("SN-027", "high", "snap-iface", "process-control interface connected", "CWE-269", "T1057",
   "Can signal/kill any process and change scheduling/priorities system-wide.",
   "snap disconnect <snap>:process-control")
_r("SN-028", "high", "snap-iface", "personal-files interface connected", "CWE-522", "T1552.001",
   "Grants access to hidden files in $HOME (e.g. ~/.ssh, ~/.config) as declared by the plug.",
   "Review the declared paths; snap disconnect <snap>:<plug>")
_r("SN-029", "critical", "snap-iface", "block-devices / raw-volume interface connected", "CWE-250", "T1005",
   "Raw block device access bypasses filesystem permissions entirely.",
   "snap disconnect <snap>:block-devices")
_r("SN-030", "high", "snap-iface", "network-control interface connected", "CWE-269", "T1557",
   "Reconfigure networking, routes, namespaces and sniff traffic.",
   "snap disconnect <snap>:network-control")
_r("SN-031", "high", "snap-iface", "firewall-control interface connected", "CWE-269", "T1562.004",
   "Modify netfilter rules — disable or bypass host firewall.",
   "snap disconnect <snap>:firewall-control")
_r("SN-032", "medium", "snap-iface", "x11 interface connected", "CWE-653", "T1056.001",
   "X11 offers no isolation between clients — keylogging and screen capture of other apps.",
   "Prefer wayland; snap disconnect <snap>:x11 when the app supports Wayland.")
_r("SN-033", "high", "snap-iface", "ssh-keys interface connected", "CWE-522", "T1552.004",
   "Read access to ~/.ssh private keys.",
   "snap disconnect <snap>:ssh-keys; use ssh-public-keys or ssh-agent.")
_r("SN-034", "high", "snap-iface", "password-manager-service interface connected", "CWE-522", "T1555",
   "Access to the user's keyring secrets of all applications.",
   "snap disconnect <snap>:password-manager-service")
_r("SN-035", "medium", "snap-iface", "log-observe interface connected", "CWE-200", "T1654",
   "Read system logs, which commonly contain sensitive data.",
   "snap disconnect <snap>:log-observe")
_r("SN-036", "low", "snap-iface", "system-observe / hardware-observe / mount-observe connected", "CWE-200", "T1082",
   "Enumerate processes, hardware or mounts; reconnaissance value.",
   "Disconnect if not needed.")
_r("SN-037", "critical", "snap-iface", "Privileged container interfaces (lxd-support, kubernetes-support, greengrass-support, microstack-support)",
   "CWE-250", "T1609",
   "These interfaces grant essentially unconfined access for container orchestration.",
   "Connect only for the official publisher snaps.")
_r("SN-038", "medium", "snap-iface", "shutdown / time-control / timeserver-control connected", "CWE-269", "T1529",
   "Power off/reboot the system or change system time (log tampering).",
   "Disconnect if not needed.")
_r("SN-039", "high", "snap-iface", "account-control interface connected", "CWE-269", "T1136",
   "Add/remove users and change passwords.",
   "snap disconnect <snap>:account-control")
_r("SN-040", "medium", "snap-iface", "camera / audio-record interface connected", "CWE-668", "T1125",
   "Capture video or audio without further prompts.",
   "Disconnect when not using the feature.")
_r("SN-041", "medium", "snap-iface", "desktop-legacy interface connected", "CWE-653", "T1056.001",
   "Legacy desktop access (accessibility bus, input methods) allows observing other apps.",
   "snap disconnect <snap>:desktop-legacy")
_r("SN-042", "high", "snap-iface", "Dangerous interface connected manually", "CWE-269", "T1548",
   "A high-risk interface that is not auto-connected was connected by an administrator "
   "('manual' note). Confirm this is intentional.",
   "snap disconnect <plug> if not intended; document justification.")
_r("SN-043", "critical", "snap-iface", "system-files grants write to sensitive host paths", "CWE-732", "T1546",
   "The system-files plug declares write access to /etc, /usr, /boot, /root or similar.",
   "Reject the plug; snap disconnect <snap>:<plug>")
_r("SN-044", "high", "snap-iface", "home plug requests read: all (hidden dotfiles)", "CWE-522", "T1552.001",
   "home with read: all allows reading ~/.ssh, ~/.gnupg etc.",
   "Install without that plug or disconnect home.")
_r("SN-045", "high", "snap-iface", "hardware-random / tpm / u2f-devices / gpio-memory-control raw hardware",
   "CWE-250", "T1200",
   "Raw security hardware access (TPM, physical GPIO memory) enables key abuse or "
   "privileged hardware manipulation.",
   "Disconnect unless the snap is a hardware utility.")
_r("SN-046", "high", "snap-iface", "fwupd / snap-refresh-control / snap-themes-control system management",
   "CWE-269", "T1548",
   "Management interfaces affecting firmware or snap refresh behaviour.",
   "Disconnect unless provided by the system vendor.")
_r("SN-047", "medium", "snap-iface", "modem-manager / network-manager / bluez control", "CWE-269", "T1557",
   "Manage network devices, Wi-Fi credentials, Bluetooth pairing.",
   "Disconnect if not needed.")
_r("SN-048", "critical", "snap-iface", "Interface connected for a devmode or sideloaded snap", "CWE-693", "T1611",
   "Unconfined/unsigned snaps combined with dangerous interfaces compound the risk.",
   "Remove the snap or reinstall a signed, strictly confined build.")
_r("SN-049", "low", "snap-iface", "network-bind interface on a desktop app", "CWE-272", "T1021",
   "Listening sockets on a GUI app widen the remote attack surface.",
   "snap disconnect <snap>:network-bind if not a server.")
_r("SN-050", "medium", "snap-iface", "Unknown / custom interface connected", "CWE-16", "T1559",
   "Interface is not in the OFlatSnap database; review its policy manually "
   "(snap interface <name>).",
   "Review: snap interface <name> --attrs")

# ── Snap: system state ───────────────────────────────────────────
_r("SN-060", "high", "snap-system", "snapd state permits unasserted installs (experimental flags)",
   "CWE-1188", "T1553",
   "Experimental/system options weaken store trust (e.g. allowing unsigned snaps by policy).",
   "Revert: snap unset system experimental.<flag>")
_r("SN-061", "medium", "snap-system", "snap.yaml writable by non-owner", "CWE-732", "T1562.001",
   "snap.yaml or snap directories writable by others indicate tampering (squashfs is read-only).",
   "Investigate; reinstall the snap.")
_r("SN-062", "medium", "snap-system", "Snap declares install hook with broad plugs", "CWE-250", "T1546",
   "Hooks run as root at install/refresh time with the plugs they declare.",
   "Review hooks in snap.yaml.")
_r("SN-063", "low", "snap-system", "Snap declares daemon running as root", "CWE-250", "T1543.002",
   "Snap daemons run as root unless daemon-scope/user is set; review confinement.",
   "Prefer daemon-scope: user or a dedicated snap_daemon user.")

# ── General ──────────────────────────────────────────────────────
_r("GEN-001", "info", "general", "No Flatpak installation data found", "CWE-16", "T1082",
   "No metadata files or exports were found under the configured roots.",
   "Pass --flatpak-root / --metadata / --export-dir to point at exports.")
_r("GEN-002", "info", "general", "No Snap installation data found", "CWE-16", "T1082",
   "No snap list / connections exports or snap.yaml files were found.",
   "Pass --snap-list / --snap-connections / --snapd-dir.")
_r("GEN-003", "low", "general", "Input file unreadable (permission denied)", "CWE-16", "T1083",
   "Some files could not be read; run with sufficient privileges or provide exports.",
   "Re-run as the owning user / root, or use text exports.")
_r("GEN-004", "low", "general", "Malformed metadata / keyfile", "CWE-20", "T1027",
   "A keyfile could not be parsed; it may be corrupted or tampered with.",
   "Reinstall the affected app.")
