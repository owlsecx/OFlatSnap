from __future__ import annotations

from typing import Any, Dict, List, Set
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Runtime support database (as of 2026-10). Branches below `eol_below`
# are end-of-life; the branch equal to `near_eol` is the oldest still
# supported. Versions compare numerically (e.g. "24.08" → (24, 8)).
RUNTIME_DB: Dict[str, Dict[str, Any]] = {
    "org.gnome.Platform":        {"eol_below": "49",    "near_eol": "49",    "vendor": "GNOME"},
    "org.gnome.Sdk":             {"eol_below": "49",    "near_eol": "49",    "vendor": "GNOME"},
    "org.kde.Platform":          {"eol_below": "6.9",   "near_eol": "6.9",   "vendor": "KDE"},
    "org.kde.Sdk":               {"eol_below": "6.9",   "near_eol": "6.9",   "vendor": "KDE"},
    "org.freedesktop.Platform":  {"eol_below": "25.08", "near_eol": "25.08", "vendor": "Freedesktop SDK"},
    "org.freedesktop.Sdk":       {"eol_below": "25.08", "near_eol": "25.08", "vendor": "Freedesktop SDK"},
    "io.elementary.Platform":    {"eol_below": "8",     "near_eol": "8",     "vendor": "elementary"},
    "org.gtk.Gtk3theme":         {"eol_below": "0",     "near_eol": "",      "vendor": "GTK"},
}

# KDE 5.15-* runtimes are all EOL (Qt 5.15 LTS for Flatpak ended).
_KDE5_EOL_RE = re.compile(r"^5\.15-\d{2}\.\d{2}$")

# App-ID fragments of utilities that should never need network access.
OFFLINE_APP_HINTS: List[str] = [
    "calculator", "gnome.Calculator", "kcalc", "galculator", "qalculate",
    "gnome.Characters", "gnome.font-viewer", "gnome.clocks", "gnome.TextEditor",
    "gedit", "kwrite", "mousepad", "gnome.Loupe", "gnome.eog", "gwenview",
    "gnome.Evince", "gnome.Papers", "okular", "gnome.Baobab", "filelight",
    "gnome.Logs", "gnome.SimpleScan", "gnome.Snapshot", "gnome.Decibels",
    "Gimp", "inkscape", "krita", "mypaint", "pinta", "drawing", "kolourpaint",
    "gnome.FileRoller", "ark", "peazip", "keepassxc", "KeePassXC", "Secrets",
    "gnome.Calendar.Offline", "dconf", "Fontweaver", "gnome.Dictionary.Offline",
    "flameshot", "ksnip", "Ghostwriter", "apostrophe", "marktext",
]

# Home paths whose write access means sandbox escape (code run outside).
ESCAPE_PATHS: List[str] = [
    "~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc", "~/.zprofile",
    "~/.config/fish", "~/.config/autostart", "~/.config/systemd", "~/.config/environment.d",
    "~/.local/bin", "~/bin", "~/.local/share/flatpak", "~/.local/share/applications",
    "~/.config/user-dirs.dirs", "~/.xinitrc", "~/.xsession", "~/.xprofile",
    "~/.pam_environment", "~/.config/plasma-workspace/env", "~/.local/share/dbus-1",
    "xdg-config/autostart", "xdg-config/systemd", "xdg-data/flatpak",
    "xdg-data/applications", "xdg-data/dbus-1", "xdg-config/fish",
]

CREDENTIAL_PATHS: List[str] = [
    "~/.ssh", "~/.gnupg", "~/.aws", "~/.azure", "~/.kube", "~/.docker",
    "~/.config/gcloud", "~/.local/share/keyrings", "~/.password-store",
    "~/.netrc", "~/.git-credentials", "~/.pki", "~/.mozilla", "~/.config/google-chrome",
    "~/.config/chromium", "~/.config/BraveSoftware", "~/.thunderbird",
    "~/.vault-token", "~/.terraform.d", "xdg-data/keyrings", "~/.config/rclone",
]

CONTAINER_SOCKETS: List[str] = [
    "/run/docker.sock", "/var/run/docker.sock", "/run/podman", "xdg-run/podman",
    "xdg-run/docker.sock", "/run/containerd", "/run/user/1000/podman",
]

SENSITIVE_DBUS_SESSION: Dict[str, str] = {
    "org.freedesktop.Flatpak":          "FP-040",
    "org.freedesktop.secrets":          "FP-042",
    "org.gnome.keyring":                "FP-042",
    "org.gnome.keyring.*":              "FP-042",
    "org.kde.kwalletd5":                "FP-042",
    "org.kde.kwalletd6":                "FP-042",
    "org.kde.kwalletd":                 "FP-042",
    "org.freedesktop.systemd1":         "FP-043",
    "org.gnome.Shell":                  "FP-047",
    "org.gnome.Shell.Screenshot":       "FP-047",
    "org.gnome.ScreenSaver":            "FP-047",
    "org.freedesktop.ScreenSaver":      "FP-047",
    "org.kde.KWin":                     "FP-047",
    "org.kde.kglobalaccel":             "FP-047",
    "org.gnome.Mutter.RemoteDesktop":   "FP-047",
    "org.gnome.Mutter.ScreenCast":      "FP-047",
    "org.freedesktop.Notifications":    "FP-048",
}

SENSITIVE_DBUS_SYSTEM: Dict[str, str] = {
    "org.freedesktop.systemd1":         "FP-043",
    "org.freedesktop.login1":           "FP-045",
    "org.freedesktop.PolicyKit1":       "FP-045",
    "org.freedesktop.UDisks2":          "FP-045",
    "org.freedesktop.NetworkManager":   "FP-045",
    "org.freedesktop.PackageKit":       "FP-045",
    "org.freedesktop.Accounts":         "FP-045",
    "org.freedesktop.hostname1":        "FP-045",
    "org.freedesktop.timedate1":        "FP-045",
    "org.freedesktop.fwupd":            "FP-045",
    "org.freedesktop.Flatpak.SystemHelper": "FP-040",
}

TLS_WEAKEN_ENV: Dict[str, str] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": "0",
    "GIT_SSL_NO_VERIFY": "*",
    "PYTHONHTTPSVERIFY": "0",
    "SSL_CERT_FILE": "*",
    "SSL_CERT_DIR": "*",
    "REQUESTS_CA_BUNDLE": "*",
    "CURL_CA_BUNDLE": "*",
    "http_proxy": "*", "https_proxy": "*", "HTTP_PROXY": "*", "HTTPS_PROXY": "*",
    "ALL_PROXY": "*",
}

LINKER_ENV: List[str] = ["LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "GTK_MODULES",
                         "PYTHONPATH", "PERL5LIB", "GIO_EXTRA_MODULES", "QT_PLUGIN_PATH"]

# Snap interfaces → (rule id, base severity override or "")
SNAP_IFACES: Dict[str, str] = {
    "home": "SN-020",
    "removable-media": "SN-021",
    "raw-usb": "SN-022",
    "docker-support": "SN-023",
    "docker": "SN-023",
    "system-files": "SN-024",
    "kernel-module-control": "SN-025",
    "kernel-module-load": "SN-025",
    "snapd-control": "SN-026",
    "process-control": "SN-027",
    "personal-files": "SN-028",
    "block-devices": "SN-029",
    "raw-volume": "SN-029",
    "network-control": "SN-030",
    "firewall-control": "SN-031",
    "x11": "SN-032",
    "ssh-keys": "SN-033",
    "password-manager-service": "SN-034",
    "log-observe": "SN-035",
    "system-observe": "SN-036",
    "hardware-observe": "SN-036",
    "mount-observe": "SN-036",
    "network-observe": "SN-036",
    "lxd-support": "SN-037",
    "kubernetes-support": "SN-037",
    "greengrass-support": "SN-037",
    "microstack-support": "SN-037",
    "multipass-support": "SN-037",
    "shutdown": "SN-038",
    "time-control": "SN-038",
    "timeserver-control": "SN-038",
    "account-control": "SN-039",
    "camera": "SN-040",
    "audio-record": "SN-040",
    "desktop-legacy": "SN-041",
    "hardware-random-control": "SN-045",
    "tpm": "SN-045",
    "u2f-devices": "SN-045",
    "gpio-memory-control": "SN-045",
    "physical-memory-control": "SN-045",
    "physical-memory-observe": "SN-045",
    "fwupd": "SN-046",
    "snap-refresh-control": "SN-046",
    "snap-themes-control": "SN-046",
    "modem-manager": "SN-047",
    "network-manager": "SN-047",
    "bluez": "SN-047",
    "network-bind": "SN-049",
}

# Benign / common interfaces that never produce findings by themselves.
SNAP_BENIGN: Set[str] = {
    "network", "desktop", "wayland", "opengl", "audio-playback", "pulseaudio",
    "unity7", "gsettings", "browser-support", "content", "screen-inhibit-control",
    "upower-observe", "joystick", "mpris", "network-status", "dbus", "cups-control",
    "cups", "avahi-observe", "netlink-audit", "locale-control", "hostname-control",
    "ssh-public-keys", "alsa", "media-hub", "online-accounts-service", "dcdbas-control",
    "removable-media-observe", "accounts-service", "appstream-metadata", "calendar-service",
    "contacts-service", "location-observe", "optical-drive", "pipewire", "polkit",
    "serial-port", "unity8", "upower", "gpg-public-keys", "gpg-keys", "desktop-launch",
    "shared-memory", "system-packages-doc", "home-dir", "cpu-control", "power-control",
    "kvm", "uhid", "fuse-support", "mount-control", "steam-support", "hugepages-control",
    "process-observe", "packagekit-control", "system-source-code", "xilinx-dma",
}

# Interfaces that snapd auto-connects; a "manual" note on others matters.
SNAP_AUTOCONNECT: Set[str] = {
    "home", "network", "desktop", "desktop-legacy", "wayland", "x11", "opengl",
    "audio-playback", "unity7", "gsettings", "browser-support", "network-bind",
    "removable-media-observe", "screen-inhibit-control", "mpris", "upower-observe",
    "content", "joystick", "pulseaudio", "network-status",
}

SNAP_UPGRADE_SEV: Dict[str, str] = {
    "gpg-keys": "high", "kvm": "medium", "mount-control": "high", "polkit": "medium",
    "cpu-control": "medium", "power-control": "medium", "fuse-support": "medium",
    "packagekit-control": "high", "serial-port": "low", "steam-support": "medium",
}

SENSITIVE_HOST_WRITE = ["/etc", "/usr", "/boot", "/root", "/lib", "/bin", "/sbin",
                        "/var/lib", "/var/spool/cron", "/opt", "/srv"]
