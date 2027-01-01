from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_demo, module_explain, module_exports, module_flatpak, module_full, module_harden, module_rules, module_settings, module_snap
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1", C.GREEN,   "Full Audit",          "Flatpak + Snap on this system"),
    ("2", C.GREEN,   "Flatpak Audit",       "metadata, overrides, remotes, runtimes"),
    ("3", C.GREEN,   "Snap Audit",          "confinement, interfaces, assertions"),
    ("4", C.CYAN,    "Audit Exports",       "offline text exports directory"),
    ("5", C.MAGENTA, "Hardening Templates", "override keyfiles & snap plans"),
    ("6", C.BLUE,    "Rule Catalogue",      "all rules with CWE / ATT&CK"),
    ("7", C.BLUE,    "Explain Rule",        "details & remediation for a rule"),
    ("8", C.MAGENTA, "Demo / Self-test",    "built-in vulnerable fixtures"),
    ("C", C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S", C.YELLOW,  "Settings",            "roots, severity, masking ..."),
    ("A", C.YELLOW,  "About",               "version & scoring model"),
    ("X", C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_full,
    "2": module_flatpak,
    "3": module_snap,
    "4": module_exports,
    "5": module_harden,
    "6": module_rules,
    "7": module_explain,
    "8": module_demo,
    "C": module_compare,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
