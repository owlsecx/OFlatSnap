# OFlatSnap — Flatpak & Snap Sandbox Permission Auditor
# Audits Flatpak and Snap application sandboxes off disk and read-only.
# For Flatpak it parses keyfile metadata, per-app overrides and remotes
# and scores the effective permission set (filesystem, device, socket,
# session/system bus, portals); for Snap it reads snap.yaml and the
# interface connection lists and flags classic confinement, dangerous
# interfaces and auto-connections. Maps findings to CWE and MITRE
# ATT&CK with a score, an A–F grade, hardened override templates and
# TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
