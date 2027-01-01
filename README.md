<h1 align="center">🦉 OFlatSnap</h1>

<p align="center"><b>Flatpak &amp; Snap Sandbox Permission Auditor</b><br/>
Flatpak · overrides · remotes · Snap · interfaces · confinement · effective-permission scoring</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFlatSnap/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY.** Audit only systems you own or are
> explicitly permitted to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OFlatSnap audits Flatpak and Snap application sandboxes from their metadata on
disk, strictly offline and read-only. For **Flatpak** it parses the keyfile
metadata, per-app overrides and configured remotes, then scores the *effective*
permission set — filesystem access, devices, sockets (X11 / Wayland / PulseAudio),
the session and system D-Bus, and portals. For **Snap** it reads `snap.yaml` and
the interface connection lists and flags classic confinement, dangerous plugs /
slots and risky auto-connections. Findings map to a CWE and a MITRE ATT&CK
technique, are scored into an A–F grade, and export as HTML / TXT / Markdown / JSON /
CSV / SARIF, with hardened override templates included.

## 💭 Why I built this

"It's sandboxed" means very little once an app has `--filesystem=host`,
`--socket=x11`, `--talk-name=org.freedesktop.Flatpak` or a snap on classic
confinement. The real permission set is the *union* of the app manifest and the
user overrides, which is hard to reason about by hand. I wanted one offline tool
that computes the effective permissions, grades how much the sandbox is actually
giving away, and prints the hardened override to lock it back down.

## ✨ Features

- **Flatpak** — keyfile metadata, per-app **overrides**, **remotes**
- **Effective permission** scoring — filesystem, devices, sockets, D-Bus, portals
- **Snap** — `snap.yaml`, interface **connections**, classic confinement,
  dangerous interfaces & auto-connect
- **Secret masking**, severity model
- **Framework mapping** — CWE + MITRE ATT&CK, A–F grade
- **Hardened override templates** (`--global-template`)
- **Exports** — HTML / TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- Rule catalogue (`--list-rules` / `--explain`), **self-test** (`--demo`)
- Interactive menu-driven TUI and a full non-interactive CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Flatpak or Snap setting is refused instead of graded

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFlatSnap.git
cd OFlatSnap
pip install .          # installs the `OFlatSnap` command
# or: python3 -m oflatsnap
```

## 🚀 Usage

```bash
OFlatSnap                                        # interactive menu
OFlatSnap --demo                                 # sample over-permissioned apps
OFlatSnap --all                                  # audit installed Flatpaks & Snaps
OFlatSnap --flatpak-root ./rootfs --format sarif -o out.sarif --fail-on high
OFlatSnap --global-template | --explain FP-001 | --list-rules | --version
OFlatSnap --export-dir ./exports -o report.html            # the file name decides the format
OFlatSnap --export-dir ./exports --accept accepted.json    # known exceptions, see below
OFlatSnap --export-dir ./exports --baseline old.json       # new and resolved findings
OFlatSnap --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or nothing of Flatpak or Snap found, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "FP-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`oflatsnap/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `severity_model`, `secret_masking`,
`rule_catalogue`, `knowledge_base`, `finding_model`, `flatpak_keyfile`,
`flatpak_discovery`, `flatpak_analysis`, `yaml_reader`, `snap_parsers`,
`snap_analysis`, `scoring`, `audit_orchestration`, `hardened_templates`,
`rendering`, `save_helpers`, `demo_selftest`, `rule_catalogue_views`,
`interactive_modules`, `main_menu`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `cli_non_interactive_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFlatSnap/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
