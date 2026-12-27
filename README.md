<h1 align="center">🦉 OAnalyze</h1>

<p align="center"><b>Advanced Cryptanalysis Suite</b><br/>
classical ciphers · frequency / IC / Kasiski · hashes · encoding · entropy · XOR</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCipher-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCipher"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAnalyze/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on ciphertext and samples you are authorised to analyse. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAnalyze is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAnalyze is an offline cryptanalysis workbench written in pure Python. It breaks and inspects classical ciphers (Caesar, Vigenère with IC/chi² and Kasiski, monoalphabetic hill-climb, Atbash, affine, ROT-N, rail fence), identifies and cracks hashes, detects encodings, measures entropy, recovers single-byte XOR, and runs a one-shot auto-analyse pipeline. Standard library only.

---

## 💭 Why I built this

I kept a pile of one-off scripts for Caesar, Vigenère, XOR and hash ID. I wanted one offline menu that covers the classical toolkit plus entropy and encoding detection without installing anything. That is OAnalyze.

— Khaled.s.Haddad

---

## ✨ Features

- **Classical ciphers** — Caesar, Vigenère, substitution, Atbash, affine, ROT-N, rail fence
- **Hash ID / crack** and encoding detection (Base64/32/16, hex, URL, Morse…)
- **Entropy / IC / Kasiski / n-grams** and single-byte XOR recovery
- **Auto-analyse** pipeline for a one-shot verdict
- **Scriptable auto-crack** — `--crack TEXT` breaks Caesar/Affine and flags the likely
  encoding in one shot (add `--json` for machine-readable output)
- Interactive 16-module menu — stdlib only, fully offline

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAnalyze` from the
[v2.0.0 release](https://github.com/owlsecx/OAnalyze/releases/tag/v2.0.0):

```bash
chmod +x OAnalyze
./OAnalyze
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAnalyze.git
cd OAnalyze
python3 OAnalyze --help
# or:
python3 -m oanalyze --help
```

---

## 🚀 Usage

```bash
# interactive menu
python3 OAnalyze

# analyse a file non-interactively
python3 OAnalyze -f ciphertext.txt

# plain output for piping
python3 OAnalyze -f ciphertext.txt --no-color
```

Run `OAnalyze` with no flags for the interactive menu where available. `--help` lists every flag.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OAnalyze
oanalyze/
oanalyze/__init__.py
oanalyze/analysis.py
oanalyze/cli.py
oanalyze/common.py
oanalyze/crypto.py
oanalyze/modules.py
oanalyze/ui.py
```

---

## 🔍 Transparency

OAnalyze is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Python standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAnalyze/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
