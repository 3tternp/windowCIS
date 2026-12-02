# 🛡️ WinCIS – CIS Benchmark & Active Directory Audit

![PowerShell](https://img.shields.io/badge/PowerShell-3.0%2B-5391FE?logo=powershell&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![Server](https://img.shields.io/badge/Windows%20Server-2012%20%E2%86%92%202025-0078D4?logo=windows&logoColor=white)
![AD](https://img.shields.io/badge/Active%20Directory-DC%20audit-6f42c1)
![Report](https://img.shields.io/badge/Report-HTML%20%7C%20CSV%20%7C%20JSON-2ea44f)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

Audit Windows workstations, servers and Active Directory Domain Controllers against **CIS-style hardening recommendations**
and get one clean **HTML report** with a compliance score, failed checks and how to fix them.

> 🙏 Based on the original work by **Sneakysecdoggo** – <https://github.com/Sneakysecdoggo/Wynis>

---

## 📚 Table of contents
- [✨ Features](#-features)
- [🖥️ Supported systems](#️-supported-systems)
- [🚀 Quick start (GUI)](#-quick-start-gui)
- [⌨️ Command line](#️-command-line)
- [🔍 What is checked](#-what-is-checked)
- [📄 The HTML report](#-the-html-report)
- [🗂️ Repository layout](#️-repository-layout)
- [🕰️ Legacy per-OS scripts](#️-legacy-per-os-scripts)
- [⚠️ Notes & limitations](#️-notes--limitations)

---

## ✨ Features

| | |
|---|---|
| 🖱️ **GUI launcher** | Pick *workstation*, *server* or *domain controller*, pick the OS version, press **Start scan**. |
| 🧠 **Auto-detection** | OS, build and role are detected, so only the checks that apply to the target run. |
| ✅ **Real PASS / FAIL** | Every check shows the current value, the expected value and the fix – not a raw dump. |
| 🏰 **Active Directory** | DC hardening plus domain-wide checks (krbtgt, privileged groups, Kerberoasting, delegation, trusts, LAPS …). |
| 🌐 **Many targets at once** | Scan servers, DCs and workstations in one run over WinRM. |
| 📊 **HTML report** | Self-contained, searchable, filterable, dark-mode aware, printable. |
| 📤 **Exports** | Optional CSV and JSON for SIEMs, tickets and spreadsheets. |

## 🖥️ Supported systems

| Target | Versions | Role detected |
|---|---|---|
| 💻 Workstation | Windows 10, Windows 11 | Workstation |
| 🗄️ Server | Windows Server 2012, 2012 R2, 2016, 2019, 2022, 2025 | Member / standalone server |
| 🏰 Domain Controller | Windows Server 2012 – 2025 | Domain Controller (+ AD checks) |

---

## 🚀 Quick start (GUI)

1. 📥 Download or clone this repository and keep the folder structure intact.
2. 🖱️ Double-click **`Start-WinCIS-GUI.cmd`** (it asks for Administrator rights).
   Or from an elevated PowerShell:
   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process
   .\WinCIS-GUI.ps1
   ```
3. In the window:

| Step | What you do |
|---|---|
| 1️⃣ **What to audit** | 💻 Workstation · 🗄️ Windows Server · 🏰 Active Directory Domain Controller |
| 2️⃣ **OS version** | Auto-detect (recommended) or a specific Windows 10/11 or Server 2012–2025 version |
| 3️⃣ **Which computer(s)** | 🏠 This computer, or 🌐 remote computers (comma separated) with optional credentials |
| 4️⃣ **Options** | Level 1 / Level 1+2, include domain-wide AD checks, export CSV/JSON, output folder |
| ▶️ **Start scan** | Live log appears; when done the HTML report opens automatically |

> 💡 If the selection does not match what is really found on the target (for example you chose *Server* but scanned a
> workstation), the report adds a **Scan Selection** finding so you notice – the checks always follow the detected OS.

---

## ⌨️ Command line

```powershell
# 💻 local machine (auto-detects workstation / server / DC)
.\WinCIS-Audit.ps1

# 🌐 several systems at once, with exports, open the report afterwards
.\WinCIS-Audit.ps1 -ComputerName DC01,SRV-APP01,WKS-001 -Credential (Get-Credential) -ExportCsv -ExportJson -OpenReport

# 🏰 a domain controller, selection check against what you expect
.\WinCIS-Audit.ps1 -TargetType DomainController -ExpectedOS 'Windows Server 2022'

# 🎯 Level 1 only, skip the domain-wide AD checks
.\WinCIS-Audit.ps1 -Level L1 -SkipAD
```

| Parameter | Meaning |
|---|---|
| `-ComputerName` | One or more targets (default: this computer) |
| `-Credential` | Account for remote targets |
| `-TargetType` | `Auto` · `Workstation` · `Server` · `DomainController` (what you expect) |
| `-ExpectedOS` | e.g. `Windows 11`, `Windows Server 2019` (what you expect) |
| `-Level` | `L1` baseline only · `L2` Level 1 + Level 2 (default) |
| `-SkipAD` / `-ForceAD` | Skip / force the domain-wide AD checks |
| `-ExportCsv` / `-ExportJson` | Also write results to CSV / JSON |
| `-OutputPath` | Output folder (default `.\WinCIS_Report_<date>`) |
| `-OpenReport` | Open the HTML report when finished |

---

## 🔍 What is checked

| | Area | Examples |
|---|---|---|
| 🔑 | Account policies | password length / history / complexity, lockout |
| 👥 | User rights assignment | debug programs, log on locally, deny network logon … |
| ⚙️ | Security options | UAC, NTLM level, SMB signing, LDAP signing, Zerologon protection |
| 🧱 | Windows Firewall | state, default actions, logging per profile |
| 📝 | Advanced audit policy | logon, account management, DS changes, process creation … |
| 🧩 | Administrative templates | RDP/NLA, WinRM, PowerShell logging, AutoPlay, telemetry, print spooler |
| 🛑 | Services | Remote Registry, SSDP, UPnP, Xbox, Telnet, … |
| 🔒 | Extra hardening | SMBv1, TLS/SSL, LAPS, Defender, patch level, BitLocker, Secure Boot, unquoted service paths |
| 🏰 | Domain Controller | critical services, SYSVOL/DFSR, time source, DSRM |
| 🌳 | Active Directory (domain-wide) | functional level, Recycle Bin, krbtgt age, Domain/Enterprise/Schema Admins, Kerberoastable & AS-REP-roastable accounts, delegation, stale accounts, password policy, trusts, GPP passwords, replication, DNS |

## 📄 The HTML report

- 📋 **Overview** of every scanned system with a compliance score bar
- 🗃️ **Per-system** facts and a **category breakdown**
- 🔎 **Filters** (All / Fail / Pass / Review / Info) and **search**
- 📖 **Expandable details** per check: remediation and evidence
- 🌗 Light / dark theme, 🖨️ print friendly, single file – easy to share

Open [`samples/sample_report.html`](samples/sample_report.html) to preview the layout (fabricated data).

## 🗂️ Repository layout

```
WinCIS-GUI.ps1          🖱️  graphical launcher
Start-WinCIS-GUI.cmd    🚀  double-click starter
WinCIS-Audit.ps1        🧠  the audit engine + HTML report
samples/                📊  sample report (fabricated data)
window10/               💻  legacy Windows 10 evidence script
windowsserver/          🗄️  legacy Windows Server evidence script
windowsAD/              🏰  legacy Active Directory evidence scripts
```

## 🕰️ Legacy per-OS scripts

`window10/Windows10.ps1`, `windowsserver/windows_server.ps1` and `windowsAD/WindowsAD.ps1` still collect their raw
evidence files (inventory, registry exports, CSVs). When they finish they call `WinCIS-Audit.ps1` from the repository
root, so the same audit folder also receives `WinCIS_Report_<date>.html` plus CSV/JSON.
Keep the folder structure intact (they look for `..\WinCIS-Audit.ps1`).

Before running any script, from an elevated PowerShell:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process
```

```powershell
C:\> .\window10\Windows10.ps1            # 💻 Windows 10 / 11
C:\> .\windowsserver\windows_server.ps1  # 🗄️ Windows Server
C:\> .\windowsAD\WindowsAD.ps1           # 🏰 Domain Controller
```

## ⚠️ Notes & limitations

- 🔐 Run **as Administrator**. Remote scans need WinRM and an account that is local admin on the target.
- 🏰 Domain-wide AD checks need the `ActiveDirectory` PowerShell module (present on DCs; RSAT elsewhere) and run once per
  scan, from the first DC that is scanned.
- 📏 Check IDs are specific to this tool and follow the *intent* of the CIS Benchmarks – this is **not** a CIS-CAT
  certified result. Validate findings against the benchmark for your exact OS version and test before remediating.
- 🌍 A few checks read command output that depends on the OS language (audit policy, time source).
- 🔒 Reports contain security-sensitive configuration data – store and share them carefully.
- 🧪 Use only on systems you are authorised to assess.

See also [SECURITY.md](SECURITY.md) and [LICENSE](LICENSE).
