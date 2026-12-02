This script was developed by Sneakysecdoggo. The original script can be found https://github.com/Sneakysecdoggo/Wynis 
before executing the script run the following command in powershell with administrator privilege 


Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine

Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process

after this run the following command and wait for the report to be executed 

For Auditing windows 10 run following command inside Windows10 folder 

C:> .\Windows10.ps1

For Auditing AD server run following command inside windows AD folder 

C:>.\WindowsAD.ps1

For Auditing Normal windows server run following command inside windowsserver folder

C:>.\windows_server.ps1


---

## NEW: WinCIS-Audit.ps1 - unified CIS + Active Directory audit with HTML report

One script for **Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025**, **Active Directory Domain Controllers**
and **Windows 10 / Windows 11** workstations. OS, build and role are detected automatically and only the applicable
checks run. Each check is a real PASS / FAIL evaluation with the current value, expected value and remediation.

Run from an elevated PowerShell:

```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process

# local machine
.\WinCIS-Audit.ps1

# several systems at once (servers, DCs, workstations) over WinRM, with CSV/JSON export
.\WinCIS-Audit.ps1 -ComputerName DC01,SRV-APP01,WKS-001 -Credential (Get-Credential) -ExportCsv -ExportJson -OpenReport

# Level 1 only, skip the domain-wide AD checks
.\WinCIS-Audit.ps1 -Level L1 -SkipAD
```

Coverage: account/lockout policy, user rights assignment, security options, Windows Firewall profiles, advanced audit
policy, administrative templates, unneeded services, extra hardening (SMBv1, TLS, LAPS, Defender, patch level,
BitLocker, unquoted service paths ...), Domain Controller local hardening (LDAP signing, Zerologon, FRS/DFSR, time
source ...) and domain-wide AD checks (functional level, Recycle Bin, krbtgt age, privileged groups, Kerberoasting /
AS-REP, delegation, stale accounts, password policy, trusts, LAPS, GPP passwords, replication, DNS ...).

The report (`WinCIS_Report_<date>.html`) is a single self-contained file with an overview, per-system compliance
score, category breakdown, status filters, search and expandable remediation/evidence per check.
Check IDs are specific to this tool and follow the intent of the CIS Benchmarks (they are not a CIS-CAT certified
result). Domain-wide AD checks need the ActiveDirectory PowerShell module (present on DCs) and run once per run, from
the first DC in `-ComputerName` (or use `-ForceAD` from an RSAT-equipped machine). The older per-OS scripts above are
kept unchanged.

### Legacy scripts now also produce the HTML report
`window10/Windows10.ps1`, `windowsserver/windows_server.ps1` and `windowsAD/WindowsAD.ps1` still collect their raw
evidence files (inventory, registry exports, CSVs). When they finish they now automatically call `WinCIS-Audit.ps1`
from the repository root, so the same audit folder also receives `WinCIS_Report_<date>.html` plus CSV/JSON results.
Keep the repository folder structure intact (the scripts look for `..\WinCIS-Audit.ps1`).
