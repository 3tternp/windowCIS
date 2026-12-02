<#
.SYNOPSIS
    WinCIS-Audit - CIS-style security configuration audit with HTML report.

.DESCRIPTION
    One tool for:
      * Windows Server 2012, 2012 R2, 2016, 2019, 2022, 2025   (member / standalone servers)
      * Active Directory Domain Controllers on those servers   (DC hardening + domain-wide AD checks)
      * Windows 10 and Windows 11 workstations

    The OS, build and role (Domain Controller / Member Server / Workstation) are detected
    automatically and only the applicable checks are evaluated. Every check is a real
    PASS / FAIL evaluation (not just a raw dump) and the results are written to a single,
    self-contained HTML report (plus optional CSV / JSON).

    Check areas
      - Account policies (password / lockout)         - User rights assignment
      - Security options (registry based)             - Windows Firewall profiles
      - Advanced audit policy                         - Administrative templates
      - Unneeded services                             - Extra hardening (SMBv1, TLS, LAPS, Defender, BitLocker ...)
      - Domain Controller local hardening             - Active Directory domain / forest health & hygiene

    Run elevated (Administrator). Targets can be local or remote (WinRM / Invoke-Command).

    NOTE: Check IDs are specific to this tool. Titles follow the intent of the CIS Microsoft
    Windows Server / Windows 10 / Windows 11 Benchmarks (Level 1 and Level 2) but the tool is not
    a CIS-CAT certified assessor. Always validate findings against the benchmark PDF for your
    exact OS version and review before remediating in production.

.PARAMETER ComputerName
    One or more computers to audit. Default: the local computer.

.PARAMETER Credential
    Credential used for remote computers.

.PARAMETER OutputPath
    Folder in which the report(s) are written. Default: .\WinCIS_Report_<date>

.PARAMETER Level
    L1 = Level 1 only (plus non-CIS hardening / AD checks).  L2 = Level 1 + Level 2 (default).

.PARAMETER SkipAD
    Do not run Active Directory (domain-wide) checks on Domain Controllers.

.PARAMETER ForceAD
    Run the domain-wide AD checks even if the target is not a DC (needs RSAT ActiveDirectory module).

.PARAMETER TargetType
    What the operator expects the target to be: Auto (default), Workstation, Server or DomainController.
    A mismatch with the detected role is reported in the "Scan Selection" category (used by WinCIS-GUI.ps1).

.PARAMETER ExpectedOS
    Expected operating system, e.g. 'Windows 11' or 'Windows Server 2022'. Auto = no expectation.

.PARAMETER LogPath
    Optional text file that receives the progress messages (used by WinCIS-GUI.ps1 to show a live log).

.PARAMETER ExportCsv
    Also write all results to CSV.

.PARAMETER ExportJson
    Also write all results to JSON.

.PARAMETER OpenReport
    Open the HTML report in the default browser when finished.

.EXAMPLE
    .\WinCIS-Audit.ps1
    Audit the local machine, write HTML report to .\WinCIS_Report_<date>\

.EXAMPLE
    .\WinCIS-Audit.ps1 -ComputerName DC01,SRV-APP01,WKS-001 -Credential (Get-Credential) -ExportCsv -OpenReport

.EXAMPLE
    .\WinCIS-Audit.ps1 -Level L1 -SkipAD
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputPath = (Join-Path (Get-Location).Path ("WinCIS_Report_" + (Get-Date -Format 'yyyyMMdd_HHmm'))),
    [ValidateSet('L1', 'L2')][string]$Level = 'L2',
    [switch]$SkipAD,
    [switch]$ForceAD,
    [ValidateSet('Auto', 'Workstation', 'Server', 'DomainController')][string]$TargetType = 'Auto',
    [string]$ExpectedOS = 'Auto',
    [string]$LogPath,
    [switch]$ExportCsv,
    [switch]$ExportJson,
    [switch]$OpenReport
)

$ToolVersion = '2.0'

###############################################################################
#  COLLECTOR  - runs on the target (locally or through Invoke-Command).
#  Completely self contained: no references to variables outside the block.
###############################################################################
$Collector = {
    param([string]$Level, [bool]$RunDomain, [bool]$SkipAD, [bool]$ForceAD, [string]$TargetType = 'Auto', [string]$ExpectedOS = 'Auto')

    $ErrorActionPreference = 'SilentlyContinue'
    $results = New-Object System.Collections.ArrayList

    # ------------------------------------------------------------------ host facts
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        return [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Error = 'Not running elevated. Run PowerShell as Administrator.'; Facts = @(); Results = @(); OSName = ''; Role = ''; DomainChecksRan = $false }
    }

    $os = Get-WmiObject Win32_OperatingSystem
    $cs = Get-WmiObject Win32_ComputerSystem
    $build = [int]$os.BuildNumber
    $ptype = [int]$os.ProductType          # 1 workstation, 2 domain controller, 3 server
    $isWS = ($ptype -eq 1)
    $isDC = ($ptype -eq 2)
    $isMS = ($ptype -eq 3)
    $role = 'Workstation'
    if ($isDC) { $role = 'Domain Controller' } elseif ($isMS) { $role = 'Member/Standalone Server' }

    $osName = $os.Caption
    if ($isWS) {
        if ($build -ge 22000) { $osName = 'Windows 11' } else { $osName = 'Windows 10' }
    }
    else {
        if ($build -eq 9200) { $osName = 'Windows Server 2012' }
        elseif ($build -eq 9600) { $osName = 'Windows Server 2012 R2' }
        elseif ($build -eq 14393) { $osName = 'Windows Server 2016' }
        elseif ($build -eq 17763) { $osName = 'Windows Server 2019' }
        elseif ($build -eq 20348) { $osName = 'Windows Server 2022' }
        elseif ($build -ge 26100) { $osName = 'Windows Server 2025' }
    }
    $osFull = ($osName + ' (' + ($os.Caption -replace 'Microsoft ', '') + ', build ' + $os.BuildNumber + ')')

    # ------------------------------------------------------------------ helpers
    function Add-Result {
        param($Id, $Cat, $Title, $Lvl, $Status, $Expected, $Actual, $Fix, $Evidence)
        if ($Level -eq 'L1' -and $Lvl -eq 'L2') { return }
        $ev = ''
        if ($Evidence) {
            $items = @($Evidence)
            $ev = (($items | Select-Object -First 25) -join "`n")
            if ($items.Count -gt 25) { $ev += "`n... and $($items.Count - 25) more" }
        }
        [void]$results.Add([pscustomobject]@{
                Id = $Id; Category = $Cat; Title = $Title; Level = $Lvl; Status = $Status
                Expected = [string]$Expected; Actual = [string]$Actual; Remediation = [string]$Fix; Evidence = $ev
            })
    }

    function In-Scope {
        param($Scope, $Min, $Max)
        if ($Min -and $build -lt $Min) { return $false }
        if ($Max -and $build -gt $Max) { return $false }
        if ($Scope -eq 'All') { return $true }
        if ($Scope -eq 'Server') { return ($isDC -or $isMS) }
        if ($Scope -eq 'DC') { return $isDC }
        if ($Scope -eq 'MS') { return $isMS }
        if ($Scope -eq 'WS') { return $isWS }
        if ($Scope -eq 'MSWS') { return ($isMS -or $isWS) }
        return $true
    }

    function Get-Reg {
        param($Path, $Name)
        try {
            $k = Get-Item -LiteralPath $Path -ErrorAction Stop
            return $k.GetValue($Name, $null)
        }
        catch { return $null }
    }

    function Format-Exp {
        param($Op, $Exp)
        if ($Op -eq 'eq') { return "= $Exp" }
        if ($Op -eq 'ne') { return "<> $Exp" }
        if ($Op -eq 'ge') { return ">= $Exp" }
        if ($Op -eq 'le') { return "<= $Exp" }
        if ($Op -eq 'ge_or_neg1') { return ">= $Exp (or -1 = until admin unlocks)" }
        if ($Op -eq 'range') { return "between $($Exp[0]) and $($Exp[1])" }
        if ($Op -eq 'in') { return 'one of: ' + (@($Exp) -join ', ') }
        if ($Op -eq 'notempty') { return 'Not empty' }
        if ($Op -eq 'has') { return 'Contains: ' + (@($Exp) -join ', ') }
        if ($Op -eq 'absent') { return 'Value must not exist' }
        return "$Exp"
    }

    function Test-Op {
        param($Val, $Op, $Exp)
        try {
            if ($Op -eq 'eq') { return ("$Val" -eq "$Exp") }
            if ($Op -eq 'ne') { return ("$Val" -ne "$Exp") }
            if ($Op -eq 'ge') { return ([int64]$Val -ge [int64]$Exp) }
            if ($Op -eq 'le') { return ([int64]$Val -le [int64]$Exp) }
            if ($Op -eq 'ge_or_neg1') { return (([int64]$Val -eq -1) -or ([int64]$Val -ge [int64]$Exp)) }
            if ($Op -eq 'range') { return (([int64]$Val -ge [int64]$Exp[0]) -and ([int64]$Val -le [int64]$Exp[1])) }
            if ($Op -eq 'in') { return ((@($Exp) | ForEach-Object { "$_" }) -contains "$Val") }
            if ($Op -eq 'notempty') { return (-not [string]::IsNullOrWhiteSpace("$Val")) }
            if ($Op -eq 'has') {
                foreach ($s in @($Exp)) {
                    if ("$Val".IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
                }
                return $true
            }
        }
        catch { return $false }
        return $false
    }

    # Registry based check. -Def = value the OS uses when the value is not configured.
    function RegChk {
        param([string]$Id, [string]$Cat, [string]$Title, [string]$Lvl, [string]$Scope, [string]$Path, [string]$Name,
            [string]$Op, $Exp, $Def, [int]$Min = 0, [int]$Max = 0, [string]$Gpo = '')
        if (-not (In-Scope $Scope $Min $Max)) { return }
        $val = Get-Reg $Path $Name
        $note = ''
        if ($null -eq $val -and $PSBoundParameters.ContainsKey('Def')) { $val = $Def; $note = ' (not configured - OS default)' }
        $expText = Format-Exp $Op $Exp
        $fix = "Set registry value $Path\$Name $expText."
        if ($Gpo) { $fix = "GPO: $Gpo -> $expText.  (Registry: $Path\$Name)" }
        if ($Op -eq 'absent') {
            if ($null -eq $val) { Add-Result $Id $Cat $Title $Lvl 'Pass' $expText 'Not present' $fix }
            else { Add-Result $Id $Cat $Title $Lvl 'Fail' $expText 'Value is present' $fix }
            return
        }
        if ($null -eq $val) { Add-Result $Id $Cat $Title $Lvl 'Fail' $expText 'Not configured' $fix; return }
        $ok = Test-Op $val $Op $Exp
        $st = 'Fail'; if ($ok) { $st = 'Pass' }
        Add-Result $Id $Cat $Title $Lvl $st $expText (("$(@($val) -join ', ')") + $note) $fix
    }

    # Local security policy (secedit [System Access]) check
    function SecChk {
        param([string]$Id, [string]$Cat, [string]$Title, [string]$Lvl, [string]$Scope, [string]$Key, [string]$Op, $Exp, [int]$Min = 0, [string]$Gpo = '')
        if (-not (In-Scope $Scope $Min 0)) { return }
        $expText = Format-Exp $Op $Exp
        $fix = "GPO: $Gpo -> $expText."
        if (-not $secOk) { Add-Result $Id $Cat $Title $Lvl 'Manual' $expText 'secedit export failed' $fix; return }
        if (-not $secAccess.ContainsKey($Key)) { Add-Result $Id $Cat $Title $Lvl 'Fail' $expText 'Not found in effective policy' $fix; return }
        $val = $secAccess[$Key]
        $ok = Test-Op $val $Op $Exp
        $st = 'Fail'; if ($ok) { $st = 'Pass' }
        Add-Result $Id $Cat $Title $Lvl $st $expText $val $fix
    }

    $wellKnown = @{
        'S-1-1-0' = 'Everyone'; 'S-1-5-6' = 'SERVICE'; 'S-1-5-9' = 'ENTERPRISE DOMAIN CONTROLLERS'; 'S-1-5-11' = 'Authenticated Users'
        'S-1-5-19' = 'LOCAL SERVICE'; 'S-1-5-20' = 'NETWORK SERVICE'; 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-545' = 'Users'
        'S-1-5-32-546' = 'Guests'; 'S-1-5-32-551' = 'Backup Operators'; 'S-1-5-32-555' = 'Remote Desktop Users'
        'S-1-5-113' = 'Local account'; 'S-1-5-114' = 'Local account and member of Administrators group'
        'S-1-5-83-0' = 'NT VIRTUAL MACHINE\Virtual Machines'; 'S-1-5-90-0' = 'Window Manager\Window Manager Group'
    }
    function Sid-Name {
        param($Sid)
        if ($wellKnown.ContainsKey($Sid)) { return $wellKnown[$Sid] }
        try { return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $Sid }
    }
    function Norm-Right {
        param($Raw)
        $set = @()
        if (-not $Raw) { return @() }
        foreach ($p in ($Raw -split ',')) {
            $t = $p.Trim().TrimStart('*')
            if (-not $t) { continue }
            if ($t -notmatch '^S-1-') {
                try { $t = (New-Object System.Security.Principal.NTAccount($t)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
            }
            $set += $t
        }
        return $set
    }

    # User Rights Assignment check. -Superset: actual must at least contain Req (used for Deny rights)
    function UraChk {
        param([string]$Id, [string]$Title, [string]$Lvl, [string]$Scope, [string]$Priv, [string[]]$Req = @(), [string[]]$Opt = @(), [switch]$Superset, [int]$Min = 0)
        if (-not (In-Scope $Scope $Min 0)) { return }
        $cat = 'User Rights Assignment'
        $reqNames = @($Req | ForEach-Object { Sid-Name $_ })
        $expText = 'No one'
        if ($reqNames.Count -gt 0) { $expText = ($reqNames -join ', ') }
        if ($Superset) { $expText = 'Includes: ' + $expText }
        $fix = "GPO: Computer Configuration > Windows Settings > Security Settings > Local Policies > User Rights Assignment ($Priv) -> $expText."
        if (-not $secOk) { Add-Result $Id $cat $Title $Lvl 'Manual' $expText 'secedit export failed' $fix; return }
        $raw = $null
        if ($secPriv.ContainsKey($Priv)) { $raw = $secPriv[$Priv] }
        $act = @(Norm-Right $raw)
        $missing = @($Req | Where-Object { $act -notcontains $_ })
        $extra = @($act | Where-Object { ($Req -notcontains $_) -and ($Opt -notcontains $_) -and ($_ -notmatch '^S-1-5-(80|83|90)-') })
        $ok = ($missing.Count -eq 0)
        if (-not $Superset -and $extra.Count -gt 0) { $ok = $false }
        $actText = 'No one'
        if ($act.Count -gt 0) { $actText = (($act | ForEach-Object { Sid-Name $_ }) -join ', ') }
        $st = 'Fail'; if ($ok) { $st = 'Pass' }
        Add-Result $Id $cat $Title $Lvl $st $expText $actText $fix
    }

    # Advanced audit policy check. Need: S, F or SF
    function AudChk {
        param([string]$Id, [string]$Title, [string]$Lvl, [string]$Scope, [string]$Guid, [string]$Need, [int]$Min = 0)
        if (-not (In-Scope $Scope $Min 0)) { return }
        $needText = @{ 'S' = 'Success'; 'F' = 'Failure'; 'SF' = 'Success and Failure' }[$Need]
        $fix = "GPO: Computer Configuration > Windows Settings > Security Settings > Advanced Audit Policy Configuration -> '$Title' = $needText   (auditpol /set /subcategory:`"$Title`" /success:enable /failure:enable)"
        if ($auditMap.Count -eq 0) { Add-Result $Id 'Advanced Audit Policy' $Title $Lvl 'Manual' $needText 'auditpol output unavailable' $fix; return }
        $key = $Guid.ToLower()
        if (-not $auditMap.ContainsKey($key)) { Add-Result $Id 'Advanced Audit Policy' $Title $Lvl 'Manual' $needText 'Subcategory not reported' $fix; return }
        $txt = $auditMap[$key]
        $hasS = ($txt -match '(?i)success|succ\u00e8s|succes|erfolg|\u00e9xito|exito|correcto|riuscita|sucesso')
        $hasF = ($txt -match '(?i)failure|\u00e9chec|echec|fehler|fallo|errore|falha')
        $ok = $true
        if ($Need -match 'S' -and -not $hasS) { $ok = $false }
        if ($Need -match 'F' -and -not $hasF) { $ok = $false }
        $st = 'Fail'; if ($ok) { $st = 'Pass' }
        Add-Result $Id 'Advanced Audit Policy' $Title $Lvl $st $needText $txt $fix
    }

    # Service must be disabled (or not installed)
    function SvcChk {
        param([string]$Id, [string]$Title, [string]$Lvl, [string]$Scope, [string]$Name, [int]$Min = 0)
        if (-not (In-Scope $Scope $Min 0)) { return }
        $fix = "GPO: Computer Configuration > Windows Settings > Security Settings > System Services -> '$Title' = Disabled   (Set-Service $Name -StartupType Disabled; Stop-Service $Name)"
        $start = Get-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" 'Start'
        if ($null -eq $start) { Add-Result $Id 'System Services' "Ensure '$Title' ($Name) is disabled or not installed" $Lvl 'Pass' 'Disabled / not installed' 'Not installed' $fix; return }
        $modes = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
        $st = 'Fail'; if ([int]$start -eq 4) { $st = 'Pass' }
        Add-Result $Id 'System Services' "Ensure '$Title' ($Name) is disabled or not installed" $Lvl $st 'Disabled / not installed' ("Start type: " + $modes[[int]$start]) $fix
    }

    # ------------------------------------------------------------------ scan selection (what the operator asked for)
    $cSel = 'Scan Selection'
    if ($TargetType -ne 'Auto') {
        $match = ($TargetType -eq 'Workstation' -and $isWS) -or ($TargetType -eq 'Server' -and $isMS) -or ($TargetType -eq 'DomainController' -and $isDC)
        # A confirmation is informational (kept out of the compliance score); a mismatch needs review
        $st = 'Manual'; if ($match) { $st = 'Info' }
        Add-Result 'SEL-01' $cSel "Selected target type matches the detected role ($TargetType)" 'SEL' $st $TargetType $role 'The detected role decides which checks run. Select the correct target type, or confirm the machine is what you expect.'
    }
    if ($ExpectedOS -and $ExpectedOS -ne 'Auto') {
        $st = 'Manual'; if ($osName -eq $ExpectedOS) { $st = 'Info' }
        Add-Result 'SEL-02' $cSel 'Selected operating system matches the detected operating system' 'SEL' $st $ExpectedOS $osName 'Checks are chosen from the detected build, not from the selection. Verify you scanned the intended machine.'
    }

    # ------------------------------------------------------------------ collect raw data
    $tmp = Join-Path $env:TEMP ('wincis_' + [guid]::NewGuid().ToString('N') + '.inf')
    $secAccess = @{}
    $secPriv = @{}
    $secOk = $false
    try {
        & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY USER_RIGHTS 2>&1 | Out-Null
        if (Test-Path $tmp) {
            $section = ''
            foreach ($l in (Get-Content $tmp)) {
                if ($l -match '^\[(.+)\]') { $section = $matches[1]; continue }
                if ($l -match '^\s*([^=]+?)\s*=\s*(.*)$') {
                    $k = $matches[1]; $v = $matches[2].Trim()
                    if ($section -eq 'System Access') { $secAccess[$k] = $v.Trim('"') }
                    elseif ($section -eq 'Privilege Rights') { $secPriv[$k] = $v }
                }
            }
            $secOk = ($secAccess.Count -gt 0)
            Remove-Item $tmp -Force
        }
    }
    catch { }

    $auditMap = @{}
    try {
        $aout = & auditpol.exe /get /category:* /r 2>$null
        if ($aout) {
            $rows = $aout | Select-Object -Skip 1 | ConvertFrom-Csv -Header 'm', 't', 's', 'g', 'i', 'e'
            foreach ($r in $rows) { if ($r.g) { $auditMap[$r.g.Trim().ToLower()] = [string]$r.i } }
        }
    }
    catch { }

    # ------------------------------------------------------------------ paths
    $LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $SYS = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $POL = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
    $NLG = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $LMS = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $LMW = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    $TSP = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $WLG = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $SMG = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $AUTP = 'GPO: Computer Configuration > Administrative Templates'
    $SOPT = 'GPO: Computer Configuration > Windows Settings > Security Settings > Local Policies > Security Options'

    $c1 = 'Account Policies'
    $c2 = 'Security Options'
    $c3 = 'Administrative Templates'
    $c4 = 'Extra Hardening (non-CIS best practice)'

    ###########################################################################
    # 1. ACCOUNT POLICIES
    ###########################################################################
    $apol = 'Computer Configuration > Windows Settings > Security Settings > Account Policies'
    $lockMax = 10; if ($build -ge 14393) { $lockMax = 5 }
    SecChk 'AP-01' $c1 'Enforce password history' 'L1' 'All' 'PasswordHistorySize' 'ge' 24 -Gpo "$apol > Password Policy"
    SecChk 'AP-02' $c1 'Maximum password age (1-365 days, not 0/never)' 'L1' 'All' 'MaximumPasswordAge' 'range' @(1, 365) -Gpo "$apol > Password Policy"
    SecChk 'AP-03' $c1 'Minimum password age' 'L1' 'All' 'MinimumPasswordAge' 'ge' 1 -Gpo "$apol > Password Policy"
    SecChk 'AP-04' $c1 'Minimum password length' 'L1' 'All' 'MinimumPasswordLength' 'ge' 14 -Gpo "$apol > Password Policy"
    SecChk 'AP-05' $c1 'Password must meet complexity requirements' 'L1' 'All' 'PasswordComplexity' 'eq' 1 -Gpo "$apol > Password Policy"
    SecChk 'AP-06' $c1 'Store passwords using reversible encryption' 'L1' 'All' 'ClearTextPassword' 'eq' 0 -Gpo "$apol > Password Policy"
    SecChk 'AP-07' $c1 'Account lockout duration (minutes)' 'L1' 'All' 'LockoutDuration' 'ge_or_neg1' 15 -Gpo "$apol > Account Lockout Policy"
    SecChk 'AP-08' $c1 "Account lockout threshold (1-$lockMax invalid attempts, not 0)" 'L1' 'All' 'LockoutBadCount' 'range' @(1, $lockMax) -Gpo "$apol > Account Lockout Policy"
    SecChk 'AP-09' $c1 'Reset account lockout counter after (minutes)' 'L1' 'All' 'ResetLockoutCount' 'ge' 15 -Gpo "$apol > Account Lockout Policy"
    RegChk 'AP-10' $c1 'Relax minimum password length limits enabled (allows >14 char)' 'L1' 'All' "$LSA" 'RelaxMinimumPasswordLengthLimits' 'eq' 1 -Min 20348 -Gpo "$AUTP > System > Security Account Manager"

    ###########################################################################
    # 2. USER RIGHTS ASSIGNMENT
    ###########################################################################
    $ADM = 'S-1-5-32-544'; $USR = 'S-1-5-32-545'; $GST = 'S-1-5-32-546'; $RDU = 'S-1-5-32-555'
    $AUT = 'S-1-5-11'; $LSV = 'S-1-5-19'; $NSV = 'S-1-5-20'; $SVC = 'S-1-5-6'; $EDC = 'S-1-5-9'
    $LAC = 'S-1-5-113'

    UraChk 'UR-01' 'Access Credential Manager as a trusted caller' 'L1' 'All' 'SeTrustedCredManAccessPrivilege'
    UraChk 'UR-02a' 'Access this computer from the network' 'L1' 'DC' 'SeNetworkLogonRight' @($ADM, $AUT, $EDC)
    UraChk 'UR-02b' 'Access this computer from the network' 'L1' 'MS' 'SeNetworkLogonRight' @($ADM, $AUT)
    UraChk 'UR-02c' 'Access this computer from the network' 'L1' 'WS' 'SeNetworkLogonRight' @($ADM, $RDU)
    UraChk 'UR-03' 'Act as part of the operating system' 'L1' 'All' 'SeTcbPrivilege'
    UraChk 'UR-04' 'Adjust memory quotas for a process' 'L1' 'All' 'SeIncreaseQuotaPrivilege' @($ADM, $LSV, $NSV)
    UraChk 'UR-05a' 'Allow log on locally' 'L1' 'DC' 'SeInteractiveLogonRight' @($ADM)
    UraChk 'UR-05b' 'Allow log on locally' 'L1' 'MS' 'SeInteractiveLogonRight' @($ADM)
    UraChk 'UR-05c' 'Allow log on locally' 'L1' 'WS' 'SeInteractiveLogonRight' @($ADM, $USR)
    UraChk 'UR-06a' 'Allow log on through Remote Desktop Services' 'L1' 'DC' 'SeRemoteInteractiveLogonRight' @($ADM)
    UraChk 'UR-06b' 'Allow log on through Remote Desktop Services' 'L1' 'MSWS' 'SeRemoteInteractiveLogonRight' @($ADM, $RDU)
    UraChk 'UR-07' 'Back up files and directories' 'L1' 'All' 'SeBackupPrivilege' @($ADM)
    UraChk 'UR-08' 'Change the system time' 'L1' 'All' 'SeSystemtimePrivilege' @($ADM, $LSV)
    UraChk 'UR-09a' 'Change the time zone' 'L1' 'Server' 'SeTimeZonePrivilege' @($ADM, $LSV)
    UraChk 'UR-09b' 'Change the time zone' 'L1' 'WS' 'SeTimeZonePrivilege' @($ADM, $LSV, $USR)
    UraChk 'UR-10' 'Create a pagefile' 'L1' 'All' 'SeCreatePagefilePrivilege' @($ADM)
    UraChk 'UR-11' 'Create a token object' 'L1' 'All' 'SeCreateTokenPrivilege'
    UraChk 'UR-12' 'Create global objects' 'L1' 'All' 'SeCreateGlobalPrivilege' @($ADM, $LSV, $NSV, $SVC)
    UraChk 'UR-13' 'Create permanent shared objects' 'L1' 'All' 'SeCreatePermanentPrivilege'
    UraChk 'UR-14' 'Create symbolic links' 'L1' 'All' 'SeCreateSymbolicLinkPrivilege' @($ADM) @('S-1-5-83-0')
    UraChk 'UR-15' 'Debug programs' 'L1' 'All' 'SeDebugPrivilege' @($ADM)
    UraChk 'UR-16a' 'Deny access to this computer from the network' 'L1' 'DC' 'SeDenyNetworkLogonRight' @($GST) -Superset
    UraChk 'UR-16b' 'Deny access to this computer from the network (Guests, Local account)' 'L1' 'MSWS' 'SeDenyNetworkLogonRight' @($GST, $LAC) -Superset -Min 9600
    UraChk 'UR-17' 'Deny log on as a batch job' 'L1' 'All' 'SeDenyBatchLogonRight' @($GST) -Superset
    UraChk 'UR-18' 'Deny log on as a service' 'L1' 'All' 'SeDenyServiceLogonRight' @($GST) -Superset
    UraChk 'UR-19' 'Deny log on locally' 'L1' 'All' 'SeDenyInteractiveLogonRight' @($GST) -Superset
    UraChk 'UR-20a' 'Deny log on through Remote Desktop Services' 'L1' 'DC' 'SeDenyRemoteInteractiveLogonRight' @($GST) -Superset
    UraChk 'UR-20b' 'Deny log on through Remote Desktop Services (Guests, Local account)' 'L1' 'MSWS' 'SeDenyRemoteInteractiveLogonRight' @($GST, $LAC) -Superset -Min 9600
    UraChk 'UR-21a' 'Enable computer and user accounts to be trusted for delegation' 'L1' 'DC' 'SeEnableDelegationPrivilege' @($ADM)
    UraChk 'UR-21b' 'Enable computer and user accounts to be trusted for delegation' 'L1' 'MSWS' 'SeEnableDelegationPrivilege'
    UraChk 'UR-22' 'Force shutdown from a remote system' 'L1' 'All' 'SeRemoteShutdownPrivilege' @($ADM)
    UraChk 'UR-23' 'Generate security audits' 'L1' 'All' 'SeAuditPrivilege' @($LSV, $NSV)
    UraChk 'UR-24' 'Impersonate a client after authentication' 'L1' 'All' 'SeImpersonatePrivilege' @($ADM, $LSV, $NSV, $SVC)
    UraChk 'UR-25' 'Increase scheduling priority' 'L1' 'All' 'SeIncreaseBasePriorityPrivilege' @($ADM) @('S-1-5-90-0')
    UraChk 'UR-26' 'Load and unload device drivers' 'L1' 'All' 'SeLoadDriverPrivilege' @($ADM)
    UraChk 'UR-27' 'Lock pages in memory' 'L1' 'All' 'SeLockMemoryPrivilege'
    UraChk 'UR-28' 'Manage auditing and security log' 'L1' 'All' 'SeSecurityPrivilege' @($ADM)
    UraChk 'UR-29' 'Modify an object label' 'L1' 'All' 'SeRelabelPrivilege'
    UraChk 'UR-30' 'Modify firmware environment values' 'L1' 'All' 'SeSystemEnvironmentPrivilege' @($ADM)
    UraChk 'UR-31' 'Perform volume maintenance tasks' 'L1' 'All' 'SeManageVolumePrivilege' @($ADM)
    UraChk 'UR-32' 'Profile single process' 'L1' 'All' 'SeProfileSingleProcessPrivilege' @($ADM)
    UraChk 'UR-33' 'Profile system performance' 'L1' 'All' 'SeSystemProfilePrivilege' @($ADM)
    UraChk 'UR-34' 'Replace a process level token' 'L1' 'All' 'SeAssignPrimaryTokenPrivilege' @($LSV, $NSV)
    UraChk 'UR-35' 'Restore files and directories' 'L1' 'All' 'SeRestorePrivilege' @($ADM)
    UraChk 'UR-36a' 'Shut down the system' 'L1' 'Server' 'SeShutdownPrivilege' @($ADM)
    UraChk 'UR-36b' 'Shut down the system' 'L1' 'WS' 'SeShutdownPrivilege' @($ADM, $USR)
    UraChk 'UR-37' 'Synchronize directory service data' 'L1' 'DC' 'SeSyncAgentPrivilege'
    UraChk 'UR-38' 'Take ownership of files or other objects' 'L1' 'All' 'SeTakeOwnershipPrivilege' @($ADM)
    UraChk 'UR-39' 'Add workstations to domain' 'L1' 'DC' 'SeMachineAccountPrivilege' @($ADM)

    ###########################################################################
    # 3. SECURITY OPTIONS
    ###########################################################################
    SecChk 'SO-01' $c2 'Accounts: Administrator account status = Disabled' 'L1' 'MSWS' 'EnableAdminAccount' 'eq' 0 -Gpo "$SOPT > Accounts"
    SecChk 'SO-02' $c2 'Accounts: Guest account status = Disabled' 'L1' 'All' 'EnableGuestAccount' 'eq' 0 -Gpo "$SOPT > Accounts"
    SecChk 'SO-03' $c2 'Accounts: Rename administrator account (not "Administrator")' 'L1' 'All' 'NewAdministratorName' 'ne' 'Administrator' -Gpo "$SOPT > Accounts"
    SecChk 'SO-04' $c2 'Accounts: Rename guest account (not "Guest")' 'L1' 'All' 'NewGuestName' 'ne' 'Guest' -Gpo "$SOPT > Accounts"
    SecChk 'SO-05' $c2 'Network access: Allow anonymous SID/Name translation = Disabled' 'L1' 'All' 'LSAAnonymousNameLookup' 'eq' 0 -Gpo "$SOPT > Network access"
    RegChk 'SO-06' $c2 'Accounts: Block Microsoft accounts' 'L1' 'All' $SYS 'NoConnectedUser' 'eq' 3 -Min 9200 -Gpo "$SOPT > Accounts"
    RegChk 'SO-07' $c2 'Accounts: Limit local account use of blank passwords to console logon only' 'L1' 'All' $LSA 'LimitBlankPasswordUse' 'eq' 1 -Def 1 -Gpo "$SOPT > Accounts"
    RegChk 'SO-08' $c2 'Audit: Force audit policy subcategory settings to override category settings' 'L1' 'All' $LSA 'SCENoApplyLegacyAuditPolicy' 'eq' 1 -Gpo "$SOPT > Audit"
    RegChk 'SO-09' $c2 'Audit: Shut down system immediately if unable to log security audits = Disabled' 'L1' 'All' $LSA 'CrashOnAuditFail' 'eq' 0 -Def 0 -Gpo "$SOPT > Audit"
    RegChk 'SO-10' $c2 'Interactive logon: Do not require CTRL+ALT+DEL = Disabled' 'L1' 'All' $SYS 'DisableCAD' 'eq' 0 -Def 0 -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-11' $c2 'Interactive logon: Don''t display last signed-in' 'L1' 'All' $SYS 'DontDisplayLastUserName' 'eq' 1 -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-12' $c2 'Interactive logon: Machine inactivity limit (1-900 seconds)' 'L1' 'All' $SYS 'InactivityTimeoutSecs' 'range' @(1, 900) -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-13' $c2 'Interactive logon: Message text for users attempting to log on' 'L1' 'All' $SYS 'LegalNoticeText' 'notempty' $null -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-14' $c2 'Interactive logon: Message title for users attempting to log on' 'L1' 'All' $SYS 'LegalNoticeCaption' 'notempty' $null -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-15' $c2 'Interactive logon: Number of previous logons to cache (4 or fewer)' 'L2' 'MSWS' $WLG 'CachedLogonsCount' 'le' 4 -Def 10 -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-16' $c2 'Interactive logon: Prompt user to change password before expiration (5-14 days)' 'L1' 'All' $WLG 'PasswordExpiryWarning' 'range' @(5, 14) -Def 5 -Gpo "$SOPT > Interactive logon"
    RegChk 'SO-17' $c2 'Microsoft network client: Digitally sign communications (always)' 'L1' 'All' $LMW 'RequireSecuritySignature' 'eq' 1 -Gpo "$SOPT > Microsoft network client"
    RegChk 'SO-18' $c2 'Microsoft network client: Digitally sign communications (if server agrees)' 'L1' 'All' $LMW 'EnableSecuritySignature' 'eq' 1 -Gpo "$SOPT > Microsoft network client"
    RegChk 'SO-19' $c2 'Microsoft network client: Send unencrypted password to third-party SMB servers = Disabled' 'L1' 'All' $LMW 'EnablePlainTextPassword' 'eq' 0 -Def 0 -Gpo "$SOPT > Microsoft network client"
    RegChk 'SO-20' $c2 'Microsoft network server: Amount of idle time before suspending session (15 min or less)' 'L1' 'All' $LMS 'AutoDisconnect' 'le' 15 -Def 15 -Gpo "$SOPT > Microsoft network server"
    RegChk 'SO-21' $c2 'Microsoft network server: Digitally sign communications (always)' 'L1' 'All' $LMS 'RequireSecuritySignature' 'eq' 1 -Gpo "$SOPT > Microsoft network server"
    RegChk 'SO-22' $c2 'Microsoft network server: Digitally sign communications (if client agrees)' 'L1' 'All' $LMS 'EnableSecuritySignature' 'eq' 1 -Gpo "$SOPT > Microsoft network server"
    RegChk 'SO-23' $c2 'Microsoft network server: Server SPN target name validation level (Accept if provided by client or higher)' 'L1' 'MS' $LMS 'SMBServerNameHardeningLevel' 'ge' 1 -Def 0 -Gpo "$SOPT > Microsoft network server"
    RegChk 'SO-24' $c2 'Network access: Do not allow storage of passwords and credentials for network authentication' 'L2' 'All' $LSA 'DisableDomainCreds' 'eq' 1 -Def 0 -Gpo "$SOPT > Network access"
    RegChk 'SO-25' $c2 'Network access: Do not allow anonymous enumeration of SAM accounts' 'L1' 'All' $LSA 'RestrictAnonymousSAM' 'eq' 1 -Def 1 -Gpo "$SOPT > Network access"
    RegChk 'SO-26' $c2 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' 'L1' 'All' $LSA 'RestrictAnonymous' 'eq' 1 -Def 0 -Gpo "$SOPT > Network access"
    RegChk 'SO-27' $c2 'Network access: Let Everyone permissions apply to anonymous users = Disabled' 'L1' 'All' $LSA 'EveryoneIncludesAnonymous' 'eq' 0 -Def 0 -Gpo "$SOPT > Network access"
    RegChk 'SO-28' $c2 'Network access: Restrict anonymous access to Named Pipes and Shares' 'L1' 'All' $LMS 'RestrictNullSessAccess' 'eq' 1 -Def 1 -Gpo "$SOPT > Network access"
    RegChk 'SO-29' $c2 'Network access: Restrict clients allowed to make remote calls to SAM' 'L1' 'All' $LSA 'restrictremotesam' 'eq' 'O:BAG:BAD:(A;;RC;;;BA)' -Min 9600 -Gpo "$SOPT > Network access"
    RegChk 'SO-30' $c2 'Network security: Allow Local System to use computer identity for NTLM' 'L1' 'All' $LSA 'UseMachineId' 'eq' 1 -Gpo "$SOPT > Network security"
    RegChk 'SO-31' $c2 'Network security: Allow LocalSystem NULL session fallback = Disabled' 'L1' 'All' "$LSA\MSV1_0" 'allownullsessionfallback' 'eq' 0 -Def 0 -Gpo "$SOPT > Network security"
    RegChk 'SO-32' $c2 'Network security: Allow PKU2U authentication requests to use online identities = Disabled' 'L1' 'All' "$LSA\pku2u" 'AllowOnlineID' 'eq' 0 -Def 0 -Gpo "$SOPT > Network security"
    RegChk 'SO-33' $c2 'Network security: Configure encryption types allowed for Kerberos (AES128, AES256, future)' 'L1' 'All' "$SYS\Kerberos\Parameters" 'SupportedEncryptionTypes' 'eq' 2147483640 -Gpo "$SOPT > Network security"
    RegChk 'SO-34' $c2 'Network security: Do not store LAN Manager hash value on next password change' 'L1' 'All' $LSA 'NoLMHash' 'eq' 1 -Def 1 -Gpo "$SOPT > Network security"
    RegChk 'SO-35' $c2 'Network security: LAN Manager authentication level = NTLMv2 only, refuse LM and NTLM' 'L1' 'All' $LSA 'LmCompatibilityLevel' 'eq' 5 -Def 3 -Gpo "$SOPT > Network security"
    RegChk 'SO-36' $c2 'Network security: LDAP client signing requirements (Negotiate signing or higher)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' 'LDAPClientIntegrity' 'ge' 1 -Def 1 -Gpo "$SOPT > Network security"
    RegChk 'SO-37' $c2 'Network security: Minimum session security for NTLM SSP clients (NTLMv2 + 128-bit)' 'L1' 'All' "$LSA\MSV1_0" 'NTLMMinClientSec' 'eq' 537395200 -Gpo "$SOPT > Network security"
    RegChk 'SO-38' $c2 'Network security: Minimum session security for NTLM SSP servers (NTLMv2 + 128-bit)' 'L1' 'All' "$LSA\MSV1_0" 'NTLMMinServerSec' 'eq' 537395200 -Gpo "$SOPT > Network security"
    RegChk 'SO-39' $c2 'Shutdown: Allow system to be shut down without having to log on = Disabled' 'L1' 'All' $SYS 'ShutdownWithoutLogon' 'eq' 0 -Def $(if ($isWS) { 1 } else { 0 }) -Gpo "$SOPT > Shutdown"
    RegChk 'SO-40' $c2 'System objects: Require case insensitivity for non-Windows subsystems' 'L1' 'All' "$SMG\Kernel" 'ObCaseInsensitive' 'eq' 1 -Def 1 -Gpo "$SOPT > System objects"
    RegChk 'SO-41' $c2 'System objects: Strengthen default permissions of internal system objects' 'L1' 'All' $SMG 'ProtectionMode' 'eq' 1 -Def 1 -Gpo "$SOPT > System objects"
    RegChk 'SO-42' $c2 'UAC: Admin Approval Mode for the built-in Administrator account' 'L1' 'MSWS' $SYS 'FilterAdministratorToken' 'eq' 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-43' $c2 'UAC: Behavior of the elevation prompt for administrators (Prompt for consent on the secure desktop)' 'L1' 'All' $SYS 'ConsentPromptBehaviorAdmin' 'eq' 2 -Def 5 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-44' $c2 'UAC: Behavior of the elevation prompt for standard users (Automatically deny)' 'L1' 'All' $SYS 'ConsentPromptBehaviorUser' 'eq' 0 -Def 3 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-45' $c2 'UAC: Detect application installations and prompt for elevation' 'L1' 'All' $SYS 'EnableInstallerDetection' 'eq' 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-46' $c2 'UAC: Only elevate UIAccess applications that are installed in secure locations' 'L1' 'All' $SYS 'EnableSecureUIAPaths' 'eq' 1 -Def 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-47' $c2 'UAC: Run all administrators in Admin Approval Mode' 'L1' 'All' $SYS 'EnableLUA' 'eq' 1 -Def 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-48' $c2 'UAC: Switch to the secure desktop when prompting for elevation' 'L1' 'All' $SYS 'PromptOnSecureDesktop' 'eq' 1 -Def 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-49' $c2 'UAC: Virtualize file and registry write failures to per-user locations' 'L1' 'All' $SYS 'EnableVirtualization' 'eq' 1 -Def 1 -Gpo "$SOPT > User Account Control"
    RegChk 'SO-50' $c2 'Domain member: Digitally encrypt or sign secure channel data (always)' 'L1' 'All' $NLG 'RequireSignOrSeal' 'eq' 1 -Def 1 -Gpo "$SOPT > Domain member"
    RegChk 'SO-51' $c2 'Domain member: Digitally encrypt secure channel data (when possible)' 'L1' 'All' $NLG 'SealSecureChannel' 'eq' 1 -Def 1 -Gpo "$SOPT > Domain member"
    RegChk 'SO-52' $c2 'Domain member: Digitally sign secure channel data (when possible)' 'L1' 'All' $NLG 'SignSecureChannel' 'eq' 1 -Def 1 -Gpo "$SOPT > Domain member"
    RegChk 'SO-53' $c2 'Domain member: Disable machine account password changes = Disabled' 'L1' 'All' $NLG 'DisablePasswordChange' 'eq' 0 -Def 0 -Gpo "$SOPT > Domain member"
    RegChk 'SO-54' $c2 'Domain member: Maximum machine account password age (30 days or fewer)' 'L1' 'All' $NLG 'MaximumPasswordAge' 'range' @(1, 30) -Def 30 -Gpo "$SOPT > Domain member"
    RegChk 'SO-55' $c2 'Domain member: Require strong (Windows 2000 or later) session key' 'L1' 'All' $NLG 'RequireStrongKey' 'eq' 1 -Def 1 -Gpo "$SOPT > Domain member"
    RegChk 'SO-56' $c2 'Netlogon: Enforce secure channel protection (CVE-2020-1472 Zerologon)' 'L1' 'All' $NLG 'FullSecureChannelProtection' 'eq' 1 -Gpo "$SOPT > Netlogon / KB4557222"
    RegChk 'SO-57' $c2 'Domain controller: Allow server operators to schedule tasks = Disabled' 'L1' 'DC' $LSA 'SubmitControl' 'eq' 0 -Def 0 -Gpo "$SOPT > Domain controller"
    RegChk 'SO-58' $c2 'Domain controller: Refuse machine account password changes = Disabled' 'L1' 'DC' $NLG 'RefusePasswordChange' 'eq' 0 -Def 0 -Gpo "$SOPT > Domain controller"
    RegChk 'SO-59' $c2 'Domain controller: LDAP server signing requirements = Require signing' 'L1' 'DC' 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity' 'eq' 2 -Gpo "$SOPT > Domain controller"
    RegChk 'SO-60' $c2 'Domain controller: LDAP server channel binding token requirements (1 = When supported, 2 = Always)' 'L1' 'DC' 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding' 'ge' 1 -Gpo "$SOPT > Domain controller"
    RegChk 'SO-61' $c2 'MSS: IP source routing protection level (IPv4) = highest protection' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'DisableIPSourceRouting' 'eq' 2 -Gpo "MSS (Legacy) ADMX > MSS: (DisableIPSourceRouting)"
    RegChk 'SO-62' $c2 'MSS: IP source routing protection level (IPv6) = highest protection' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisableIPSourceRouting' 'eq' 2 -Gpo "MSS (Legacy) ADMX > MSS: (DisableIPSourceRoutingIPv6)"
    RegChk 'SO-63' $c2 'MSS: Allow ICMP redirects to override OSPF generated routes = Disabled' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' 'EnableICMPRedirect' 'eq' 0 -Gpo "MSS (Legacy) ADMX > MSS: (EnableICMPRedirect)"
    RegChk 'SO-64' $c2 'MSS: Ignore NetBIOS name release requests except from WINS servers' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NoNameReleaseOnDemand' 'eq' 1 -Gpo "MSS (Legacy) ADMX > MSS: (NoNameReleaseOnDemand)"
    RegChk 'SO-65' $c2 'MSS: Enable Safe DLL search mode' 'L1' 'All' $SMG 'SafeDllSearchMode' 'eq' 1 -Def 1 -Gpo "MSS (Legacy) ADMX > MSS: (SafeDllSearchMode)"
    RegChk 'SO-66' $c2 'MSS: Screen saver grace period (5 seconds or fewer)' 'L1' 'All' $WLG 'ScreenSaverGracePeriod' 'range' @(0, 5) -Def 5 -Gpo "MSS (Legacy) ADMX > MSS: (ScreenSaverGracePeriod)"
    RegChk 'SO-67' $c2 'MSS: Security event log warning threshold (90% or less)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security' 'WarningLevel' 'range' @(1, 90) -Gpo "MSS (Legacy) ADMX > MSS: (WarningLevel)"
    RegChk 'SO-68' $c2 'MSS: Automatic Administrator logon (AutoAdminLogon) = Disabled' 'L1' 'All' $WLG 'AutoAdminLogon' 'eq' '0' -Def '0' -Gpo "Registry only"
    RegChk 'SO-69' $c2 'Winlogon: Sign-in last interactive user automatically after a system-initiated restart = Disabled' 'L1' 'All' $SYS 'DisableAutomaticRestartSignOn' 'eq' 1 -Min 9600 -Gpo "$AUTP > Windows Components > Windows Logon Options"
    RegChk 'SO-70' $c2 'Hardened UNC Paths: \\*\NETLOGON requires mutual authentication and integrity' 'L1' 'All' "$POL\NetworkProvider\HardenedPaths" '\\*\NETLOGON' 'has' @('RequireMutualAuthentication=1', 'RequireIntegrity=1') -Gpo "$AUTP > Network > Network Provider > Hardened UNC Paths"
    RegChk 'SO-71' $c2 'Hardened UNC Paths: \\*\SYSVOL requires mutual authentication and integrity' 'L1' 'All' "$POL\NetworkProvider\HardenedPaths" '\\*\SYSVOL' 'has' @('RequireMutualAuthentication=1', 'RequireIntegrity=1') -Gpo "$AUTP > Network > Network Provider > Hardened UNC Paths"
    RegChk 'SO-72' $c2 'LSA protection: LSASS runs as a protected process (RunAsPPL)' 'L2' 'All' $LSA 'RunAsPPL' 'in' @(1, 2) -Min 9600 -Gpo "Registry / $AUTP > System > Local Security Authority"
    if ($build -ge 9600) {
        RegChk 'SO-73' $c2 'WDigest authentication disabled (UseLogonCredential = 0)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 'eq' 0 -Def 0 -Gpo "SCM: Configure WDigest Authentication (MS Security Guide ADMX)"
    }
    else {
        RegChk 'SO-73' $c2 'WDigest authentication disabled (UseLogonCredential = 0)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 'eq' 0 -Gpo "SCM: Configure WDigest Authentication (MS Security Guide ADMX) - also install KB2871997"
    }
    RegChk 'SO-74' $c2 'Windows Defender: DisableAntiSpyware is not enforced' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware' 'ne' 1 -Def 0 -Gpo "$AUTP > Windows Components > Microsoft Defender Antivirus"

    ###########################################################################
    # 4. WINDOWS FIREWALL (effective configuration)
    ###########################################################################
    $cfw = 'Windows Firewall'
    $fwProfiles = @()
    try { $fwProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) } catch { }
    foreach ($pn in @('Domain', 'Private', 'Public')) {
        $p = $fwProfiles | Where-Object { $_.Name -eq $pn }
        $pfx = 'FW-' + $pn.Substring(0, 3).ToUpper()
        $fixBase = "GPO: Computer Configuration > Windows Settings > Security Settings > Windows Defender Firewall with Advanced Security > Properties > $pn Profile  (Set-NetFirewallProfile -Profile $pn ...)"
        if (-not $p) {
            Add-Result "$pfx-01" $cfw "$pn profile: Firewall state = On" 'L1' 'Manual' 'On' 'Get-NetFirewallProfile unavailable' $fixBase
            continue
        }
        $on = ("$($p.Enabled)" -match 'True|1')
        $st = 'Fail'; if ($on) { $st = 'Pass' }
        Add-Result "$pfx-01" $cfw "$pn profile: Firewall state = On" 'L1' $st 'On' "$($p.Enabled)" $fixBase
        $st = 'Fail'; if ("$($p.DefaultInboundAction)" -match 'Block|4') { $st = 'Pass' }
        Add-Result "$pfx-02" $cfw "$pn profile: Inbound connections = Block (default)" 'L1' $st 'Block' "$($p.DefaultInboundAction)" $fixBase
        $st = 'Fail'; if ("$($p.DefaultOutboundAction)" -match 'Allow|2') { $st = 'Pass' }
        Add-Result "$pfx-03" $cfw "$pn profile: Outbound connections = Allow (default) / Block only if fully managed" 'L1' $st 'Allow (or fully managed Block)' "$($p.DefaultOutboundAction)" $fixBase
        $sz = [int64]$p.LogMaxSizeKilobytes
        $st = 'Fail'; if ($sz -ge 16384) { $st = 'Pass' }
        Add-Result "$pfx-04" $cfw "$pn profile: Logging size limit >= 16384 KB" 'L1' $st '>= 16384' "$sz" $fixBase
        $st = 'Fail'; if ("$($p.LogBlocked)" -match 'True|1') { $st = 'Pass' }
        Add-Result "$pfx-05" $cfw "$pn profile: Log dropped packets = Yes" 'L1' $st 'True' "$($p.LogBlocked)" $fixBase
        $st = 'Fail'; if ("$($p.LogAllowed)" -match 'True|1') { $st = 'Pass' }
        Add-Result "$pfx-06" $cfw "$pn profile: Log successful connections = Yes" 'L1' $st 'True' "$($p.LogAllowed)" $fixBase
    }

    ###########################################################################
    # 5. ADVANCED AUDIT POLICY
    ###########################################################################
    AudChk 'AU-01' 'Credential Validation' 'L1' 'All' '{0CCE923F-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-02' 'Kerberos Authentication Service' 'L1' 'DC' '{0CCE9242-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-03' 'Kerberos Service Ticket Operations' 'L1' 'DC' '{0CCE9240-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-04' 'Application Group Management' 'L1' 'All' '{0CCE9239-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-05' 'Computer Account Management' 'L1' 'Server' '{0CCE9236-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-06' 'Distribution Group Management' 'L1' 'DC' '{0CCE9238-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-07' 'Other Account Management Events' 'L1' 'Server' '{0CCE923A-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-08' 'Security Group Management' 'L1' 'All' '{0CCE9237-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-09' 'User Account Management' 'L1' 'All' '{0CCE9235-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-10' 'Plug and Play Events' 'L1' 'All' '{0CCE9248-69AE-11D9-BED3-505054503030}' 'S' -Min 14393
    AudChk 'AU-11' 'Process Creation' 'L1' 'All' '{0CCE922B-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-12' 'Directory Service Access' 'L1' 'DC' '{0CCE923B-69AE-11D9-BED3-505054503030}' 'F'
    AudChk 'AU-13' 'Directory Service Changes' 'L1' 'DC' '{0CCE923C-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-14' 'Account Lockout' 'L1' 'All' '{0CCE9217-69AE-11D9-BED3-505054503030}' 'F'
    AudChk 'AU-15' 'Group Membership' 'L1' 'All' '{0CCE9249-69AE-11D9-BED3-505054503030}' 'S' -Min 14393
    AudChk 'AU-16' 'Logoff' 'L1' 'All' '{0CCE9216-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-17' 'Logon' 'L1' 'All' '{0CCE9215-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-18' 'Other Logon/Logoff Events' 'L1' 'All' '{0CCE921C-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-19' 'Special Logon' 'L1' 'All' '{0CCE921B-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-20' 'Detailed File Share' 'L1' 'All' '{0CCE9244-69AE-11D9-BED3-505054503030}' 'F'
    AudChk 'AU-21' 'File Share' 'L1' 'All' '{0CCE9224-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-22' 'Other Object Access Events' 'L1' 'All' '{0CCE9227-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-23' 'Removable Storage' 'L1' 'All' '{0CCE9245-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-24' 'Audit Policy Change' 'L1' 'All' '{0CCE922F-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-25' 'Authentication Policy Change' 'L1' 'All' '{0CCE9230-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-26' 'Authorization Policy Change' 'L1' 'All' '{0CCE9231-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-27' 'MPSSVC Rule-Level Policy Change' 'L1' 'All' '{0CCE9232-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-28' 'Other Policy Change Events' 'L1' 'All' '{0CCE9234-69AE-11D9-BED3-505054503030}' 'F'
    AudChk 'AU-29' 'Sensitive Privilege Use' 'L1' 'All' '{0CCE9228-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-30' 'IPsec Driver' 'L1' 'All' '{0CCE9213-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-31' 'Other System Events' 'L1' 'All' '{0CCE9214-69AE-11D9-BED3-505054503030}' 'SF'
    AudChk 'AU-32' 'Security State Change' 'L1' 'All' '{0CCE9210-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-33' 'Security System Extension' 'L1' 'All' '{0CCE9211-69AE-11D9-BED3-505054503030}' 'S'
    AudChk 'AU-34' 'System Integrity' 'L1' 'All' '{0CCE9212-69AE-11D9-BED3-505054503030}' 'SF'

    ###########################################################################
    # 6. ADMINISTRATIVE TEMPLATES (computer)
    ###########################################################################
    $EXP = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    RegChk 'AT-01' $c3 'Turn off AutoPlay on all drives' 'L1' 'All' $EXP 'NoDriveTypeAutoRun' 'eq' 255 -Gpo "$AUTP > Windows Components > AutoPlay Policies"
    RegChk 'AT-02' $c3 'Set the default behavior for AutoRun = Do not execute any autorun commands' 'L1' 'All' $EXP 'NoAutorun' 'eq' 1 -Gpo "$AUTP > Windows Components > AutoPlay Policies"
    RegChk 'AT-03' $c3 'Disallow Autoplay for non-volume devices' 'L1' 'All' "$POL\Explorer" 'NoAutoplayfornonVolume' 'eq' 1 -Gpo "$AUTP > Windows Components > AutoPlay Policies"
    RegChk 'AT-04' $c3 'Event Log: Application log maximum size >= 32768 KB' 'L1' 'All' "$POL\EventLog\Application" 'MaxSize' 'ge' 32768 -Gpo "$AUTP > Windows Components > Event Log Service > Application"
    RegChk 'AT-05' $c3 'Event Log: Security log maximum size >= 196608 KB' 'L1' 'All' "$POL\EventLog\Security" 'MaxSize' 'ge' 196608 -Gpo "$AUTP > Windows Components > Event Log Service > Security"
    RegChk 'AT-06' $c3 'Event Log: Setup log maximum size >= 32768 KB' 'L1' 'All' "$POL\EventLog\Setup" 'MaxSize' 'ge' 32768 -Gpo "$AUTP > Windows Components > Event Log Service > Setup"
    RegChk 'AT-07' $c3 'Event Log: System log maximum size >= 32768 KB' 'L1' 'All' "$POL\EventLog\System" 'MaxSize' 'ge' 32768 -Gpo "$AUTP > Windows Components > Event Log Service > System"
    RegChk 'AT-08' $c3 'PowerShell: Turn on PowerShell Script Block Logging' 'L1' 'All' "$POL\PowerShell\ScriptBlockLogging" 'EnableScriptBlockLogging' 'eq' 1 -Min 9600 -Gpo "$AUTP > Windows Components > Windows PowerShell"
    RegChk 'AT-09' $c3 'PowerShell: Turn on PowerShell Transcription' 'L2' 'All' "$POL\PowerShell\Transcription" 'EnableTranscripting' 'eq' 1 -Min 9600 -Gpo "$AUTP > Windows Components > Windows PowerShell"
    RegChk 'AT-10' $c3 'WinRM Client: Allow Basic authentication = Disabled' 'L1' 'All' "$POL\WinRM\Client" 'AllowBasic' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Client"
    RegChk 'AT-11' $c3 'WinRM Client: Allow unencrypted traffic = Disabled' 'L1' 'All' "$POL\WinRM\Client" 'AllowUnencryptedTraffic' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Client"
    RegChk 'AT-12' $c3 'WinRM Client: Disallow Digest authentication' 'L1' 'All' "$POL\WinRM\Client" 'AllowDigest' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Client"
    RegChk 'AT-13' $c3 'WinRM Service: Allow Basic authentication = Disabled' 'L1' 'All' "$POL\WinRM\Service" 'AllowBasic' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Service"
    RegChk 'AT-14' $c3 'WinRM Service: Allow unencrypted traffic = Disabled' 'L1' 'All' "$POL\WinRM\Service" 'AllowUnencryptedTraffic' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Service"
    RegChk 'AT-15' $c3 'WinRM Service: Disallow WinRM from storing RunAs credentials' 'L1' 'All' "$POL\WinRM\Service" 'DisableRunAs' 'eq' 1 -Gpo "$AUTP > Windows Components > Windows Remote Management (WinRM) > WinRM Service"
    RegChk 'AT-16' $c3 'RDS: Always prompt for password upon connection' 'L1' 'All' $TSP 'fPromptForPassword' 'eq' 1 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Security"
    RegChk 'AT-17' $c3 'RDS: Require secure RPC communication' 'L1' 'All' $TSP 'fEncryptRPCTraffic' 'eq' 1 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Security"
    RegChk 'AT-18' $c3 'RDS: Set client connection encryption level = High' 'L1' 'All' $TSP 'MinEncryptionLevel' 'eq' 3 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Security"
    RegChk 'AT-19' $c3 'RDS: Require user authentication for remote connections by using Network Level Authentication' 'L1' 'All' $TSP 'UserAuthentication' 'eq' 1 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Security"
    RegChk 'AT-20' $c3 'RDS: Require use of specific security layer (SSL)' 'L1' 'All' $TSP 'SecurityLayer' 'eq' 2 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Security"
    RegChk 'AT-21' $c3 'RDS: Do not allow passwords to be saved' 'L1' 'All' $TSP 'DisablePasswordSaving' 'eq' 1 -Gpo "$AUTP > Windows Components > Remote Desktop Services > Connections"
    RegChk 'AT-22' $c3 'RDS: Set time limit for active but idle sessions (15 minutes or less)' 'L2' 'All' $TSP 'MaxIdleTime' 'range' @(1, 900000) -Gpo "$AUTP > Windows Components > Remote Desktop Services > Session Time Limits"
    RegChk 'AT-23' $c3 'RDS: Set time limit for disconnected sessions (1 minute or less)' 'L2' 'All' $TSP 'MaxDisconnectionTime' 'range' @(1, 60000) -Gpo "$AUTP > Windows Components > Remote Desktop Services > Session Time Limits"
    RegChk 'AT-24' $c3 'Remote Assistance: Configure Offer Remote Assistance = Disabled' 'L1' 'All' $TSP 'fAllowUnsolicited' 'eq' 0 -Gpo "$AUTP > System > Remote Assistance"
    RegChk 'AT-25' $c3 'Remote Assistance: Configure Solicited Remote Assistance = Disabled' 'L1' 'All' $TSP 'fAllowToGetHelp' 'eq' 0 -Gpo "$AUTP > System > Remote Assistance"
    RegChk 'AT-26' $c3 'Allow Telemetry (0 Security or 1 Basic)' 'L1' 'All' "$POL\DataCollection" 'AllowTelemetry' 'range' @(0, 1) -Min 10240 -Gpo "$AUTP > Windows Components > Data Collection and Preview Builds"
    RegChk 'AT-27' $c3 'Windows Installer: Always install with elevated privileges = Disabled' 'L1' 'All' "$POL\Installer" 'AlwaysInstallElevated' 'eq' 0 -Def 0 -Gpo "$AUTP > Windows Components > Windows Installer"
    RegChk 'AT-28' $c3 'Printers: Point and Print restrictions - only administrators can install drivers' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators' 'eq' 1 -Gpo "$AUTP > Printers"
    RegChk 'AT-29' $c3 'Printers: Point and Print - do not show warning/elevation on install = Disabled' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'NoWarningNoElevationOnInstall' 'eq' 0 -Def 0 -Gpo "$AUTP > Printers"
    RegChk 'AT-30' $c3 'Printers: Point and Print - do not show warning/elevation on update = Disabled' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'UpdatePromptSettings' 'eq' 0 -Def 0 -Gpo "$AUTP > Printers"
    RegChk 'AT-31' $c3 'Printers: Allow Print Spooler to accept client connections = Disabled' 'L1' 'Server' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint' 'eq' 2 -Min 14393 -Gpo "$AUTP > Printers"
    RegChk 'AT-32' $c3 'Credential UI: Do not display the password reveal button' 'L1' 'All' "$POL\CredUI" 'DisablePasswordReveal' 'eq' 1 -Min 9600 -Gpo "$AUTP > Windows Components > Credential User Interface"
    RegChk 'AT-33' $c3 'Credential UI: Enumerate administrator accounts on elevation = Disabled' 'L1' 'All' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' 'EnumerateAdministrators' 'eq' 0 -Gpo "$AUTP > Windows Components > Credential User Interface"
    RegChk 'AT-34' $c3 'DNS Client: Turn off multicast name resolution (LLMNR) = Enabled' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 'eq' 0 -Min 14393 -Gpo "$AUTP > Network > DNS Client"
    RegChk 'AT-35' $c3 'Lanman Workstation: Enable insecure guest logons = Disabled' 'L1' 'All' "$POL\LanmanWorkstation" 'AllowInsecureGuestAuth' 'eq' 0 -Min 14393 -Gpo "$AUTP > Network > Lanman Workstation"
    RegChk 'AT-36' $c3 'Network Connections: Prohibit use of Internet Connection Sharing' 'L1' 'All' "$POL\Network Connections" 'NC_ShowSharedAccessUI' 'eq' 0 -Gpo "$AUTP > Network > Network Connections"
    RegChk 'AT-37' $c3 'Logon: Do not display network selection UI' 'L1' 'All' "$POL\System" 'DontDisplayNetworkSelectionUI' 'eq' 1 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-38' $c3 'Logon: Do not enumerate connected users on domain-joined computers' 'L1' 'All' "$POL\System" 'DontEnumerateConnectedUsers' 'eq' 1 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-39' $c3 'Logon: Enumerate local users on domain-joined computers = Disabled' 'L1' 'MSWS' "$POL\System" 'EnumerateLocalUsers' 'eq' 0 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-40' $c3 'Logon: Turn off app notifications on the lock screen' 'L1' 'All' "$POL\System" 'DisableLockScreenAppNotifications' 'eq' 1 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-41' $c3 'Logon: Turn off picture password sign-in' 'L1' 'All' "$POL\System" 'BlockDomainPicturePassword' 'eq' 1 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-42' $c3 'Logon: Turn on convenience PIN sign-in = Disabled' 'L1' 'All' "$POL\System" 'AllowDomainPINLogon' 'eq' 0 -Gpo "$AUTP > System > Logon"
    RegChk 'AT-43' $c3 'RPC: Restrict Unauthenticated RPC clients = Authenticated' 'L1' 'MS' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' 'RestrictRemoteClients' 'eq' 1 -Gpo "$AUTP > System > Remote Procedure Call"
    RegChk 'AT-44' $c3 'RPC: Enable RPC Endpoint Mapper Client Authentication' 'L1' 'MS' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' 'EnableAuthEpResolution' 'eq' 1 -Gpo "$AUTP > System > Remote Procedure Call"
    RegChk 'AT-45' $c3 'Windows Defender SmartScreen enabled' 'L1' 'WS' "$POL\System" 'EnableSmartScreen' 'eq' 1 -Gpo "$AUTP > Windows Components > File Explorer"
    RegChk 'AT-46' $c3 'Personalization: Prevent enabling lock screen camera' 'L1' 'All' "$POL\Personalization" 'NoLockScreenCamera' 'eq' 1 -Min 10240 -Gpo "$AUTP > Control Panel > Personalization"
    RegChk 'AT-47' $c3 'Personalization: Prevent enabling lock screen slide show' 'L1' 'All' "$POL\Personalization" 'NoLockScreenSlideshow' 'eq' 1 -Min 10240 -Gpo "$AUTP > Control Panel > Personalization"
    RegChk 'AT-48' $c3 'SEHOP: Enable Structured Exception Handling Overwrite Protection' 'L1' 'All' "$SMG\kernel" 'DisableExceptionChainValidation' 'eq' 0 -Def 0 -Gpo "MS Security Guide ADMX > Enable SEHOP"
    RegChk 'AT-49' $c3 'Windows Update: Configure Automatic Updates not disabled (NoAutoUpdate = 0)' 'L1' 'All' "$POL\WindowsUpdate\AU" 'NoAutoUpdate' 'eq' 0 -Def 0 -Gpo "$AUTP > Windows Components > Windows Update"
    RegChk 'AT-50' $c3 'Windows Update: No auto-restart with logged on users for scheduled installations = Disabled' 'L1' 'All' "$POL\WindowsUpdate\AU" 'NoAutoRebootWithLoggedOnUsers' 'eq' 0 -Def 0 -Gpo "$AUTP > Windows Components > Windows Update"
    RegChk 'AT-51' $c3 'Early Launch Antimalware: Boot-Start Driver Initialization Policy (Good, unknown, bad but critical)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' 'DriverLoadPolicy' 'eq' 3 -Min 9200 -Gpo "$AUTP > System > Early Launch Antimalware"
    RegChk 'AT-52' $c3 'Group Policy: Configure registry policy processing - process even if GPOs have not changed' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' 'NoGPOListChanges' 'eq' 0 -Gpo "$AUTP > System > Group Policy"
    RegChk 'AT-53' $c3 'Windows Consumer Features: Turn off Microsoft consumer experiences' 'L1' 'WS' "$POL\CloudContent" 'DisableWindowsConsumerFeatures' 'eq' 1 -Min 10240 -Gpo "$AUTP > Windows Components > Cloud Content"
    RegChk 'AT-54' $c3 'Search: Allow indexing of encrypted files = Disabled' 'L2' 'All' "$POL\Windows Search" 'AllowIndexingEncryptedStoresOrItems' 'eq' 0 -Min 10240 -Gpo "$AUTP > Windows Components > Search"
    RegChk 'AT-55' $c3 'WinRM Service: Allow remote shell access = Disabled' 'L2' 'All' "$POL\WinRM\Service\WinRS" 'AllowRemoteShellAccess' 'eq' 0 -Gpo "$AUTP > Windows Components > Windows Remote Shell"
    RegChk 'AT-56' $c3 'Defender: Real-time protection not disabled by policy' 'L1' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring' 'ne' 1 -Def 0 -Gpo "$AUTP > Windows Components > Microsoft Defender Antivirus > Real-time Protection"
    RegChk 'AT-57' $c3 'Defender: Network Protection enabled (Block)' 'L2' 'All' 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection' 'EnableNetworkProtection' 'eq' 1 -Min 14393 -Gpo "$AUTP > Windows Components > Microsoft Defender Antivirus > Microsoft Defender Exploit Guard > Network Protection"

    ###########################################################################
    # 7. SYSTEM SERVICES that should be disabled
    ###########################################################################
    $svcList = @(
        @('Browser', 'Computer Browser', 'L1', 'All', 0, 14393),
        @('IISADMIN', 'IIS Admin Service', 'L1', 'Server', 0, 0),
        @('irmon', 'Infrared monitor service', 'L1', 'All', 0, 0),
        @('LxssManager', 'LxssManager', 'L1', 'All', 17763, 0),
        @('FTPSVC', 'Microsoft FTP Service', 'L1', 'Server', 0, 0),
        @('sshd', 'OpenSSH SSH Server', 'L1', 'All', 0, 0),
        @('RpcLocator', 'Remote Procedure Call (RPC) Locator', 'L1', 'All', 0, 0),
        @('RemoteAccess', 'Routing and Remote Access', 'L1', 'All', 0, 0),
        @('simptcp', 'Simple TCP/IP Services', 'L1', 'All', 0, 0),
        @('SNMP', 'SNMP Service', 'L1', 'All', 0, 0),
        @('SSDPSRV', 'SSDP Discovery', 'L1', 'All', 0, 0),
        @('upnphost', 'UPnP Device Host', 'L1', 'All', 0, 0),
        @('WMSvc', 'Web Management Service', 'L1', 'Server', 0, 0),
        @('WMPNetworkSvc', 'Windows Media Player Network Sharing Service', 'L1', 'All', 0, 0),
        @('icssvc', 'Windows Mobile Hotspot Service', 'L1', 'All', 14393, 0),
        @('W3SVC', 'World Wide Web Publishing Service', 'L1', 'Server', 0, 0),
        @('XblAuthManager', 'Xbox Live Auth Manager', 'L1', 'All', 10240, 0),
        @('XblGameSave', 'Xbox Live Game Save', 'L1', 'All', 10240, 0),
        @('XboxGipSvc', 'Xbox Accessory Management Service', 'L1', 'All', 10240, 0),
        @('XboxNetApiSvc', 'Xbox Live Networking Service', 'L1', 'All', 10240, 0),
        @('MapsBroker', 'Downloaded Maps Manager', 'L2', 'All', 10240, 0),
        @('lfsvc', 'Geolocation Service', 'L2', 'All', 10240, 0),
        @('RemoteRegistry', 'Remote Registry', 'L2', 'All', 0, 0),
        @('SharedAccess', 'Internet Connection Sharing (ICS)', 'L2', 'All', 0, 0),
        @('bthserv', 'Bluetooth Support Service', 'L2', 'Server', 0, 0),
        @('MSiSCSI', 'Microsoft iSCSI Initiator Service', 'L2', 'MSWS', 0, 0),
        @('TlntSvr', 'Telnet', 'L1', 'All', 0, 0)
    )
    $svcIdx = 0
    foreach ($s in $svcList) {
        $svcIdx++
        SvcChk ('SV-' + $svcIdx.ToString('00')) $s[1] $s[2] $s[3] $s[0] -Min $s[4]
    }
    # Print Spooler: disabled on DCs (L1), recommended on member servers (L2)
    SvcChk 'SV-90' 'Print Spooler' 'L1' 'DC' 'Spooler'
    SvcChk 'SV-91' 'Print Spooler' 'L2' 'MS' 'Spooler'

    ###########################################################################
    # 8. EXTRA HARDENING (not part of CIS numbering but widely expected)
    ###########################################################################
    # SMBv1
    $smb1Detail = @(); $smb1On = $false
    try {
        $cfg = Get-SmbServerConfiguration -ErrorAction Stop
        if ($cfg.EnableSMB1Protocol) { $smb1On = $true; $smb1Detail += 'SMB server: SMB1 protocol ENABLED' } else { $smb1Detail += 'SMB server: SMB1 disabled' }
    }
    catch {
        $v = Get-Reg $LMS 'SMB1'
        if ($null -eq $v -and $build -lt 17763) { $smb1On = $true; $smb1Detail += 'SMB1 registry value not set (default enabled on this OS)' }
        elseif ($v -eq 1) { $smb1On = $true; $smb1Detail += 'SMB1 registry value = 1' }
    }
    try {
        if ($isWS) { $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop; if ($f.State -eq 'Enabled') { $smb1On = $true; $smb1Detail += 'Windows feature SMB1Protocol installed' } }
        else { $f = Get-WindowsFeature -Name FS-SMB1 -ErrorAction Stop; if ($f.Installed) { $smb1On = $true; $smb1Detail += 'Windows feature FS-SMB1 installed' } }
    }
    catch { }
    $st = 'Pass'; if ($smb1On) { $st = 'Fail' }
    Add-Result 'BP-01' $c4 'SMBv1 is disabled / not installed' 'L1' $st 'Disabled' ($smb1Detail -join '; ') 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (client OS)  /  Uninstall-WindowsFeature FS-SMB1 (server)  /  Set-SmbServerConfiguration -EnableSMB1Protocol $false' $smb1Detail
    RegChk 'BP-02' $c4 'SMBv1 client driver (mrxsmb10) disabled' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 'eq' 4 -Def 4 -Gpo "Registry only (sc.exe config mrxsmb10 start= disabled)"

    # TLS / SSL protocol hardening (SCHANNEL)
    $schan = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $tlsDefOff = ($build -ge 26100)
    RegChk 'BP-03' $c4 'SCHANNEL: SSL 2.0 server disabled' 'L1' 'All' "$schan\SSL 2.0\Server" 'Enabled' 'eq' 0 -Def 0 -Gpo "Registry (IISCrypto / GPO)"
    RegChk 'BP-04' $c4 'SCHANNEL: SSL 3.0 server disabled' 'L1' 'All' "$schan\SSL 3.0\Server" 'Enabled' 'eq' 0 -Gpo "Registry (IISCrypto / GPO)"
    if ($tlsDefOff) {
        RegChk 'BP-05' $c4 'SCHANNEL: TLS 1.0 server disabled' 'L1' 'All' "$schan\TLS 1.0\Server" 'Enabled' 'eq' 0 -Def 0 -Gpo "Registry (IISCrypto / GPO)"
        RegChk 'BP-06' $c4 'SCHANNEL: TLS 1.1 server disabled' 'L1' 'All' "$schan\TLS 1.1\Server" 'Enabled' 'eq' 0 -Def 0 -Gpo "Registry (IISCrypto / GPO)"
    }
    else {
        RegChk 'BP-05' $c4 'SCHANNEL: TLS 1.0 server disabled' 'L1' 'All' "$schan\TLS 1.0\Server" 'Enabled' 'eq' 0 -Gpo "Registry (IISCrypto / GPO)"
        RegChk 'BP-06' $c4 'SCHANNEL: TLS 1.1 server disabled' 'L1' 'All' "$schan\TLS 1.1\Server" 'Enabled' 'eq' 0 -Gpo "Registry (IISCrypto / GPO)"
    }

    # Live RDP NLA state
    RegChk 'BP-07' $c4 'RDP listener requires Network Level Authentication (effective)' 'L1' 'All' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 'eq' 1 -Def 1 -Min 9200 -Gpo "System Properties > Remote > 'Allow connections only from computers running Remote Desktop with NLA'"

    # Autologon password in clear text
    RegChk 'BP-08' $c4 'No plain-text AutoLogon password stored (Winlogon\DefaultPassword)' 'L1' 'All' $WLG 'DefaultPassword' 'absent' $null -Gpo "Remove the DefaultPassword value / use Sysinternals Autologon (LSA secret)"

    # NetBIOS over TCP/IP
    $nbBad = @()
    $nbRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    $ifs = Get-ChildItem $nbRoot
    foreach ($i in $ifs) {
        $nv = $i.GetValue('NetbiosOptions', 0)
        if ([int]$nv -ne 2) { $nbBad += ($i.PSChildName + ' : NetbiosOptions=' + $nv) }
    }
    if ($ifs) {
        $st = 'Pass'; if ($nbBad.Count -gt 0) { $st = 'Fail' }
        Add-Result 'BP-09' $c4 'NetBIOS over TCP/IP disabled on all interfaces' 'L2' $st 'NetbiosOptions = 2 on every interface' "$($nbBad.Count) interface(s) not disabled" 'Network adapter > IPv4 > Advanced > WINS > Disable NetBIOS over TCP/IP (or DHCP option 001 vendor-specific = 2)' $nbBad
    }

    # Credential Guard / VBS
    if ($isMS -or $isWS) {
        RegChk 'BP-10' $c4 'Virtualization Based Security enabled' 'L2' 'MSWS' 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' 'EnableVirtualizationBasedSecurity' 'eq' 1 -Min 14393 -Gpo "$AUTP > System > Device Guard"
        RegChk 'BP-11' $c4 'Credential Guard configured (LsaCfgFlags 1 or 2)' 'L2' 'MSWS' $LSA 'LsaCfgFlags' 'in' @(1, 2) -Min 14393 -Gpo "$AUTP > System > Device Guard"
    }

    # LAPS
    if ($isMS -or $isWS) {
        $lapsLegacy = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
        $lapsWin = Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS' 'BackupDirectory'
        $lapsDll = Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll"
        $lapsOk = ($lapsLegacy -eq 1) -or ($lapsWin -in @(1, 2))
        $actual = 'No LAPS policy detected'
        if ($lapsLegacy -eq 1) { $actual = 'Legacy LAPS (AdmPwd) enabled' } elseif ($lapsWin -in @(1, 2)) { $actual = 'Windows LAPS policy configured' } elseif ($lapsDll) { $actual = 'Legacy LAPS client installed but policy not enabled' }
        $st = 'Fail'; if ($lapsOk) { $st = 'Pass' }
        Add-Result 'BP-12' $c4 'Local administrator password is managed by LAPS (legacy or Windows LAPS)' 'L1' $st 'LAPS enabled by policy' $actual 'Deploy Windows LAPS (built in since 2022-04 cumulative updates) or Microsoft LAPS and enable the "Configure password backup directory" / "Enable local admin password management" policies.'
    }

    # Defender / Antivirus
    $avStatus = 'Manual'; $avActual = ''
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $sigAge = [int]$mp.AntivirusSignatureAge
        $avActual = "AMService=$($mp.AMServiceEnabled); RealTime=$($mp.RealTimeProtectionEnabled); SignatureAge=$sigAge day(s); Engine=$($mp.AMEngineVersion)"
        if ($mp.AMServiceEnabled -and $mp.RealTimeProtectionEnabled -and $sigAge -le 7) { $avStatus = 'Pass' } else { $avStatus = 'Fail' }
    }
    catch {
        $av = $null
        try { $av = Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiVirusProduct } catch { }
        if ($av) { $avActual = 'Third-party AV detected: ' + (($av | ForEach-Object { $_.displayName }) -join ', ') + ' (verify real-time protection and signature age manually)' }
        else { $avActual = 'No Defender cmdlets and no AV product reported by Security Center'; $avStatus = 'Fail' }
    }
    Add-Result 'BP-13' $c4 'Anti-malware active, real-time protection on, signatures <= 7 days old' 'L1' $avStatus 'Real-time protection enabled and up to date' $avActual 'Enable Microsoft Defender Antivirus (or ensure the third-party EDR is healthy) and update signatures.'

    # Patch currency
    $hf = $null
    try { $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 } catch { }
    if ($hf) {
        $age = [int]((Get-Date) - [datetime]$hf.InstalledOn).TotalDays
        $st = 'Fail'; if ($age -le 60) { $st = 'Pass' }
        Add-Result 'BP-14' $c4 'Latest security update installed within the last 60 days' 'L1' $st '<= 60 days' "Last update $($hf.HotFixID) installed $age day(s) ago ($(([datetime]$hf.InstalledOn).ToString('yyyy-MM-dd')))" 'Install the latest monthly cumulative update (WSUS / Windows Update / Intune).'
    }
    else { Add-Result 'BP-14' $c4 'Latest security update installed within the last 60 days' 'L1' 'Manual' '<= 60 days' 'Could not read hotfix history' 'Verify patch level with Windows Update history.' }

    # Lifecycle
    $eol = $null; $eolNote = ''
    if ($build -eq 9200) { $eol = [datetime]'2023-10-10'; $eolNote = 'Server 2012 (ESU ended 2026-10-13)' }
    elseif ($build -eq 9600) { $eol = [datetime]'2023-10-10'; $eolNote = 'Server 2012 R2 (ESU ended 2026-10-13)' }
    elseif ($build -eq 14393 -and -not $isWS) { $eol = [datetime]'2027-01-12'; $eolNote = 'Server 2016' }
    elseif ($build -eq 17763 -and -not $isWS) { $eol = [datetime]'2029-01-09'; $eolNote = 'Server 2019' }
    elseif ($build -eq 20348) { $eol = [datetime]'2031-10-14'; $eolNote = 'Server 2022' }
    elseif ($build -ge 26100 -and -not $isWS) { $eol = [datetime]'2034-10-10'; $eolNote = 'Server 2025' }
    elseif ($isWS -and $build -lt 22000) { $eol = [datetime]'2025-10-14'; $eolNote = 'Windows 10 22H2 and older (ESU only afterwards)' }
    elseif ($isWS -and $build -eq 22000) { $eol = [datetime]'2023-10-10'; $eolNote = 'Windows 11 21H2 (Home/Pro)' }
    elseif ($isWS -and $build -eq 22621) { $eol = [datetime]'2024-10-08'; $eolNote = 'Windows 11 22H2 (Home/Pro; Enterprise/Edu 2025-10-14)' }
    if ($eol) {
        $st = 'Pass'; if ((Get-Date) -gt $eol) { $st = 'Fail' }
        Add-Result 'BP-15' $c4 'Operating system / build is within Microsoft support' 'L1' $st 'Supported' "$eolNote - end of support $($eol.ToString('yyyy-MM-dd'))" 'Upgrade to a supported release (or enrol in Extended Security Updates) and document the risk acceptance.'
    }
    else { Add-Result 'BP-15' $c4 'Operating system / build is within Microsoft support' 'L1' 'Manual' 'Supported' "Build $build - verify against the Microsoft lifecycle page" 'Check https://learn.microsoft.com/lifecycle for this build / feature update.' }

    # Secure boot / BitLocker
    try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; $st = 'Fail'; if ($sb) { $st = 'Pass' }; Add-Result 'BP-16' $c4 'Secure Boot is enabled' 'L2' $st 'Enabled' "$sb" 'Enable UEFI Secure Boot in firmware (requires UEFI / GPT).' }
    catch { Add-Result 'BP-16' $c4 'Secure Boot is enabled' 'L2' 'Manual' 'Enabled' 'Not supported (legacy BIOS) or cannot be queried' 'Move to UEFI boot and enable Secure Boot.' }

    if ($isWS -or $isMS) {
        $bl = Get-WmiObject -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -Class Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'"
        if ($bl) {
            $ps = $bl.GetProtectionStatus().ProtectionStatus
            $st = 'Fail'; if ($ps -eq 1) { $st = 'Pass' }
            $txt = 'Protection OFF'; if ($ps -eq 1) { $txt = 'Protection ON' }
            $sev = 'L2'
            Add-Result 'BP-17' $c4 "BitLocker protects the OS drive ($($env:SystemDrive))" $sev $st 'Protection ON' $txt 'Enable-BitLocker -MountPoint C: -RecoveryPasswordProtector -TpmProtector (back keys up to AD / Entra ID).'
        }
        else { Add-Result 'BP-17' $c4 "BitLocker protects the OS drive ($($env:SystemDrive))" 'L2' 'Manual' 'Protection ON' 'BitLocker WMI provider not available' 'Check with manage-bde -status.' }
    }

    # PowerShell v2
    try {
        $ps2 = $false
        if ($isWS) { $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop; if ($f.State -eq 'Enabled') { $ps2 = $true } }
        elseif ($build -ge 9600) { $f = Get-WindowsFeature -Name PowerShell-V2 -ErrorAction Stop; if ($f.Installed) { $ps2 = $true } }
        if ($isWS -or $build -ge 9600) {
            $st = 'Pass'; if ($ps2) { $st = 'Fail' }
            Add-Result 'BP-18' $c4 'Windows PowerShell 2.0 engine is not installed (downgrade attack surface)' 'L1' $st 'Not installed' $(if ($ps2) { 'Installed' } else { 'Not installed' }) 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root  /  Uninstall-WindowsFeature PowerShell-V2'
        }
    }
    catch { }

    # Unquoted service paths
    $uq = @()
    foreach ($svc in (Get-WmiObject Win32_Service)) {
        $pn = [string]$svc.PathName
        if ($pn -and $pn -notmatch '^\s*"' -and $pn -match '^\s*([A-Za-z]:\\.*?\.exe)(\s|$)') {
            if ($matches[1] -match '\s') { $uq += "$($svc.Name): $pn" }
        }
    }
    $st = 'Pass'; if ($uq.Count -gt 0) { $st = 'Fail' }
    Add-Result 'BP-19' $c4 'No services with unquoted executable paths containing spaces' 'L1' $st 'None' "$($uq.Count) service(s)" 'Quote the ImagePath of each service in HKLM\SYSTEM\CurrentControlSet\Services\<name> (privilege escalation vector).' $uq

    # Non-default shares
    $shares = @(Get-WmiObject Win32_Share | Where-Object { $_.Type -eq 0 -and $_.Name -notin @('NETLOGON', 'SYSVOL') } | ForEach-Object { "$($_.Name) -> $($_.Path)" })
    Add-Result 'BP-20' $c4 'Non-default file shares (review permissions)' 'L1' 'Manual' 'Only required shares, least-privilege ACLs' "$($shares.Count) share(s)" 'Review each share with Get-SmbShareAccess; remove Everyone / Authenticated Users Full Control.' $shares

    # Local admins
    if (-not $isDC) {
        try {
            $grpName = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[1]
            $grp = [ADSI]"WinNT://./$grpName,group"
            $mem = @($grp.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' })
            $st = 'Manual'; if ($mem.Count -gt 5) { $st = 'Fail' }
            Add-Result 'BP-21' $c4 'Local Administrators group has few members (5 or fewer)' 'L1' $st '<= 5, all justified' "$($mem.Count) member(s)" 'Remove unneeded members. Use LAPS and tiered admin accounts.' $mem
        }
        catch { }
    }

    # Role specific facts
    if ($isDC) {
        $c5 = 'Domain Controller (local)'
        $dcSvcBad = @()
        foreach ($sn in @('NTDS', 'Netlogon', 'KDC', 'DNS', 'DFSR', 'W32Time', 'ADWS')) {
            $sv = Get-Service -Name $sn -ErrorAction SilentlyContinue
            if ($sv) { if ($sv.Status -ne 'Running') { $dcSvcBad += "$sn is $($sv.Status)" } }
            elseif ($sn -in @('NTDS', 'Netlogon', 'KDC')) { $dcSvcBad += "$sn not found" }
        }
        $st = 'Pass'; if ($dcSvcBad.Count -gt 0) { $st = 'Fail' }
        Add-Result 'DC-01' $c5 'Critical AD services running (NTDS, Netlogon, KDC, DNS, DFSR, W32Time, ADWS)' 'AD' $st 'All running' $(if ($dcSvcBad.Count) { $dcSvcBad -join '; ' } else { 'All running' }) 'Start the stopped services and investigate the Directory Service / System event logs.' $dcSvcBad

        $shr = @(Get-WmiObject Win32_Share | ForEach-Object { $_.Name })
        $miss = @(); foreach ($n in @('SYSVOL', 'NETLOGON')) { if ($shr -notcontains $n) { $miss += $n } }
        $st = 'Pass'; if ($miss.Count) { $st = 'Fail' }
        Add-Result 'DC-02' $c5 'SYSVOL and NETLOGON shares are published' 'AD' $st 'Both present' $(if ($miss.Count) { 'Missing: ' + ($miss -join ', ') } else { 'Present' }) 'Check DFSR / Netlogon health (dcdiag /test:sysvolcheck /test:netlogons).'

        $frs = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\NtFrs' 'Start'
        $frsSvc = Get-Service -Name 'NtFrs' -ErrorAction SilentlyContinue
        $frsOn = ($frsSvc -and $frsSvc.Status -eq 'Running')
        $st = 'Pass'; if ($frsOn) { $st = 'Fail' }
        Add-Result 'DC-03' $c5 'SYSVOL replicates with DFSR (legacy FRS not running)' 'AD' $st 'FRS stopped / disabled' $(if ($frsOn) { 'NtFrs running - SYSVOL still on FRS' } else { 'FRS not running' }) 'Migrate SYSVOL from FRS to DFSR: dfsrmig /setglobalstate 3 (Eliminated). FRS is unsupported on 2019+ DCs.'

        $src = (& w32tm.exe /query /source 2>&1 | Out-String).Trim()
        $st = 'Pass'; if ($src -match 'CMOS|Free-running|Local') { $st = 'Fail' }
        if (-not $src) { $st = 'Manual' }
        Add-Result 'DC-04' $c5 'Time source is synchronised (not local CMOS / free-running clock)' 'AD' $st 'Domain hierarchy or reliable external NTP' $src 'On the PDC emulator: w32tm /config /manualpeerlist:"time.windows.com,0x8" /syncfromflags:manual /reliable:yes /update'

        RegChk 'DC-05' $c5 'DSRM administrator logon behaviour is not "always allow network logon" (2)' 'AD' 'DC' $LSA 'DsrmAdminLogonBehavior' 'ne' 2 -Def 0 -Gpo "Registry only"
        RegChk 'DC-06' $c5 'NTLM: LmCompatibilityLevel on DC = 5' 'AD' 'DC' $LSA 'LmCompatibilityLevel' 'eq' 5 -Def 3 -Gpo "$SOPT > Network security"
    }

    ###########################################################################
    # 9. ACTIVE DIRECTORY (domain-wide) - only once per run, from a DC
    ###########################################################################
    $domainRan = $false
    if ($RunDomain -and (($isDC -and -not $SkipAD) -or $ForceAD)) {
        $ca = 'Active Directory'
        Import-Module ActiveDirectory -ErrorAction SilentlyContinue
        if (-not (Get-Command Get-ADDomain -ErrorAction SilentlyContinue)) {
            Add-Result 'AD-00' $ca 'ActiveDirectory PowerShell module available' 'AD' 'Manual' 'Module present' 'Not installed (install RSAT-AD-PowerShell)' 'Install-WindowsFeature RSAT-AD-PowerShell (server) / Add-WindowsCapability -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0 (client).'
        }
        else {
            $domainRan = $true
            function Run-AD {
                param([string]$Id, [string]$Title, [scriptblock]$Body)
                try { & $Body }
                catch { Add-Result $Id $ca $Title 'AD' 'Manual' '' ("Could not evaluate: " + $_.Exception.Message) 'Run the audit with an account that can read the directory.' }
            }
            function AdChk {
                param($Id, $Title, [bool]$Ok, $Exp, $Act, $Fix, $Ev, $Lvl = 'AD')
                $st = 'Fail'; if ($Ok) { $st = 'Pass' }
                Add-Result $Id $ca $Title $Lvl $st $Exp $Act $Fix $Ev
            }
            $UAC = '1.2.840.113556.1.4.803'
            $enabledF = "(!(userAccountControl:${UAC}:=2))"
            $dom = Get-ADDomain
            $forest = Get-ADForest
            $dn = $dom.DistinguishedName
            $domSid = $dom.DomainSID.Value
            $rootSid = (Get-ADDomain -Identity $forest.RootDomain).DomainSID.Value
            $old90 = (Get-Date).AddDays(-90).ToFileTime()

            Run-AD 'AD-01' 'Domain / forest functional level' {
                $order = @('Windows2000Domain', 'Windows2003InterimDomain', 'Windows2003Domain', 'Windows2008Domain', 'Windows2008R2Domain', 'Windows2012Domain', 'Windows2012R2Domain', 'Windows2016Domain', 'Windows2025Domain')
                $dm = [string]$dom.DomainMode; $fm = ([string]$forest.ForestMode) -replace 'Forest$', 'Domain'
                $min = [array]::IndexOf($order, 'Windows2012R2Domain')
                AdChk 'AD-01a' "Domain functional level >= Windows Server 2012 R2 (current: $dm)" (([array]::IndexOf($order, $dm) -ge $min) -or ($dm -match '202[5-9]')) '>= Windows2012R2Domain' $dm 'Raise the domain functional level after all DCs run a supported OS: Set-ADDomainMode -Identity <domain> -DomainMode Windows2016Domain'
                AdChk 'AD-01b' "Forest functional level >= Windows Server 2012 R2 (current: $($forest.ForestMode))" (([array]::IndexOf($order, $fm) -ge $min) -or ($fm -match '202[5-9]')) '>= Windows2012R2Forest' ([string]$forest.ForestMode) 'Set-ADForestMode -Identity <forest> -ForestMode Windows2016Forest'
            }
            Run-AD 'AD-02' 'AD Recycle Bin' {
                $rb = Get-ADOptionalFeature -Filter { Name -eq 'Recycle Bin Feature' }
                $on = ($rb -and $rb.EnabledScopes.Count -gt 0)
                AdChk 'AD-02' 'Active Directory Recycle Bin is enabled' $on 'Enabled' $(if ($on) { 'Enabled' } else { 'Disabled' }) 'Enable-ADOptionalFeature -Identity "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target <forest>'
            }
            Run-AD 'AD-03' 'krbtgt password age' {
                $k = Get-ADUser -Identity "$domSid-502" -Properties PasswordLastSet
                $age = [int]((Get-Date) - $k.PasswordLastSet).TotalDays
                AdChk 'AD-03' 'krbtgt password changed within the last 180 days' ($age -le 180) '<= 180 days' "$age days (last set $($k.PasswordLastSet.ToString('yyyy-MM-dd')))" 'Reset the krbtgt password twice (with replication in between) - use Microsoft New-KrbtgtKeys.ps1.'
            }
            Run-AD 'AD-04' 'Privileged group membership' {
                $da = @(Get-ADGroupMember -Identity "$domSid-512" -Recursive | Where-Object { $_.objectClass -eq 'user' })
                AdChk 'AD-04a' 'Domain Admins has 5 or fewer members' ($da.Count -le 5) '<= 5' "$($da.Count) member(s)" 'Remove standing Domain Admin membership; use just-in-time / tiered administration.' ($da | ForEach-Object { $_.SamAccountName })
                $ea = @(Get-ADGroupMember -Identity "$rootSid-519" -Server $forest.RootDomain -Recursive | Where-Object { $_.objectClass -eq 'user' })
                AdChk 'AD-04b' 'Enterprise Admins has at most 1 member (empty is best)' ($ea.Count -le 1) '<= 1' "$($ea.Count) member(s)" 'Keep Enterprise Admins empty and add accounts only when required.' ($ea | ForEach-Object { $_.SamAccountName })
                $sa = @(Get-ADGroupMember -Identity "$rootSid-518" -Server $forest.RootDomain -Recursive | Where-Object { $_.objectClass -eq 'user' })
                AdChk 'AD-04c' 'Schema Admins is empty' ($sa.Count -eq 0) 'Empty' "$($sa.Count) member(s)" 'Remove all members from Schema Admins except while changing the schema.' ($sa | ForEach-Object { $_.SamAccountName })
                $opsBad = @()
                foreach ($g in @(@('Account Operators', 'S-1-5-32-548'), @('Server Operators', 'S-1-5-32-549'), @('Print Operators', 'S-1-5-32-550'), @('Backup Operators', 'S-1-5-32-551'))) {
                    $m = @(Get-ADGroupMember -Identity $g[1])
                    if ($m.Count -gt 0) { $opsBad += "$($g[0]): " + (($m | ForEach-Object { $_.SamAccountName }) -join ', ') }
                }
                AdChk 'AD-04d' 'Built-in operator groups (Account/Server/Print/Backup Operators) are empty' ($opsBad.Count -eq 0) 'Empty' "$($opsBad.Count) group(s) with members" 'Empty these legacy groups and delegate narrowly instead.' $opsBad
                $pu = @(Get-ADGroupMember -Identity "$domSid-525" | ForEach-Object { $_.SamAccountName })
                $notIn = @($da | Where-Object { $pu -notcontains $_.SamAccountName } | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-04e' 'Domain Admins are members of Protected Users' ($notIn.Count -eq 0) 'All Domain Admins in Protected Users' "$($notIn.Count) not protected" 'Add privileged accounts to Protected Users (needs 2012 R2 DFL; test service accounts first).' $notIn
            }
            Run-AD 'AD-05' 'Built-in accounts' {
                $adm = Get-ADUser -Identity "$domSid-500" -Properties LastLogonDate, PasswordLastSet, Enabled
                AdChk 'AD-05a' 'Built-in Administrator (RID 500) has been renamed' ($adm.SamAccountName -ne 'Administrator') 'Renamed' $adm.SamAccountName 'Rename the built-in administrator account.'
                $recent = ($adm.LastLogonDate -and $adm.LastLogonDate -gt (Get-Date).AddDays(-30))
                AdChk 'AD-05b' 'Built-in Administrator (RID 500) not used in the last 30 days' (-not $recent) 'Not used (break-glass only)' $(if ($adm.LastLogonDate) { "Last logon $($adm.LastLogonDate.ToString('yyyy-MM-dd'))" } else { 'Never logged on' }) 'Use named admin accounts; keep RID 500 as an emergency account with a long random password.'
                $g = Get-ADUser -Identity "$domSid-501" -Properties Enabled
                AdChk 'AD-05c' 'Guest account is disabled' (-not $g.Enabled) 'Disabled' $(if ($g.Enabled) { 'Enabled' } else { 'Disabled' }) 'Disable-ADAccount -Identity Guest'
            }
            Run-AD 'AD-06' 'Kerberos exposure' {
                $k1 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(adminCount=1)$enabledF(!(samAccountName=krbtgt)))" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-06a' 'No privileged (adminCount=1) user accounts with an SPN (Kerberoastable)' ($k1.Count -eq 0) 'None' "$($k1.Count) account(s)" 'Remove the SPN, or convert to a gMSA with a 120+ character password.' $k1
                $k2 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)$enabledF(!(samAccountName=krbtgt)))" | ForEach-Object { $_.SamAccountName })
                Add-Result 'AD-06b' $ca 'Enabled user accounts with SPNs (service accounts - prefer gMSA)' 'AD' 'Manual' 'Use gMSA / long random passwords' "$($k2.Count) account(s)" 'Migrate to group Managed Service Accounts.' $k2
                $k3 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:${UAC}:=4194304)$enabledF)" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-06c' 'No accounts with "Do not require Kerberos pre-authentication" (AS-REP roastable)' ($k3.Count -eq 0) 'None' "$($k3.Count) account(s)" 'Clear the DONT_REQ_PREAUTH flag: Set-ADAccountControl -DoesNotRequirePreAuth $false' $k3
                $k4 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:${UAC}:=2097152)$enabledF)" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-06d' 'No accounts restricted to DES-only Kerberos encryption' ($k4.Count -eq 0) 'None' "$($k4.Count) account(s)" 'Set-ADAccountControl -UseDESKeyOnly $false' $k4
                $k5 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:${UAC}:=128)$enabledF)" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-06e' 'No accounts storing passwords with reversible encryption' ($k5.Count -eq 0) 'None' "$($k5.Count) account(s)" 'Set-ADAccountControl -AllowReversiblePasswordEncryption $false and reset the password.' $k5
            }
            Run-AD 'AD-07' 'Delegation' {
                $u = @(Get-ADObject -LDAPFilter "(&(|(objectCategory=person)(objectCategory=computer))(userAccountControl:${UAC}:=524288)$enabledF(!(primaryGroupID=516))(!(primaryGroupID=521)))" | ForEach-Object { $_.Name })
                AdChk 'AD-07' 'No user / computer objects (excluding DCs) trusted for unconstrained delegation' ($u.Count -eq 0) 'None' "$($u.Count) object(s)" 'Replace with constrained / resource-based constrained delegation; mark sensitive accounts "Account is sensitive and cannot be delegated".' $u
            }
            Run-AD 'AD-08' 'Account hygiene' {
                $n1 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:${UAC}:=65536)$enabledF)" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-08a' 'No enabled user accounts with "Password never expires"' ($n1.Count -eq 0) 'None' "$($n1.Count) account(s)" 'Clear PasswordNeverExpires (service accounts: use gMSA).' $n1
                $n2 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(userAccountControl:${UAC}:=32)$enabledF)" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-08b' 'No enabled user accounts with "Password not required"' ($n2.Count -eq 0) 'None' "$($n2.Count) account(s)" 'Set-ADAccountControl -PasswordNotRequired $false and set a password.' $n2
                $s1 = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)$enabledF(lastLogonTimestamp<=$old90))" | ForEach-Object { $_.SamAccountName })
                AdChk 'AD-08c' 'No enabled user accounts inactive for more than 90 days' ($s1.Count -eq 0) 'None' "$($s1.Count) account(s)" 'Disable and later delete stale accounts (joiner / mover / leaver process).' $s1
                $s2 = @(Get-ADComputer -LDAPFilter "(&(objectCategory=computer)$enabledF(lastLogonTimestamp<=$old90))" | ForEach-Object { $_.Name })
                AdChk 'AD-08d' 'No enabled computer accounts inactive for more than 90 days' ($s2.Count -eq 0) 'None' "$($s2.Count) account(s)" 'Disable and delete stale computer objects.' $s2
                $oldOs = @(Get-ADComputer -LDAPFilter "(&(objectCategory=computer)(operatingSystem=*)$enabledF)" -Properties OperatingSystem, LastLogonDate | Where-Object { $_.OperatingSystem -match '2000|XP|Vista|Windows 7|Windows 8|Server 2003|Server 2008|Server 2012' -and $_.LastLogonDate -gt (Get-Date).AddDays(-90) } | ForEach-Object { "$($_.Name) - $($_.OperatingSystem)" })
                AdChk 'AD-08e' 'No active computers running end-of-support operating systems' ($oldOs.Count -eq 0) 'None' "$($oldOs.Count) computer(s)" 'Upgrade or isolate legacy systems.' $oldOs
                $dc = @(Get-ADComputer -SearchBase "CN=Computers,$dn" -SearchScope OneLevel -Filter *)
                Add-Result 'AD-08f' $ca 'Computers sitting in the default CN=Computers container' 'AD' 'Manual' 'Use redircmp to target a managed OU' "$($dc.Count) computer(s)" 'redircmp "OU=Workstations,DC=..."; move objects to OUs with GPOs applied.' ($dc | ForEach-Object { $_.Name })
                $sdh = @(Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(adminCount=1)$enabledF(!(samAccountName=krbtgt)))" | ForEach-Object { $_.SamAccountName })
                Add-Result 'AD-08g' $ca 'Enabled users with adminCount=1 (verify each is still privileged - AdminSDHolder orphans)' 'AD' 'Manual' 'Only current privileged users' "$($sdh.Count) account(s)" 'Clear adminCount and re-enable ACL inheritance for former admins.' $sdh
            }
            Run-AD 'AD-09' 'MachineAccountQuota' {
                $q = (Get-ADObject -Identity $dn -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
                AdChk 'AD-09' 'ms-DS-MachineAccountQuota = 0 (users cannot join machines to the domain)' ($q -eq 0) '0' "$q" 'Set-ADDomain -Identity <domain> -Replace @{"ms-DS-MachineAccountQuota"="0"}; delegate domain join rights explicitly.'
            }
            Run-AD 'AD-10' 'Default domain password policy' {
                $pp = Get-ADDefaultDomainPasswordPolicy
                $fx = 'Set-ADDefaultDomainPasswordPolicy / Default Domain Policy > Account Policies. Use Fine-Grained Password Policies for privileged accounts.'
                AdChk 'AD-10a' 'Domain policy: minimum password length >= 14' ($pp.MinPasswordLength -ge 14) '>= 14' "$($pp.MinPasswordLength)" $fx
                AdChk 'AD-10b' 'Domain policy: password history >= 24' ($pp.PasswordHistoryCount -ge 24) '>= 24' "$($pp.PasswordHistoryCount)" $fx
                AdChk 'AD-10c' 'Domain policy: complexity enabled' ([bool]$pp.ComplexityEnabled) 'True' "$($pp.ComplexityEnabled)" $fx
                $ma = [int]$pp.MaxPasswordAge.TotalDays
                AdChk 'AD-10d' 'Domain policy: maximum password age 1-365 days' (($ma -ge 1) -and ($ma -le 365)) '1 - 365 days' "$ma days" $fx
                AdChk 'AD-10e' 'Domain policy: minimum password age >= 1 day' ([int]$pp.MinPasswordAge.TotalDays -ge 1) '>= 1 day' "$([int]$pp.MinPasswordAge.TotalDays) days" $fx
                AdChk 'AD-10f' 'Domain policy: lockout threshold 1-5' (($pp.LockoutThreshold -ge 1) -and ($pp.LockoutThreshold -le 5)) '1 - 5' "$($pp.LockoutThreshold)" $fx
                AdChk 'AD-10g' 'Domain policy: lockout duration >= 15 minutes' ([int]$pp.LockoutDuration.TotalMinutes -ge 15) '>= 15 min' "$([int]$pp.LockoutDuration.TotalMinutes) min" $fx
                AdChk 'AD-10h' 'Domain policy: lockout observation window >= 15 minutes' ([int]$pp.LockoutObservationWindow.TotalMinutes -ge 15) '>= 15 min' "$([int]$pp.LockoutObservationWindow.TotalMinutes) min" $fx
                AdChk 'AD-10i' 'Domain policy: reversible encryption disabled' (-not $pp.ReversibleEncryptionEnabled) 'False' "$($pp.ReversibleEncryptionEnabled)" $fx
                $fg = @(Get-ADFineGrainedPasswordPolicy -Filter * | ForEach-Object { "$($_.Name) (precedence $($_.Precedence), min length $($_.MinPasswordLength))" })
                Add-Result 'AD-10j' $ca 'Fine-grained password policies in use for privileged / service accounts' 'AD' 'Manual' 'PSO for admins (e.g. 20+ chars)' "$($fg.Count) PSO(s)" 'New-ADFineGrainedPasswordPolicy ... | Add-ADFineGrainedPasswordPolicySubject' $fg
            }
            Run-AD 'AD-11' 'Trusts' {
                $tr = @(Get-ADTrust -Filter *)
                $bad = @(); $all = @()
                foreach ($t in $tr) {
                    $all += "$($t.Name): direction=$($t.Direction), forestTransitive=$($t.ForestTransitive), sidFilteringQuarantined=$($t.SIDFilteringQuarantined), sidFilteringForestAware=$($t.SIDFilteringForestAware)"
                    if ($t.ForestTransitive) { if ($t.SIDFilteringForestAware) { $bad += $t.Name } }
                    elseif (-not $t.SIDFilteringQuarantined -and -not $t.IntraForest) { $bad += $t.Name }
                }
                AdChk 'AD-11' 'External / forest trusts have SID filtering (quarantine) enabled' ($bad.Count -eq 0) 'SID filtering on' "$($tr.Count) trust(s), $($bad.Count) without SID filtering" 'netdom trust <trusting> /domain:<trusted> /quarantine:Yes' $all
            }
            Run-AD 'AD-12' 'LAPS' {
                $schema = (Get-ADRootDSE).schemaNamingContext
                $legacy = [bool](Get-ADObject -SearchBase $schema -LDAPFilter '(name=ms-Mcs-AdmPwd)')
                $win = [bool](Get-ADObject -SearchBase $schema -LDAPFilter '(name=ms-LAPS-Password)')
                AdChk 'AD-12a' 'LAPS schema extension installed (legacy or Windows LAPS)' ($legacy -or $win) 'Installed' $(if ($win) { 'Windows LAPS schema' } elseif ($legacy) { 'Legacy LAPS schema' } else { 'Not installed' }) 'Update-LapsADSchema (Windows LAPS) or Import-module AdmPwd.PS; Update-AdmPwdADSchema'
                if ($legacy -or $win) {
                    $prop = 'ms-Mcs-AdmPwdExpirationTime'; if ($win) { $prop = 'msLAPS-PasswordExpirationTime' }
                    $cmp = @(Get-ADComputer -LDAPFilter "(&(objectCategory=computer)$enabledF(!(primaryGroupID=516))(!(primaryGroupID=521)))" -Properties $prop)
                    $with = @($cmp | Where-Object { $_.$prop }).Count
                    $pct = 0; if ($cmp.Count) { $pct = [math]::Round(100 * $with / $cmp.Count, 1) }
                    AdChk 'AD-12b' 'LAPS password populated on >= 90% of enabled non-DC computers' ($pct -ge 90) '>= 90 %' "$pct % ($with of $($cmp.Count))" 'Link the LAPS GPO and grant computers SELF write permission to the password attribute.' @()
                }
            }
            Run-AD 'AD-13' 'Group Policy Preferences passwords' {
                $root = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies"
                $hit = @(Get-ChildItem -Path $root -Recurse -Include *.xml -ErrorAction SilentlyContinue | Select-String -Pattern 'cpassword="[^"]+"' -List | ForEach-Object { $_.Path })
                AdChk 'AD-13' 'No GPP "cpassword" values in SYSVOL (MS14-025)' ($hit.Count -eq 0) 'None' "$($hit.Count) file(s)" 'Delete the preference items, rotate the exposed passwords.' $hit
            }
            Run-AD 'AD-14' 'Domain controllers' {
                $dcs = @(Get-ADDomainController -Filter *)
                AdChk 'AD-14a' 'At least two domain controllers in the domain' ($dcs.Count -ge 2) '>= 2' "$($dcs.Count)" 'Deploy a second DC for resilience.' ($dcs | ForEach-Object { "$($_.HostName) - $($_.OperatingSystem) - site $($_.Site) - GC=$($_.IsGlobalCatalog) - RODC=$($_.IsReadOnly)" })
                $oldDc = @($dcs | Where-Object { $_.OperatingSystem -match '2000|2003|2008|2012' } | ForEach-Object { "$($_.HostName) - $($_.OperatingSystem)" })
                AdChk 'AD-14b' 'No domain controllers on end-of-support Windows Server (2012 R2 and older)' ($oldDc.Count -eq 0) 'None' "$($oldDc.Count) DC(s)" 'Promote DCs on Server 2019/2022/2025 and demote the old ones.' $oldDc
                $fsmo = @("Schema master: $($forest.SchemaMaster)", "Domain naming master: $($forest.DomainNamingMaster)", "PDC emulator: $($dom.PDCEmulator)", "RID master: $($dom.RIDMaster)", "Infrastructure master: $($dom.InfrastructureMaster)")
                Add-Result 'AD-14c' $ca 'FSMO role holders (document and monitor)' 'AD' 'Info' '' 'See evidence' '' $fsmo
            }
            Run-AD 'AD-15' 'Replication' {
                $fail = @(Get-ADReplicationFailure -Target $dom.DNSRoot -Scope Domain)
                AdChk 'AD-15' 'No Active Directory replication failures' ($fail.Count -eq 0) 'None' "$($fail.Count) failure(s)" 'repadmin /replsummary ; repadmin /showrepl ; dcdiag /test:replications' ($fail | ForEach-Object { "$($_.Server) <- $($_.Partner): $($_.FailureCount) failure(s), last $($_.LastError)" })
            }
            Run-AD 'AD-16' 'Directory settings' {
                $cfgNc = (Get-ADRootDSE).configurationNamingContext
                $ds = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$cfgNc" -Properties dSHeuristics, tombstoneLifetime
                $h = [string]$ds.dSHeuristics
                $anon = ($h.Length -ge 7 -and $h[6] -eq '2')
                AdChk 'AD-16a' 'Anonymous LDAP operations disabled (dSHeuristics 7th character is not 2)' (-not $anon) 'Not 2' $(if ($h) { $h } else { '(not set)' }) 'Clear the 7th character of dSHeuristics on CN=Directory Service.'
                $tl = $ds.tombstoneLifetime; if (-not $tl) { $tl = 60 }
                AdChk 'AD-16b' 'Tombstone lifetime >= 180 days' ($tl -ge 180) '>= 180' "$tl" 'Set tombstoneLifetime on CN=Directory Service to 180.'
                $pre = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member
                $evil = @($pre.member | Where-Object { $_ -match 'CN=S-1-1-0,|CN=S-1-5-7,' })
                AdChk 'AD-16c' '"Pre-Windows 2000 Compatible Access" does not contain Everyone / Anonymous' ($evil.Count -eq 0) 'Not present' "$($evil.Count) entry(ies)" 'Remove Everyone and Anonymous Logon from the group.' $evil
            }
            Run-AD 'AD-17' 'DNS' {
                if (Get-Command Get-DnsServerZone -ErrorAction SilentlyContinue) {
                    $z = @(Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.DynamicUpdate -eq 'NonsecureAndSecure' } | ForEach-Object { $_.ZoneName })
                    AdChk 'AD-17' 'No DNS zones accept non-secure dynamic updates' ($z.Count -eq 0) 'Secure only' "$($z.Count) zone(s) allow non-secure updates" 'Set-DnsServerPrimaryZone -Name <zone> -DynamicUpdate Secure' $z
                }
                else { Add-Result 'AD-17' $ca 'No DNS zones accept non-secure dynamic updates' 'AD' 'Manual' 'Secure only' 'DnsServer module not available' 'Check zone properties in DNS Manager.' }
            }
        }
    }

    $facts = @()
    $facts += [pscustomobject]@{ Name = 'Computer name'; Value = $cs.Name }
    $facts += [pscustomobject]@{ Name = 'Operating system'; Value = $osFull }
    $facts += [pscustomobject]@{ Name = 'Detected role'; Value = $role }
    $facts += [pscustomobject]@{ Name = 'Domain / workgroup'; Value = $cs.Domain }
    $facts += [pscustomobject]@{ Name = 'Version / build'; Value = "$($os.Version) / $($os.BuildNumber)" }
    $facts += [pscustomobject]@{ Name = 'Architecture'; Value = $os.OSArchitecture }
    try { $facts += [pscustomobject]@{ Name = 'Last boot'; Value = ([Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime)).ToString('yyyy-MM-dd HH:mm') } } catch { }
    $facts += [pscustomobject]@{ Name = 'PowerShell version'; Value = $PSVersionTable.PSVersion.ToString() }
    $facts += [pscustomobject]@{ Name = 'Manufacturer / model'; Value = "$($cs.Manufacturer) / $($cs.Model)" }
    $facts += [pscustomobject]@{ Name = 'Audit date'; Value = (Get-Date).ToString('yyyy-MM-dd HH:mm') }

    return [pscustomobject]@{
        ComputerName = $cs.Name; Error = ''; Facts = $facts; Results = @($results)
        OSName = $osName; Role = $role; DomainChecksRan = $domainRan
    }
}

###############################################################################
#  HTML REPORT
###############################################################################
function Enc { param($s) return [System.Net.WebUtility]::HtmlEncode([string]$s) }

function New-HtmlReport {
    param($HostResults, [string]$Path)

    $css = @'
:root{--bg:#f5f6f8;--surface:#fff;--text:#1d2330;--muted:#5d6678;--border:#dfe3ea;--accent:#2457c5;
--pass:#1a7f45;--passbg:#e3f5ea;--fail:#b3261e;--failbg:#fde8e6;--manual:#8a5a00;--manualbg:#fff1d6;--info:#42526e;--infobg:#e9edf3;--bar:#e3e7ee}
@media(prefers-color-scheme:dark){:root{--bg:#12151c;--surface:#1b2029;--text:#e6e9ef;--muted:#9aa4b5;--border:#2c3340;--accent:#7fa6ff;
--pass:#5fd48d;--passbg:#14301f;--fail:#ff8b82;--failbg:#3a1a18;--manual:#ffc566;--manualbg:#3a2d10;--info:#a9b6cc;--infobg:#242b37;--bar:#2c3340}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1280px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0}.sub{color:var(--muted);margin:0 0 20px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:16px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:var(--surface);position:sticky;top:0}
.badge{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.b-Pass{background:var(--passbg);color:var(--pass)}.b-Fail{background:var(--failbg);color:var(--fail)}
.b-Manual{background:var(--manualbg);color:var(--manual)}.b-Info{background:var(--infobg);color:var(--info)}
.lvl{font-size:12px;color:var(--muted);border:1px solid var(--border);border-radius:4px;padding:0 6px}
.score{display:flex;align-items:center;gap:10px;min-width:160px}.bar{flex:1;height:8px;background:var(--bar);border-radius:4px;overflow:hidden;display:flex}
.bar i{display:block;height:100%}.bar .p{background:var(--pass)}.bar .f{background:var(--fail)}.bar .m{background:var(--manual)}
.pct{font-weight:700;font-size:18px;min-width:64px}
.hosthead{display:flex;flex-wrap:wrap;gap:16px;align-items:center;justify-content:space-between;margin-bottom:12px}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.tools{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 12px}
.tools button,.tools input{font:inherit;color:var(--text);background:var(--surface);border:1px solid var(--border);border-radius:6px;padding:5px 10px}
.tools button{cursor:pointer}.tools button.on{border-color:var(--accent);color:var(--accent);font-weight:600}
.tools input{min-width:220px;flex:1}
tr.chk{cursor:pointer}tr.chk:hover td{background:var(--bg)}
tr.det td{background:var(--bg);font-size:13px}
.det dl{margin:0;display:grid;grid-template-columns:120px 1fr;gap:4px 12px}.det dt{color:var(--muted)}.det dd{margin:0;white-space:pre-wrap;word-break:break-word}
tbody.cat>tr.cathead td{background:var(--infobg);font-weight:700;padding:6px 10px}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:6px 18px;margin:0 0 8px}.facts div{display:flex;gap:8px}.facts b{color:var(--muted);font-weight:500;min-width:110px}
.err{background:var(--failbg);color:var(--fail);padding:10px;border-radius:8px}
details.note{color:var(--muted);font-size:13px}
a{color:var(--accent)}
@media print{.tools{display:none}tr.det{display:table-row!important}tr.det[hidden]{display:table-row!important}.card{break-inside:avoid-page}}
@media(max-width:700px){th:nth-child(5),td:nth-child(5){display:none}}
'@

    $js = @'
document.querySelectorAll('.host').forEach(function(h){
  var f='all',q='';
  var rows=h.querySelectorAll('tr.chk');
  function apply(){
    rows.forEach(function(r){
      var ok=(f==='all'||r.dataset.status===f)&&(!q||r.dataset.text.indexOf(q)>-1);
      r.hidden=!ok;
      var d=r.nextElementSibling;
      if(!ok){d.hidden=true;}
    });
    h.querySelectorAll('tbody.cat').forEach(function(t){
      var any=t.querySelector('tr.chk:not([hidden])');
      t.hidden=!any;
    });
  }
  h.querySelectorAll('.tools button[data-f]').forEach(function(b){
    b.addEventListener('click',function(){
      f=b.dataset.f;
      h.querySelectorAll('.tools button[data-f]').forEach(function(x){x.classList.toggle('on',x===b)});
      apply();
    });
  });
  var s=h.querySelector('.tools input');
  s.addEventListener('input',function(){q=s.value.toLowerCase();apply();});
  rows.forEach(function(r){r.addEventListener('click',function(){var d=r.nextElementSibling;d.hidden=!d.hidden;});});
  var ex=h.querySelector('[data-expand]');
  if(ex){ex.addEventListener('click',function(){
    var open=ex.dataset.open!=='1';ex.dataset.open=open?'1':'0';
    rows.forEach(function(r){if(!r.hidden){r.nextElementSibling.hidden=!open;}});
    ex.textContent=open?'Collapse all':'Expand all';
  });}
});
'@

    $sb = New-Object System.Text.StringBuilder
    $now = Get-Date
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine('<title>CIS Benchmark Audit Report</title><style>' + $css + '</style></head><body><div class="wrap">')
    [void]$sb.AppendLine('<h1>CIS Benchmark &amp; Active Directory Audit Report</h1>')
    [void]$sb.AppendLine('<p class="sub">Generated ' + (Enc $now.ToString('yyyy-MM-dd HH:mm')) + ' &middot; WinCIS-Audit v' + $ToolVersion + ' &middot; ' + $HostResults.Count + ' system(s) &middot; profile: ' + (Enc $Level) + '</p>')

    # --- overview
    [void]$sb.AppendLine('<div class="card"><h2>Overview</h2><table><thead><tr><th>System</th><th>OS</th><th>Role</th><th>Compliance</th><th>Pass</th><th>Fail</th><th>Review</th></tr></thead><tbody>')
    $i = 0
    foreach ($h in $HostResults) {
        $r = @($h.Results)
        $p = @($r | Where-Object { $_.Status -eq 'Pass' }).Count
        $f = @($r | Where-Object { $_.Status -eq 'Fail' }).Count
        $m = @($r | Where-Object { $_.Status -in @('Manual', 'Info') }).Count
        $h | Add-Member -NotePropertyName P -NotePropertyValue $p -Force
        $h | Add-Member -NotePropertyName F -NotePropertyValue $f -Force
        $h | Add-Member -NotePropertyName M -NotePropertyValue $m -Force
        $pct = 0; if (($p + $f) -gt 0) { $pct = [math]::Round(100 * $p / ($p + $f), 1) }
        $h | Add-Member -NotePropertyName Pct -NotePropertyValue $pct -Force
        $tot = [math]::Max(1, $p + $f + $m)
        [void]$sb.AppendLine('<tr><td><a href="#h' + $i + '">' + (Enc $h.ComputerName) + '</a></td><td>' + (Enc $h.OSName) + '</td><td>' + (Enc $h.Role) + '</td>' +
            '<td><div class="score"><span class="pct">' + $pct + '%</span><span class="bar"><i class="p" style="width:' + [math]::Round(100 * $p / $tot, 1) + '%"></i><i class="f" style="width:' + [math]::Round(100 * $f / $tot, 1) + '%"></i><i class="m" style="width:' + [math]::Round(100 * $m / $tot, 1) + '%"></i></span></div></td>' +
            '<td>' + $p + '</td><td>' + $f + '</td><td>' + $m + '</td></tr>')
        $i++
    }
    [void]$sb.AppendLine('</tbody></table></div>')

    # --- per host
    $i = 0
    foreach ($h in $HostResults) {
        [void]$sb.AppendLine('<section class="card host" id="h' + $i + '">')
        [void]$sb.AppendLine('<div class="hosthead"><div><h2>' + (Enc $h.ComputerName) + '</h2><span class="sub">' + (Enc $h.OSName) + ' &middot; ' + (Enc $h.Role) + '</span></div>')
        if (-not $h.Error) {
            [void]$sb.AppendLine('<div class="score"><span class="pct">' + $h.Pct + '%</span><span class="chips"><span class="badge b-Pass">' + $h.P + ' pass</span><span class="badge b-Fail">' + $h.F + ' fail</span><span class="badge b-Manual">' + $h.M + ' review</span></span></div>')
        }
        [void]$sb.AppendLine('</div>')
        if ($h.Error) {
            [void]$sb.AppendLine('<div class="err">' + (Enc $h.Error) + '</div></section>')
            $i++; continue
        }
        [void]$sb.AppendLine('<div class="facts">')
        foreach ($fct in $h.Facts) { [void]$sb.AppendLine('<div><b>' + (Enc $fct.Name) + '</b><span>' + (Enc $fct.Value) + '</span></div>') }
        [void]$sb.AppendLine('</div>')

        # category summary
        $cats = @($h.Results | Group-Object Category)
        [void]$sb.AppendLine('<details class="note"><summary>Compliance by category</summary><table><thead><tr><th>Category</th><th>Pass</th><th>Fail</th><th>Review</th><th>Score</th></tr></thead><tbody>')
        foreach ($c in $cats) {
            $cp = @($c.Group | Where-Object { $_.Status -eq 'Pass' }).Count
            $cf = @($c.Group | Where-Object { $_.Status -eq 'Fail' }).Count
            $cm = @($c.Group | Where-Object { $_.Status -in @('Manual', 'Info') }).Count
            $cpct = '-'; if (($cp + $cf) -gt 0) { $cpct = ([math]::Round(100 * $cp / ($cp + $cf), 0)).ToString() + '%' }
            [void]$sb.AppendLine('<tr><td>' + (Enc $c.Name) + '</td><td>' + $cp + '</td><td>' + $cf + '</td><td>' + $cm + '</td><td>' + $cpct + '</td></tr>')
        }
        [void]$sb.AppendLine('</tbody></table></details>')

        [void]$sb.AppendLine('<div class="tools"><button class="on" data-f="all">All (' + @($h.Results).Count + ')</button><button data-f="Fail">Fail (' + $h.F + ')</button><button data-f="Pass">Pass (' + $h.P + ')</button><button data-f="Manual">Review (' + @($h.Results | Where-Object { $_.Status -eq 'Manual' }).Count + ')</button><button data-f="Info">Info (' + @($h.Results | Where-Object { $_.Status -eq 'Info' }).Count + ')</button><button data-expand="1" data-open="0">Expand all</button><input type="search" placeholder="Search checks, values, remediation..." aria-label="Search checks"></div>')
        [void]$sb.AppendLine('<table><thead><tr><th>ID</th><th>Check</th><th>Level</th><th>Status</th><th>Current value</th><th>Expected</th></tr></thead>')
        foreach ($c in $cats) {
            [void]$sb.AppendLine('<tbody class="cat"><tr class="cathead"><td colspan="6">' + (Enc $c.Name) + ' (' + $c.Count + ')</td></tr>')
            foreach ($r in $c.Group) {
                $txt = ($r.Id + ' ' + $r.Title + ' ' + $r.Actual + ' ' + $r.Expected + ' ' + $r.Remediation + ' ' + $r.Evidence).ToLower()
                [void]$sb.AppendLine('<tr class="chk" data-status="' + (Enc $r.Status) + '" data-text="' + (Enc $txt) + '"><td>' + (Enc $r.Id) + '</td><td>' + (Enc $r.Title) + '</td><td><span class="lvl">' + (Enc $r.Level) + '</span></td><td><span class="badge b-' + (Enc $r.Status) + '">' + (Enc $r.Status) + '</span></td><td>' + (Enc $r.Actual) + '</td><td>' + (Enc $r.Expected) + '</td></tr>')
                $det = '<dl><dt>Remediation</dt><dd>' + (Enc $r.Remediation) + '</dd>'
                if ($r.Evidence) { $det += '<dt>Evidence</dt><dd>' + (Enc $r.Evidence) + '</dd>' }
                $det += '</dl>'
                [void]$sb.AppendLine('<tr class="det" hidden><td colspan="6">' + $det + '</td></tr>')
            }
            [void]$sb.AppendLine('</tbody>')
        }
        [void]$sb.AppendLine('</table></section>')
        $i++
    }

    [void]$sb.AppendLine('<details class="note card"><summary>About this report</summary><p>Status meanings: <b>Pass</b> = effective value meets the recommendation; <b>Fail</b> = does not meet it or is not configured; <b>Review</b> = could not be decided automatically or needs human judgement; <b>Info</b> = informational. Compliance % = Pass / (Pass + Fail). Level L1 = baseline hardening, L2 = defence in depth (may reduce functionality), AD = Active Directory / Domain Controller checks. Checks with IDs BP-xx are additional best practice beyond the CIS numbering. Check IDs are specific to this tool and follow the intent of the CIS Benchmarks for Windows Server 2012-2025 and Windows 10/11; they are not a CIS-CAT certified result. Validate findings and test remediation before deploying to production. The report contains security-sensitive configuration data - store and share it accordingly.</p></details>')
    [void]$sb.AppendLine('</div><script>' + $js + '</script></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}

###############################################################################
#  MAIN
###############################################################################
function Say {
    param([string]$Msg, [string]$Color = 'Gray')
    Write-Host $Msg -ForegroundColor $Color
    if ($LogPath) { try { Add-Content -Path $LogPath -Value $Msg -Encoding UTF8 } catch { } }
}

Say ''
Say "WinCIS-Audit v$ToolVersion - CIS benchmark + Active Directory audit" 'Cyan'
Say ('Targets: ' + ($ComputerName -join ', ') + "   (type: $TargetType, OS: $ExpectedOS, level: $Level)") 'Cyan'

if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

$hostResults = @()
$domainDone = $false
$localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
# Choosing "Domain Controller" from a machine that is not a DC still attempts the domain-wide AD checks (needs RSAT)
$forceAdEffective = ($ForceAD.IsPresent -or (($TargetType -eq 'DomainController') -and -not $SkipAD.IsPresent))

foreach ($c in $ComputerName) {
    Say "[*] Auditing $c ..." 'Yellow'
    $isLocal = ($localNames -contains $c)
    $argsList = @($Level, (-not $domainDone), $SkipAD.IsPresent, $forceAdEffective, $TargetType, $ExpectedOS)
    try {
        if ($isLocal) {
            $r = & $Collector @argsList
        }
        else {
            $icm = @{ ComputerName = $c; ScriptBlock = $Collector; ArgumentList = $argsList; ErrorAction = 'Stop' }
            if ($Credential) { $icm['Credential'] = $Credential }
            $r = Invoke-Command @icm
        }
        if ($r.DomainChecksRan) { $domainDone = $true }
        $n = @($r.Results).Count
        $f = @($r.Results | Where-Object { $_.Status -eq 'Fail' }).Count
        if ($r.Error) { Say "    ${c}: $($r.Error)" 'Red' }
        else { Say ("    {0}: {1} - {2} checks, {3} failed" -f $c, $r.OSName, $n, $f) 'Green' }
        $hostResults += $r
    }
    catch {
        Say "    FAILED: $($_.Exception.Message)" 'Red'
        $hostResults += [pscustomobject]@{ ComputerName = $c; Error = $_.Exception.Message; Facts = @(); Results = @(); OSName = 'Unknown'; Role = 'Unknown'; DomainChecksRan = $false }
    }
}

$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$htmlPath = Join-Path $OutputPath "WinCIS_Report_$stamp.html"
New-HtmlReport -HostResults $hostResults -Path $htmlPath
Say "[+] HTML report: $htmlPath" 'Cyan'

if ($ExportCsv -or $ExportJson) {
    $flat = foreach ($h in $hostResults) { foreach ($r in @($h.Results)) { $r | Select-Object @{n = 'Computer'; e = { $h.ComputerName } }, @{n = 'OS'; e = { $h.OSName } }, @{n = 'Role'; e = { $h.Role } }, Id, Category, Title, Level, Status, Expected, Actual, Remediation, Evidence } }
    if ($ExportCsv) { $p = Join-Path $OutputPath "WinCIS_Results_$stamp.csv"; $flat | Export-Csv -Path $p -NoTypeInformation -Encoding UTF8; Say "[+] CSV: $p" 'Cyan' }
    if ($ExportJson) { $p = Join-Path $OutputPath "WinCIS_Results_$stamp.json"; $flat | ConvertTo-Json -Depth 4 | Set-Content -Path $p -Encoding UTF8; Say "[+] JSON: $p" 'Cyan' }
}
Say '[done] Scan finished.' 'Green'

if ($OpenReport) { Start-Process $htmlPath }
