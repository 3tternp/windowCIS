<#
.SYNOPSIS
    WinCIS-GUI - graphical launcher for WinCIS-Audit.ps1

.DESCRIPTION
    Pick what you want to audit (Windows workstation, Windows Server, or an Active Directory
    Domain Controller), pick the OS version, choose this computer or remote computers, and press
    "Start scan". The launcher calls WinCIS-Audit.ps1 with your selection, shows a live log and
    opens the HTML report when the scan is finished.

    Start it with:  Start-WinCIS-GUI.cmd   (double-click)  or  powershell -STA -File .\WinCIS-GUI.ps1
    Run it elevated (Administrator) for local scans.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force } catch { }

# WinForms needs a single-threaded apartment
if ([Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
    return
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$auditScript = Join-Path $PSScriptRoot 'WinCIS-Audit.ps1'
if (-not (Test-Path $auditScript)) {
    [void][System.Windows.Forms.MessageBox]::Show("WinCIS-Audit.ps1 was not found next to this launcher:`n$auditScript", 'WinCIS', 'OK', 'Error')
    return
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $ans = [System.Windows.Forms.MessageBox]::Show("WinCIS needs Administrator rights to audit this computer.`n`nRestart the launcher as Administrator now?", 'WinCIS', 'YesNo', 'Question')
    if ($ans -eq 'Yes') {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'))
        return
    }
}

$script:credential = $null
$script:ps = $null
$script:rs = $null
$script:async = $null
$script:logPath = $null
$script:lastLen = -1
$script:reportPath = $null
$script:outDir = $null
$script:stopped = $false

$osWorkstation = @('Auto-detect', 'Windows 10', 'Windows 11')
$osServer = @('Auto-detect', 'Windows Server 2012', 'Windows Server 2012 R2', 'Windows Server 2016', 'Windows Server 2019', 'Windows Server 2022', 'Windows Server 2025')

$font = New-Object System.Drawing.Font('Segoe UI', 9)
$fontBold = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

function New-Label {
    param($Text, $X, $Y, $W = 200, $H = 20)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text; $l.Location = New-Object System.Drawing.Point($X, $Y); $l.Size = New-Object System.Drawing.Size($W, $H)
    return $l
}
function New-Group {
    param($Text, $X, $Y, $W, $H)
    $g = New-Object System.Windows.Forms.GroupBox
    $g.Text = $Text; $g.Font = $fontBold
    $g.Location = New-Object System.Drawing.Point($X, $Y); $g.Size = New-Object System.Drawing.Size($W, $H)
    $g.Anchor = 'Top,Left,Right'
    return $g
}
function New-Radio {
    param($Text, $X, $Y, $W = 250)
    $r = New-Object System.Windows.Forms.RadioButton
    $r.Text = $Text; $r.Font = $font
    $r.Location = New-Object System.Drawing.Point($X, $Y); $r.Size = New-Object System.Drawing.Size($W, 22)
    return $r
}
function New-Check {
    param($Text, $X, $Y, $W = 220, $Checked = $false)
    $c = New-Object System.Windows.Forms.CheckBox
    $c.Text = $Text; $c.Font = $font; $c.Checked = $Checked
    $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, 22)
    return $c
}
function New-Btn {
    param($Text, $X, $Y, $W = 110, $H = 30)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text; $b.Font = $font
    $b.Location = New-Object System.Drawing.Point($X, $Y); $b.Size = New-Object System.Drawing.Size($W, $H)
    return $b
}

# ---------------------------------------------------------------- form
$form = New-Object System.Windows.Forms.Form
$form.Text = 'WinCIS Audit - CIS Benchmark & Active Directory scanner'
$form.Size = New-Object System.Drawing.Size(880, 800)
$form.MinimumSize = New-Object System.Drawing.Size(880, 760)
$form.StartPosition = 'CenterScreen'
$form.Font = $font

$title = New-Label 'WinCIS Audit' 16 10 400 28
$title.Font = New-Object System.Drawing.Font('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
$sub = New-Label 'Choose what to audit, then press Start scan. The matching checks run and an HTML report is created.' 18 42 800 20
$sub.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.AddRange(@($title, $sub))

# 1. target type
$g1 = New-Group '1.  What do you want to audit?' 16 70 832 62
$rbWS = New-Radio 'Windows workstation (10 / 11)' 16 26 250
$rbSRV = New-Radio 'Windows Server (member / standalone)' 280 26 300
$rbDC = New-Radio 'Active Directory Domain Controller' 590 26 230
$rbWS.Checked = $true
$g1.Controls.AddRange(@($rbWS, $rbSRV, $rbDC))

# 2. OS version
$g2 = New-Group '2.  Operating system version' 16 140 832 62
$cbOS = New-Object System.Windows.Forms.ComboBox
$cbOS.DropDownStyle = 'DropDownList'; $cbOS.Font = $font
$cbOS.Location = New-Object System.Drawing.Point(16, 26); $cbOS.Size = New-Object System.Drawing.Size(260, 24)
$osHint = New-Label 'Auto-detect is recommended. The checks always follow the OS that is really found on the target.' 292 28 530 20
$osHint.Font = $font; $osHint.ForeColor = [System.Drawing.Color]::DimGray
$g2.Controls.AddRange(@($cbOS, $osHint))

# 3. target computers
$g3 = New-Group '3.  Which computer(s)?' 16 210 832 112
$rbLocal = New-Radio 'This computer' 16 24 200
$rbRemote = New-Radio 'Remote computer(s) over WinRM:' 16 50 250
$rbLocal.Checked = $true
$tbHosts = New-Object System.Windows.Forms.TextBox
$tbHosts.Font = $font; $tbHosts.Location = New-Object System.Drawing.Point(270, 50); $tbHosts.Size = New-Object System.Drawing.Size(400, 24)
$tbHosts.Enabled = $false
$btnCred = New-Btn 'Credentials...' 684 47 130 28
$btnCred.Enabled = $false
$hostHint = New-Label 'Separate several names with commas, e.g. DC01, SRV-APP01, WKS-001.   Credentials: none selected (current user).' 16 82 800 20
$hostHint.Font = $font; $hostHint.ForeColor = [System.Drawing.Color]::DimGray
$g3.Controls.AddRange(@($rbLocal, $rbRemote, $tbHosts, $btnCred, $hostHint))

# 4. options
$g4 = New-Group '4.  Options' 16 330 832 118
$lblLevel = New-Label 'Profile:' 16 28 60 20; $lblLevel.Font = $font
$cbLevel = New-Object System.Windows.Forms.ComboBox
$cbLevel.DropDownStyle = 'DropDownList'; $cbLevel.Font = $font
$cbLevel.Location = New-Object System.Drawing.Point(80, 25); $cbLevel.Size = New-Object System.Drawing.Size(250, 24)
[void]$cbLevel.Items.Add('Level 1 + Level 2 (full)'); [void]$cbLevel.Items.Add('Level 1 only (baseline)')
$cbLevel.SelectedIndex = 0
$chkAD = New-Check 'Include domain-wide AD checks' 350 26 230 $true
$chkCsv = New-Check 'Also export CSV' 590 26 120 $true
$chkJson = New-Check 'Also export JSON' 715 26 110 $false
$lblOut = New-Label 'Save to:' 16 66 60 20; $lblOut.Font = $font
$tbOut = New-Object System.Windows.Forms.TextBox
$tbOut.Font = $font; $tbOut.Location = New-Object System.Drawing.Point(80, 63); $tbOut.Size = New-Object System.Drawing.Size(600, 24)
$tbOut.Text = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WinCIS_Reports'
$btnBrowse = New-Btn 'Browse...' 690 60 110 28
$chkOpen = New-Check 'Open the report when the scan finishes' 80 90 300 $true
$g4.Controls.AddRange(@($lblLevel, $cbLevel, $chkAD, $chkCsv, $chkJson, $lblOut, $tbOut, $btnBrowse, $chkOpen))

$form.Controls.AddRange(@($g1, $g2, $g3, $g4))

# action row
$btnStart = New-Btn 'Start scan' 16 458 140 34
$btnStart.Font = $fontBold; $btnStart.BackColor = [System.Drawing.Color]::FromArgb(36, 87, 197); $btnStart.ForeColor = [System.Drawing.Color]::White; $btnStart.FlatStyle = 'Flat'
$btnStop = New-Btn 'Stop' 164 458 90 34; $btnStop.Enabled = $false
$btnReport = New-Btn 'Open report' 262 458 120 34; $btnReport.Enabled = $false
$btnFolder = New-Btn 'Open folder' 390 458 120 34; $btnFolder.Enabled = $false
$lblState = New-Label 'Ready.' 530 466 310 22
$lblState.Font = $fontBold
$form.Controls.AddRange(@($btnStart, $btnStop, $btnReport, $btnFolder, $lblState))

$bar = New-Object System.Windows.Forms.ProgressBar
$bar.Location = New-Object System.Drawing.Point(16, 500); $bar.Size = New-Object System.Drawing.Size(832, 10)
$bar.Style = 'Continuous'; $bar.Anchor = 'Top,Left,Right'
$form.Controls.Add($bar)

$tbLog = New-Object System.Windows.Forms.TextBox
$tbLog.Multiline = $true; $tbLog.ReadOnly = $true; $tbLog.ScrollBars = 'Vertical'
$tbLog.Font = New-Object System.Drawing.Font('Consolas', 9)
$tbLog.Location = New-Object System.Drawing.Point(16, 520); $tbLog.Size = New-Object System.Drawing.Size(832, 230)
$tbLog.Anchor = 'Top,Bottom,Left,Right'
$form.Controls.Add($tbLog)

# ---------------------------------------------------------------- behaviour
function Load-OsList {
    $cbOS.Items.Clear()
    if ($rbWS.Checked) { $list = $osWorkstation } else { $list = $osServer }
    foreach ($o in $list) { [void]$cbOS.Items.Add($o) }
    $cbOS.SelectedIndex = 0
    $chkAD.Enabled = $rbDC.Checked
    if (-not $rbDC.Checked) { $chkAD.Checked = $false } else { $chkAD.Checked = $true }
}
$rbWS.Add_CheckedChanged({ Load-OsList })
$rbSRV.Add_CheckedChanged({ Load-OsList })
$rbDC.Add_CheckedChanged({ Load-OsList })
Load-OsList

$rbRemote.Add_CheckedChanged({
        $tbHosts.Enabled = $rbRemote.Checked
        $btnCred.Enabled = $rbRemote.Checked
    })

$btnCred.Add_Click({
        $c = $null
        try { $c = Get-Credential -Message 'Account used to connect to the remote computers' } catch { }
        if ($c) { $script:credential = $c; $hostHint.Text = "Separate several names with commas.   Credentials: $($c.UserName)" }
    })

$btnBrowse.Add_Click({
        $d = New-Object System.Windows.Forms.FolderBrowserDialog
        $d.SelectedPath = $tbOut.Text
        if ($d.ShowDialog() -eq 'OK') { $tbOut.Text = $d.SelectedPath }
    })

function Set-Running {
    param([bool]$Running)
    foreach ($c in @($g1, $g2, $g3, $g4, $btnStart)) { $c.Enabled = (-not $Running) }
    $btnStop.Enabled = $Running
    if ($Running) { $bar.Style = 'Marquee'; $bar.MarqueeAnimationSpeed = 30 } else { $bar.Style = 'Continuous'; $bar.MarqueeAnimationSpeed = 0 }
}

function Finish-Scan {
    $timer.Stop()
    # last log refresh
    try { $tbLog.Text = (Get-Content -Path $script:logPath -Raw); $tbLog.SelectionStart = $tbLog.Text.Length; $tbLog.ScrollToCaret() } catch { }
    $errText = ''
    try {
        [void]$script:ps.EndInvoke($script:async)
        foreach ($e in $script:ps.Streams.Error) { $errText += "ERROR: $($e.ToString())`r`n" }
    }
    catch { if (-not $script:stopped) { $errText += "ERROR: $($_.Exception.Message)`r`n" } }
    if ($errText) { $tbLog.AppendText("`r`n" + $errText) }
    try { $script:ps.Dispose(); $script:rs.Close(); $script:rs.Dispose() } catch { }
    $m = $null
    try { $m = [regex]::Match((Get-Content -Path $script:logPath -Raw), 'HTML report: (.+?)\r?\n') } catch { }
    if ($m -and $m.Success) { $script:reportPath = $m.Groups[1].Value.Trim() }
    Set-Running $false
    $btnFolder.Enabled = $true
    if ($script:stopped) { $lblState.Text = 'Stopped.'; $lblState.ForeColor = [System.Drawing.Color]::DarkOrange; return }
    if ($script:reportPath -and (Test-Path $script:reportPath)) {
        $btnReport.Enabled = $true
        $lblState.Text = 'Finished - report ready.'; $lblState.ForeColor = [System.Drawing.Color]::SeaGreen
        if ($chkOpen.Checked) { Start-Process $script:reportPath }
    }
    else {
        $lblState.Text = 'Finished with errors - see log.'; $lblState.ForeColor = [System.Drawing.Color]::Firebrick
    }
}

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 500
$timer.Add_Tick({
        try {
            if (Test-Path $script:logPath) {
                $txt = Get-Content -Path $script:logPath -Raw
                if ($txt -and $txt.Length -ne $script:lastLen) {
                    $script:lastLen = $txt.Length
                    $tbLog.Text = $txt
                    $tbLog.SelectionStart = $tbLog.Text.Length
                    $tbLog.ScrollToCaret()
                }
            }
        }
        catch { }
        if ($script:async -and $script:async.IsCompleted) { Finish-Scan }
    })

$btnStart.Add_Click({
        # ---- build the selection
        if ($rbWS.Checked) { $type = 'Workstation' } elseif ($rbSRV.Checked) { $type = 'Server' } else { $type = 'DomainController' }
        $osSel = [string]$cbOS.SelectedItem
        if ($osSel -eq 'Auto-detect') { $osSel = 'Auto' }
        $computers = @($env:COMPUTERNAME)
        if ($rbRemote.Checked) {
            $computers = @($tbHosts.Text -split '[,;\s]+' | Where-Object { $_ })
            if ($computers.Count -eq 0) {
                [void][System.Windows.Forms.MessageBox]::Show('Enter at least one remote computer name.', 'WinCIS', 'OK', 'Warning')
                return
            }
        }
        if ([string]::IsNullOrWhiteSpace($tbOut.Text)) {
            [void][System.Windows.Forms.MessageBox]::Show('Choose a folder for the report.', 'WinCIS', 'OK', 'Warning')
            return
        }
        $levelSel = 'L2'; if ($cbLevel.SelectedIndex -eq 1) { $levelSel = 'L1' }

        $params = @{
            ComputerName = $computers
            OutputPath   = $tbOut.Text
            Level        = $levelSel
            TargetType   = $type
            ExpectedOS   = $osSel
        }
        $script:logPath = Join-Path $env:TEMP ('wincis_gui_' + [guid]::NewGuid().ToString('N') + '.log')
        $params['LogPath'] = $script:logPath
        if ($script:credential -and $rbRemote.Checked) { $params['Credential'] = $script:credential }
        if ($type -eq 'DomainController' -and -not $chkAD.Checked) { $params['SkipAD'] = $true }
        if ($chkCsv.Checked) { $params['ExportCsv'] = $true }
        if ($chkJson.Checked) { $params['ExportJson'] = $true }

        # ---- start
        $script:reportPath = $null; $script:stopped = $false; $script:lastLen = -1
        $script:outDir = $tbOut.Text
        $tbLog.Clear()
        $btnReport.Enabled = $false; $btnFolder.Enabled = $false
        $lblState.Text = 'Scanning...'; $lblState.ForeColor = [System.Drawing.Color]::SteelBlue
        Set-Running $true
        try {
            $script:rs = [runspacefactory]::CreateRunspace()
            $script:rs.ApartmentState = 'STA'
            $script:rs.Open()
            $script:ps = [powershell]::Create()
            $script:ps.Runspace = $script:rs
            [void]$script:ps.AddCommand($auditScript).AddParameters($params)
            $script:async = $script:ps.BeginInvoke()
            $timer.Start()
        }
        catch {
            Set-Running $false
            $lblState.Text = 'Could not start.'; $lblState.ForeColor = [System.Drawing.Color]::Firebrick
            $tbLog.Text = "ERROR: $($_.Exception.Message)"
        }
    })

$btnStop.Add_Click({
        $script:stopped = $true
        $lblState.Text = 'Stopping...'
        try { [void]$script:ps.BeginStop($null, $null) } catch { }
        $tbLog.AppendText("`r`n[stopped by user]`r`n")
    })

$btnReport.Add_Click({ if ($script:reportPath -and (Test-Path $script:reportPath)) { Start-Process $script:reportPath } })
$btnFolder.Add_Click({ if ($script:outDir -and (Test-Path $script:outDir)) { Start-Process $script:outDir } })

$form.Add_FormClosing({
        if ($script:ps -and $script:async -and -not $script:async.IsCompleted) {
            try { $script:ps.Stop() } catch { }
        }
    })

[void]$form.ShowDialog()
