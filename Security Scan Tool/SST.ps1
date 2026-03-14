# ============================================================
# Security Scan Tool (SST)
# Ramsey Homelab Tools
# Portable  -  runs on any Windows 10/11 PC
# Run as Administrator
# Saves .txt and .docx reports to Reports\ on USB
# ============================================================

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Please run this script as Administrator." -ForegroundColor Red
    pause
    exit
}

# ============================================================
# GLOBALS
# ============================================================
$ScriptDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$MachineName  = $env:COMPUTERNAME
$CurrentUser  = $env:USERNAME
$ScanDate     = Get-Date
$ReportsFolder = "$ScriptDir\Reports"
$DateStamp    = $ScanDate.ToString('yyyy-MM-dd_HH-mm')
$TxtPath      = "$ReportsFolder\${MachineName}_${DateStamp}.txt"
$DocxPath     = "$ReportsFolder\${MachineName}_${DateStamp}.docx"

if (-not (Test-Path $ReportsFolder)) {
    New-Item -ItemType Directory -Path $ReportsFolder | Out-Null
}

# TXT report lines
$Report = @()
$Report += "Security Scan Tool  -  Ramsey Homelab Tools"
$Report += "Machine : $MachineName"
$Report += "User    : $CurrentUser"
$Report += "Date    : $ScanDate"
$Report += "=" * 60

# Structured findings for Word doc: each entry is [Section, Severity, Message, Action]
$Findings = [System.Collections.Generic.List[hashtable]]::new()

# Counters
$CountHigh   = 0
$CountMedium = 0
$CountLow    = 0
$CountClean  = 0

# ============================================================
# HELPER FUNCTIONS
# ============================================================
function Write-Section($title) {
    $line = "=" * 60
    Write-Host "`n$line" -ForegroundColor Cyan
    Write-Host " $title" -ForegroundColor Cyan
    Write-Host "$line" -ForegroundColor Cyan
    $script:Report += "`n$line`n $title`n$line"
    $script:CurrentSection = $title
}

function Write-Finding($msg, $severity = "INFO") {
    $color = switch ($severity) {
        "HIGH"   { "Red" }
        "MEDIUM" { "Yellow" }
        "LOW"    { "White" }
        "CLEAN"  { "Green" }
        default  { "Gray" }
    }
    Write-Host "  [$severity] $msg" -ForegroundColor $color
    $script:Report += "[$severity] $msg"

    $script:Findings.Add(@{
        Section  = $script:CurrentSection
        Severity = $severity
        Message  = $msg
        Action   = ""
    })

    switch ($severity) {
        "HIGH"   { $script:CountHigh++ }
        "MEDIUM" { $script:CountMedium++ }
        "LOW"    { $script:CountLow++ }
        "CLEAN"  { $script:CountClean++ }
    }
}

function Log-Action($msg) {
    $script:Report += "  >> $msg"
    if ($script:Findings.Count -gt 0) {
        $script:Findings[$script:Findings.Count - 1].Action = $msg
    }
}

function Prompt-Remove($itemType, $itemName, $removeAction) {
    Write-Host "`n  [ACTION REQUIRED] Found $itemType`: $itemName" -ForegroundColor Yellow
    $choice = Read-Host "  Remove this? (y/n)"
    if ($choice -eq 'y') {
        try {
            & $removeAction
            Write-Host "  Removed: $itemName" -ForegroundColor Green
            Log-Action "REMOVED"
        } catch {
            Write-Host "  Failed to remove: $_" -ForegroundColor Red
            Log-Action "FAILED TO REMOVE: $_"
        }
    } else {
        Write-Host "  Skipped." -ForegroundColor Gray
        Log-Action "SKIPPED"
    }
}

$script:CurrentSection = ""

Write-Host "`n  Ramsey Homelab Tools  -  Security Scan Tool" -ForegroundColor Cyan
Write-Host "  Scanning: $MachineName" -ForegroundColor Green
Write-Host "  Reports will be saved to: $ReportsFolder`n" -ForegroundColor Green

# ============================================================
# SECTION 1  -  Suspicious Running Processes
# ============================================================
Write-Section "Suspicious Running Processes"

$SuspiciousProcessNames = @(
    "mimikatz", "meterpreter", "nc", "ncat", "netcat", "psexec",
    "cobaltstrike", "beacon", "empire", "powersploit", "RAT",
    "keylogger", "cryptominer", "xmrig", "minerd", "cpuminer",
    "njrat", "darkcomet", "nanocore", "remcos", "asyncrat"
)

$RunningProcesses = Get-Process
$foundSuspicious = $false

foreach ($proc in $RunningProcesses) {
    foreach ($name in $SuspiciousProcessNames) {
        if ($proc.Name -like "*$name*") {
            Write-Finding "Suspicious process: $($proc.Name) (PID: $($proc.Id))" "HIGH"
            $foundSuspicious = $true
            Prompt-Remove "Process" "$($proc.Name) (PID: $($proc.Id))" {
                Stop-Process -Id $proc.Id -Force
            }
        }
    }
}

if (-not $foundSuspicious) {
    Write-Finding "No suspicious processes found." "CLEAN"
}

# ============================================================
# SECTION 2  -  Startup Entries
# ============================================================
Write-Section "Startup Entries"

$StartupKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)

foreach ($key in $StartupKeys) {
    if (Test-Path $key) {
        $entries = Get-ItemProperty $key
        $entries.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
            $sev = "LOW"
            if ($_.Value -match "(%TEMP%|\\AppData\\Roaming|powershell.*-enc|cmd.*\/c|\.vbs|\.bat)") { $sev = "HIGH" }
            Write-Finding "Startup [$($_.Name)]: $($_.Value)" $sev
            $entryName = $_.Name
            $entryKey  = $key
            Prompt-Remove "Startup Entry" "$($_.Name) = $($_.Value)" {
                Remove-ItemProperty -Path $entryKey -Name $entryName -ErrorAction SilentlyContinue
            }
        }
    }
}

$StartupFolders = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($folder in $StartupFolders) {
    if (Test-Path $folder) {
        Get-ChildItem $folder | ForEach-Object {
            Write-Finding "Startup folder: $($_.FullName)" "LOW"
            $itemPath = $_.FullName
            Prompt-Remove "Startup Folder Item" $_.FullName {
                Remove-Item $itemPath -Force
            }
        }
    }
}

# ============================================================
# SECTION 3  -  Scheduled Tasks
# ============================================================
Write-Section "Scheduled Tasks (Non-Microsoft)"

$tasks = Get-ScheduledTask | Where-Object {
    $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled"
}

foreach ($task in $tasks) {
    $action = ($task.Actions | Select-Object -First 1).Execute
    Write-Finding "$($task.TaskName) | $action" "MEDIUM"
    Prompt-Remove "Scheduled Task" $task.TaskName {
        Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false
    }
}

if (-not $tasks) {
    Write-Finding "No non-Microsoft scheduled tasks found." "CLEAN"
}

# ============================================================
# SECTION 4  -  Network Connections
# ============================================================
Write-Section "Active External Network Connections"

$connections  = Get-NetTCPConnection | Where-Object { $_.State -eq "Established" }
$foundExternal = $false

foreach ($conn in $connections) {
    try {
        $proc     = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
        $procName = if ($proc) { $proc.Name } else { "Unknown" }
        if ($conn.RemoteAddress -notlike "127.*" -and
            $conn.RemoteAddress -notlike "10.*"  -and
            $conn.RemoteAddress -notlike "192.168.*" -and
            $conn.RemoteAddress -notlike "172.1*" -and
            $conn.RemoteAddress -ne "::1") {
            Write-Finding "$procName (PID: $($conn.OwningProcess)) -> $($conn.RemoteAddress):$($conn.RemotePort)" "MEDIUM"
            $foundExternal = $true
        }
    } catch {}
}

if (-not $foundExternal) {
    Write-Finding "No external connections found." "CLEAN"
}

# ============================================================
# SECTION 5  -  Installed Programs
# ============================================================
Write-Section "Installed Programs Review"

$installedApps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Select-Object DisplayName, Publisher, InstallDate, DisplayVersion |
    Where-Object { $_.DisplayName -ne $null } |
    Sort-Object DisplayName

$BloatwareList = @(
    "Candy Crush", "Disney", "Twitter", "Facebook", "TikTok",
    "Spotify", "McAfee", "Norton", "Avast", "AVG",
    "WildTangent", "Booking.com", "ExpressVPN", "Skype",
    "OneDrive", "Teams", "Cortana", "Clipchamp", "Solitaire",
    "BubbleWitch", "FarmVille", "Phototastic", "LinkedIn",
    "Priceline", "Trip Advisor", "Dolby", "iCloud"
)

$script:Report += "`nAll Installed Programs:"
$installedApps | ForEach-Object { $script:Report += "  - $($_.DisplayName)" }

$foundBloat = $false
foreach ($app in $installedApps) {
    foreach ($bloat in $BloatwareList) {
        if ($app.DisplayName -like "*$bloat*") {
            Write-Finding "Bloatware: $($app.DisplayName)" "LOW"
            $foundBloat = $true
            $appName = $app.DisplayName
            Prompt-Remove "Installed Program" $app.DisplayName {
                $us = (Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
                    Where-Object { $_.DisplayName -like "*$appName*" } |
                    Select-Object -First 1).UninstallString
                if ($us) { Start-Process "cmd.exe" -ArgumentList "/c $us /quiet /norestart" -Wait }
            }
        }
    }
}
if (-not $foundBloat) {
    Write-Finding "No bloatware detected." "CLEAN"
}

# ============================================================
# SECTION 6  -  Windows Defender
# ============================================================
Write-Section "Windows Defender Quick Scan"

Write-Host "  Starting quick scan... this may take a few minutes." -ForegroundColor Cyan

try {
    Start-MpScan -ScanType QuickScan
    Write-Finding "Quick scan completed." "CLEAN"
    $threats = Get-MpThreatDetection
    if ($threats) {
        foreach ($threat in $threats) {
            Write-Finding "Defender threat: $($threat.ThreatName) in $($threat.Resources)" "HIGH"
        }
    } else {
        Write-Finding "No threats detected by Windows Defender." "CLEAN"
    }
} catch {
    Write-Finding "Could not run Defender scan: $_" "MEDIUM"
}

# ============================================================
# SECTION 7  -  Disk Cleanup
# ============================================================
Write-Section "Disk Cleanup"

# --- Temp Files ---
$TempPaths = @($env:TEMP, "C:\Windows\Temp")

foreach ($path in $TempPaths) {
    if (Test-Path $path) {
        $size   = (Get-ChildItem $path -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        $sizeMB = [math]::Round($size / 1MB, 2)
        Write-Finding "Temp folder '$path': $sizeMB MB" "INFO"
        $choice = Read-Host "  Clean '$path'? (y/n)"
        if ($choice -eq 'y') {
            Get-ChildItem $path -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  Cleaned: $path" -ForegroundColor Green
            Log-Action "CLEANED ($sizeMB MB removed)"
        } else {
            Log-Action "SKIPPED"
        }
    }
}

# --- Recycle Bin ---
try {
    $shell     = New-Object -ComObject Shell.Application
    $recycleBin = $shell.Namespace(0xA)
    $rbItems   = $recycleBin.Items()
    $rbCount   = $rbItems.Count
    $rbSize    = 0
    foreach ($item in $rbItems) {
        $rbSize += $item.Size
    }
    $rbSizeMB = [math]::Round($rbSize / 1MB, 2)
    Write-Finding "Recycle Bin: $rbCount item(s), $rbSizeMB MB" "INFO"
    $choice = Read-Host "  Empty Recycle Bin? (y/n)"
    if ($choice -eq 'y') {
        Clear-RecycleBin -Force -ErrorAction SilentlyContinue
        Write-Host "  Recycle Bin emptied." -ForegroundColor Green
        Log-Action "EMPTIED ($rbSizeMB MB, $rbCount items)"
    } else {
        Log-Action "SKIPPED"
    }
} catch {
    Write-Finding "Could not read Recycle Bin: $_" "INFO"
}

# --- Downloads Folder ---
$DownloadsPath = [System.IO.Path]::Combine($env:USERPROFILE, "Downloads")
if (Test-Path $DownloadsPath) {
    $dlItems = Get-ChildItem $DownloadsPath -Recurse -ErrorAction SilentlyContinue
    $dlCount = $dlItems.Count
    $dlSize  = ($dlItems | Measure-Object -Property Length -Sum).Sum
    $dlSizeMB = [math]::Round($dlSize / 1MB, 2)
    Write-Finding "Downloads folder: $dlCount item(s), $dlSizeMB MB" "INFO"
    $choice = Read-Host "  Delete all contents of Downloads folder? (y/n)"
    if ($choice -eq 'y') {
        Get-ChildItem $DownloadsPath -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  Downloads folder cleared." -ForegroundColor Green
        Log-Action "CLEARED ($dlSizeMB MB, $dlCount items)"
    } else {
        Log-Action "SKIPPED"
    }
} else {
    Write-Finding "Downloads folder not found at expected path." "INFO"
}

# ============================================================
# RECORD SCAN END TIME
# ============================================================
$ScanEnd      = Get-Date
$ScanDuration = [math]::Round(($ScanEnd - $ScanDate).TotalMinutes, 1)

# ============================================================
# SAVE TXT REPORT
# ============================================================
Write-Section "Scan Complete"
$Report += "Scan duration: $ScanDuration minutes"
$Report += "HIGH: $CountHigh  |  MEDIUM: $CountMedium  |  LOW: $CountLow  |  CLEAN: $CountClean"
$Report | Out-File $TxtPath -Encoding UTF8
Write-Host "`n  TXT report saved: $TxtPath" -ForegroundColor Green

# ============================================================
# GENERATE WORD REPORT
# ============================================================
Write-Host "  Generating Word report..." -ForegroundColor Cyan

# Check if docx npm module is available on the USB
$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$NodePath = if ($NodeCmd) { $NodeCmd.Source } else { $null }
$DocxAvailable = $false

if ($NodePath) {
    $testDocx = node -e "try{require('docx');process.exit(0)}catch{process.exit(1)}" 2>$null
    if ($LASTEXITCODE -eq 0) { $DocxAvailable = $true }
}

if (-not $DocxAvailable) {
    # Fallback: generate a rich HTML report that can be opened in Word
    Write-Host "  Node/docx not found  -  generating HTML report (opens in Word)..." -ForegroundColor Yellow
    $HtmlPath = $DocxPath -replace '\.docx$', '.html'

    $sevColor = @{
        HIGH   = "#C0392B"; MEDIUM = "#D4891A"; LOW = "#555555"
        CLEAN  = "#1A6B5C"; INFO   = "#555555"
    }
    $sevBg = @{
        HIGH   = "#FDEDEC"; MEDIUM = "#FEF9E7"; LOW = "#F9F9F9"
        CLEAN  = "#EEF9F6"; INFO   = "#F9F9F9"
    }
    $sevIcon = @{
        HIGH = "&#9888;"; MEDIUM = "&#9679;"; LOW = "&#9675;"
        CLEAN = "&#10003;"; INFO = "&#8505;"
    }

    $html = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  body { font-family: Arial, sans-serif; font-size: 13px; color: #1A1A1A; margin: 0; padding: 0; }
  .header { background: #1A6B5C; color: white; padding: 28px 36px 20px; }
  .header h1 { margin: 0 0 6px; font-size: 28px; font-weight: bold; }
  .header .sub { font-size: 14px; color: #AADDCC; font-style: italic; }
  .header .meta { font-size: 13px; color: #CCEEEA; margin-top: 12px; }
  .summary { display: flex; gap: 16px; padding: 20px 36px; background: #F4F4F4; border-bottom: 2px solid #2E8B74; }
  .summary-box { flex: 1; padding: 14px 18px; border-radius: 6px; text-align: center; }
  .summary-box .count { font-size: 32px; font-weight: bold; }
  .summary-box .label { font-size: 12px; margin-top: 4px; font-weight: bold; letter-spacing: 0.5px; }
  .s-high   { background: #FDEDEC; color: #C0392B; }
  .s-medium { background: #FEF9E7; color: #D4891A; }
  .s-low    { background: #F9F9F9; color: #555555; border: 1px solid #ddd; }
  .s-clean  { background: #EEF9F6; color: #1A6B5C; }
  .content  { padding: 20px 36px 40px; }
  .section-title { font-size: 16px; font-weight: bold; color: #1A6B5C; border-bottom: 2px solid #2E8B74; padding-bottom: 6px; margin: 28px 0 10px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 8px; }
  th { background: #1A6B5C; color: white; padding: 8px 12px; text-align: left; font-size: 12px; }
  td { padding: 7px 12px; font-size: 12px; vertical-align: top; border-bottom: 1px solid #EEE; }
  .badge { font-weight: bold; font-size: 11px; white-space: nowrap; }
  .footer { background: #F4F4F4; border-top: 2px solid #2E8B74; padding: 12px 36px; font-size: 11px; color: #888; text-align: center; }
</style>
</head>
<body>
<div class="header">
  <div style="font-size:12px;color:#AADDCC;margin-bottom:6px;">Ramsey Homelab Tools</div>
  <h1>Security Scan Tool  -  Report</h1>
  <div class="sub">General Purpose Security &amp; Cleanup Scan</div>
  <div class="meta">
    Machine: <strong style="color:white;">$MachineName</strong> &nbsp;|&nbsp;
    User: <strong style="color:white;">$CurrentUser</strong> &nbsp;|&nbsp;
    Date: <strong style="color:white;">$($ScanDate.ToString('yyyy-MM-dd HH:mm'))</strong> &nbsp;|&nbsp;
    Duration: <strong style="color:white;">$ScanDuration min</strong>
  </div>
</div>

<div class="summary">
  <div class="summary-box s-high">
    <div class="count">$CountHigh</div>
    <div class="label">HIGH</div>
  </div>
  <div class="summary-box s-medium">
    <div class="count">$CountMedium</div>
    <div class="label">MEDIUM</div>
  </div>
  <div class="summary-box s-low">
    <div class="count">$CountLow</div>
    <div class="label">LOW</div>
  </div>
  <div class="summary-box s-clean">
    <div class="count">$CountClean</div>
    <div class="label">CLEAN</div>
  </div>
</div>

<div class="content">
"@

    # Group findings by section (PS 5.1 safe - manual grouping of hashtables)
    $sectionOrder = [System.Collections.Generic.List[string]]::new()
    $sectionMap   = @{}
    foreach ($f in $Findings) {
        $sec = $f['Section']
        if (-not $sectionMap.ContainsKey($sec)) {
            $sectionMap[$sec] = [System.Collections.Generic.List[hashtable]]::new()
            $sectionOrder.Add($sec)
        }
        $sectionMap[$sec].Add($f)
    }

    foreach ($secName in $sectionOrder) {
        $html += "<div class=`"section-title`">$secName</div>`n"
        $html += "<table><tr><th style='width:100px'>Severity</th><th>Finding</th><th style='width:100px'>Action</th></tr>`n"
        foreach ($f in $sectionMap[$secName]) {
            $sev  = $f['Severity']
            $bg   = if ($sevBg[$sev])   { $sevBg[$sev] }   else { "#F9F9F9" }
            $col  = if ($sevColor[$sev]) { $sevColor[$sev] } else { "#555" }
            $icon = if ($sevIcon[$sev])  { $sevIcon[$sev] }  else { "" }
            $act  = if ($f['Action']) { $f['Action'] } else { "-" }
            $msg  = $f['Message'] -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
            $html += "<tr style='background:$bg'>"
            $html += "<td><span class='badge' style='color:$col'>$icon $sev</span></td>"
            $html += "<td>$msg</td>"
            $html += "<td style='color:#888;font-size:11px'>$act</td>"
            $html += "</tr>`n"
        }
        $html += "</table>`n"
    }

    $html += @"
</div>
<div class="footer">
  Ramsey Homelab Tools &nbsp;|&nbsp; Security Scan Tool &nbsp;|&nbsp; Run as Administrator &nbsp;|&nbsp; $($ScanDate.ToString('yyyy-MM-dd'))
</div>
</body>
</html>
"@

    $html | Out-File $HtmlPath -Encoding UTF8
    Write-Host "  HTML report saved: $HtmlPath" -ForegroundColor Green
    Write-Host "  (Open in Word to view as a document, or open directly in a browser)" -ForegroundColor Gray

} else {
    # Full Word doc via Node.js docx library
    $jsonFindings = $Findings | ConvertTo-Json -Depth 3 -Compress
    $escapedJson  = $jsonFindings -replace "'", "''"

    $nodeScript = @"
const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell,
        HeadingLevel, AlignmentType, BorderStyle, WidthType, ShadingType,
        LevelFormat, Header, Footer, PageNumberElement } = require('docx');
const fs = require('fs');

const findings = $jsonFindings;
const tealDark = '1A6B5C'; const tealMid = '2E8B74'; const tealLighter = 'EEF9F6';
const redBg = 'FDEDEC'; const redText = 'C0392B';
const yelBg = 'FEF9E7'; const yelText = 'D4891A';
const greenBg = 'EEF9F6'; const greenText = '1A6B5C';
const darkText = '1A1A1A'; const mutedText = '555555';
const border = { style: BorderStyle.SINGLE, size: 1, color: 'CCCCCC' };
const borders = { top: border, bottom: border, left: border, right: border };
const noBorder = { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' };
const noBorders = { top: noBorder, bottom: noBorder, left: noBorder, right: noBorder };

function sevStyle(sev) {
  switch(sev) {
    case 'HIGH':   return { bg: redBg,    fg: redText,   icon: '! HIGH'   };
    case 'MEDIUM': return { bg: yelBg,    fg: yelText,   icon: '~ MEDIUM' };
    case 'LOW':    return { bg: 'FFFFFF',  fg: mutedText, icon: '. LOW'    };
    case 'CLEAN':  return { bg: greenBg,  fg: greenText, icon: '+ CLEAN'  };
    default:       return { bg: 'FFFFFF',  fg: mutedText, icon: 'i INFO'   };
  }
}

const groups = {};
findings.forEach(f => { if (!groups[f.Section]) groups[f.Section] = []; groups[f.Section].push(f); });

const children = [];

// Section header row helper
function sectionTable(title) {
  return new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [9360],
    rows: [new TableRow({ children: [new TableCell({
      borders: noBorders,
      shading: { fill: tealDark, type: ShadingType.CLEAR },
      width: { size: 9360, type: WidthType.DXA },
      margins: { top: 100, bottom: 100, left: 200, right: 200 },
      children: [new Paragraph({ children: [new TextRun({ text: title, font: 'Arial', size: 24, bold: true, color: 'FFFFFF' })] })]
    })] })] });
}

function findingRow(f, i) {
  const s = sevStyle(f.Severity);
  return new TableRow({ children: [
    new TableCell({ borders, shading: { fill: s.bg, type: ShadingType.CLEAR }, width: { size: 1400, type: WidthType.DXA },
      margins: { top: 70, bottom: 70, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: s.icon, font: 'Arial', size: 20, bold: true, color: s.fg })] })] }),
    new TableCell({ borders, shading: { fill: s.bg, type: ShadingType.CLEAR }, width: { size: 6360, type: WidthType.DXA },
      margins: { top: 70, bottom: 70, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: f.Message, font: 'Arial', size: 20, color: '1A1A1A' })] })] }),
    new TableCell({ borders, shading: { fill: s.bg, type: ShadingType.CLEAR }, width: { size: 1600, type: WidthType.DXA },
      margins: { top: 70, bottom: 70, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: f.Action || ' - ', font: 'Arial', size: 19, color: mutedText, italics: true })] })] }),
  ]});
}

function spacer() { return new Paragraph({ spacing: { before: 80, after: 80 }, children: [new TextRun('')] }); }

Object.keys(groups).forEach(sec => {
  children.push(spacer());
  children.push(sectionTable(sec));

  const headerRow = new TableRow({ children: [
    new TableCell({ borders, shading: { fill: '2E8B74', type: ShadingType.CLEAR }, width: { size: 1400, type: WidthType.DXA },
      margins: { top: 80, bottom: 80, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: 'Severity', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' })] })] }),
    new TableCell({ borders, shading: { fill: '2E8B74', type: ShadingType.CLEAR }, width: { size: 6360, type: WidthType.DXA },
      margins: { top: 80, bottom: 80, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: 'Finding', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' })] })] }),
    new TableCell({ borders, shading: { fill: '2E8B74', type: ShadingType.CLEAR }, width: { size: 1600, type: WidthType.DXA },
      margins: { top: 80, bottom: 80, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: 'Action Taken', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' })] })] }),
  ]});

  const dataRows = groups[sec].map((f, i) => findingRow(f, i));
  children.push(new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [1400, 6360, 1600], rows: [headerRow, ...dataRows] }));
});

const doc = new Document({
  sections: [{
    properties: { page: { size: { width: 12240, height: 15840 }, margin: { top: 1008, right: 1008, bottom: 1008, left: 1008 } } },
    headers: { default: new Header({ children: [new Paragraph({
      border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: '2E8B74', space: 4 } },
      spacing: { after: 60 },
      children: [
        new TextRun({ text: 'Ramsey Homelab Tools', font: 'Arial', size: 18, bold: true, color: '1A6B5C' }),
        new TextRun({ text: '   |   Security Scan Tool   |   Scan Report', font: 'Arial', size: 18, color: '888888' })
      ]
    })] }) },
    footers: { default: new Footer({ children: [new Paragraph({
      border: { top: { style: BorderStyle.SINGLE, size: 4, color: '2E8B74', space: 4 } },
      alignment: AlignmentType.CENTER, spacing: { before: 60 },
      children: [
        new TextRun({ text: 'Ramsey Homelab Tools  |  Security Scan Tool  |  Page ', font: 'Arial', size: 16, color: '888888' }),
        new TextRun({ children: [new PageNumberElement()], font: 'Arial', size: 16, color: '888888' })
      ]
    })] }) },
    children: [
      // Title block
      new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [9360],
        rows: [new TableRow({ children: [new TableCell({
          borders: noBorders, shading: { fill: tealDark, type: ShadingType.CLEAR },
          width: { size: 9360, type: WidthType.DXA },
          margins: { top: 260, bottom: 260, left: 360, right: 360 },
          children: [
            new Paragraph({ children: [new TextRun({ text: 'Ramsey Homelab Tools', font: 'Arial', size: 20, color: 'AADDCC' })] }),
            new Paragraph({ children: [new TextRun({ text: 'Security Scan Tool  -  Report', font: 'Arial', size: 48, bold: true, color: 'FFFFFF' })] }),
            new Paragraph({ children: [new TextRun({ text: 'General Purpose Security & Cleanup Scan', font: 'Arial', size: 22, color: 'CCEEEA', italics: true })] }),
            new Paragraph({ spacing: { before: 160 }, children: [
              new TextRun({ text: 'Machine: ', font: 'Arial', size: 20, color: 'AADDCC' }),
              new TextRun({ text: '${MachineName}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'User: ', font: 'Arial', size: 20, color: 'AADDCC' }),
              new TextRun({ text: '${CurrentUser}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'Date: ', font: 'Arial', size: 20, color: 'AADDCC' }),
              new TextRun({ text: '${($ScanDate.ToString('yyyy-MM-dd HH:mm'))}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'Duration: ', font: 'Arial', size: 20, color: 'AADDCC' }),
              new TextRun({ text: '${ScanDuration} min', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
            ]}),
          ]
        })] })] }),

      // Summary bar
      new Paragraph({ spacing: { before: 160, after: 80 }, children: [new TextRun({ text: 'Scan Summary', font: 'Arial', size: 26, bold: true, color: tealDark })] }),
      new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [2340, 2340, 2340, 2340],
        rows: [new TableRow({ children: [
          new TableCell({ borders, shading: { fill: redBg, type: ShadingType.CLEAR }, width: { size: 2340, type: WidthType.DXA },
            margins: { top: 160, bottom: 160, left: 200, right: 200 },
            children: [
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: '${CountHigh}', font: 'Arial', size: 56, bold: true, color: redText })] }),
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'HIGH', font: 'Arial', size: 20, bold: true, color: redText })] }),
            ]}),
          new TableCell({ borders, shading: { fill: yelBg, type: ShadingType.CLEAR }, width: { size: 2340, type: WidthType.DXA },
            margins: { top: 160, bottom: 160, left: 200, right: 200 },
            children: [
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: '${CountMedium}', font: 'Arial', size: 56, bold: true, color: yelText })] }),
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'MEDIUM', font: 'Arial', size: 20, bold: true, color: yelText })] }),
            ]}),
          new TableCell({ borders, shading: { fill: 'F9F9F9', type: ShadingType.CLEAR }, width: { size: 2340, type: WidthType.DXA },
            margins: { top: 160, bottom: 160, left: 200, right: 200 },
            children: [
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: '${CountLow}', font: 'Arial', size: 56, bold: true, color: mutedText })] }),
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'LOW', font: 'Arial', size: 20, bold: true, color: mutedText })] }),
            ]}),
          new TableCell({ borders, shading: { fill: greenBg, type: ShadingType.CLEAR }, width: { size: 2340, type: WidthType.DXA },
            margins: { top: 160, bottom: 160, left: 200, right: 200 },
            children: [
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: '${CountClean}', font: 'Arial', size: 56, bold: true, color: greenText })] }),
              new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ text: 'CLEAN', font: 'Arial', size: 20, bold: true, color: greenText })] }),
            ]}),
        ]})] }),

      ...children
    ]
  }]
});

Packer.toBuffer(doc).then(buf => {
  fs.writeFileSync('${DocxPath -replace '\\', '\\\\'}', buf);
  console.log('DOCX_OK');
}).catch(e => { console.error('DOCX_ERR: ' + e.message); });
"@

    $tmpJs = "$env:TEMP\sst_report_$DateStamp.js"
    $nodeScript | Out-File $tmpJs -Encoding UTF8
    $result = node $tmpJs 2>&1
    Remove-Item $tmpJs -ErrorAction SilentlyContinue

    if ($result -like "*DOCX_OK*") {
        Write-Host "  Word report saved: $DocxPath" -ForegroundColor Green
    } else {
        Write-Host "  Word generation failed  -  HTML fallback saved instead." -ForegroundColor Yellow
    }
}

Write-Host "`n  ============================================" -ForegroundColor Cyan
Write-Host "  Scan complete." -ForegroundColor Green
Write-Host "  Duration  : $ScanDuration minutes" -ForegroundColor White
Write-Host "  HIGH      : $CountHigh" -ForegroundColor Red
Write-Host "  MEDIUM    : $CountMedium" -ForegroundColor Yellow
Write-Host "  LOW       : $CountLow" -ForegroundColor White
Write-Host "  CLEAN     : $CountClean" -ForegroundColor Green
Write-Host "  ============================================`n" -ForegroundColor Cyan
pause
