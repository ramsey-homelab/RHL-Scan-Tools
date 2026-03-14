# ============================================================
# Advanced Scan Tool (AST) v2.0
# Ramsey Homelab Tools
# Corporate security scanner with confidence-based remediation
# Run as Administrator
# Saves .txt and .docx/.html reports to Reports\ on USB
# ============================================================

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Please run this script as Administrator." -ForegroundColor Red
    pause
    exit
}

# ============================================================
# GLOBALS
# ============================================================
$ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$MachineName   = $env:COMPUTERNAME
$CurrentUser   = $env:USERNAME
$ScanDate      = Get-Date
$ReportsFolder = "$ScriptDir\Reports"
$Version       = "2.0"
$DateStamp     = $ScanDate.ToString('yyyy-MM-dd_HH-mm')
$TxtPath       = "$ReportsFolder\${MachineName}_${DateStamp}.txt"
$DocxPath      = "$ReportsFolder\${MachineName}_${DateStamp}.docx"
$ScanMode      = 0

$Report   = @()
$Findings = [System.Collections.Generic.List[hashtable]]::new()
$CountHigh = 0; $CountMedium = 0; $CountLow = 0; $CountClean = 0

$Report += "Advanced Scan Tool v$Version  -  Ramsey Homelab Tools"
$Report += "Machine  : $MachineName"
$Report += "User     : $CurrentUser"
$Report += "Date     : $ScanDate"
$Report += "=" * 60

if (-not (Test-Path $ReportsFolder)) {
    New-Item -ItemType Directory -Path $ReportsFolder | Out-Null
}

# ============================================================
# KNOWN MALICIOUS LISTS
# ============================================================
$KnownMaliciousProcesses = @(
    "mimikatz", "meterpreter", "cobaltstrike", "beacon",
    "empire", "powersploit", "xmrig", "minerd", "cpuminer",
    "njrat", "darkcomet", "nanocore", "remcos", "asyncrat",
    "loki", "quasar", "revenge", "orcusrat", "luminosity"
)

$KnownMaliciousRegKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\*update*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\*svchost*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\*csrss*",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\*svchost*"
)

# Hash list and config paths — live on the USB next to the script
$HashListPath = "$ScriptDir\hashes.csv"
$ConfigPath   = "$ScriptDir\config.txt"

# ============================================================
# API KEY MANAGEMENT
# ============================================================
function Get-ApiKey {
    $key = $null

    # Try loading from config file
    if (Test-Path $ConfigPath) {
        $stored = (Get-Content $ConfigPath -ErrorAction SilentlyContinue | Where-Object { $_ -match "^MALWAREBAZAAR_KEY=" }) | Select-Object -First 1
        if ($stored) {
            $key = $stored -replace "^MALWAREBAZAAR_KEY=", ""
            $key = $key.Trim()
        }
    }

    if (-not $key) {
        Write-Host "`n  -----------------------------------------------" -ForegroundColor Cyan
        Write-Host "  MalwareBazaar API Key Required" -ForegroundColor Cyan
        Write-Host "  Get a free key at: https://auth.abuse.ch" -ForegroundColor Cyan
        Write-Host "  Your key will be saved to config.txt on this USB." -ForegroundColor Gray
        Write-Host "  -----------------------------------------------" -ForegroundColor Cyan
        $key = Read-Host "`n  Enter your MalwareBazaar Auth Key (or press Enter to skip)"
        $key = $key.Trim()

        if ($key) {
            # Save to config file
            $configContent = @()
            if (Test-Path $ConfigPath) {
                $configContent = Get-Content $ConfigPath | Where-Object { $_ -notmatch "^MALWAREBAZAAR_KEY=" }
            }
            $configContent += "MALWAREBAZAAR_KEY=$key"
            $configContent | Out-File $ConfigPath -Encoding UTF8
            Write-Host "  Key saved to config.txt." -ForegroundColor Green
        } else {
            Write-Host "  Skipped. Hash scan will use existing list only." -ForegroundColor Yellow
        }
    }

    return $key
}

# ============================================================
# HASH LIST UPDATE (MalwareBazaar)
# ============================================================
function Update-HashList {
    Write-Host "`n  Checking for internet connectivity..." -ForegroundColor Cyan

    $online = $false
    try {
        $tcp    = New-Object System.Net.Sockets.TcpClient
        $ar     = $tcp.BeginConnect("mb-api.abuse.ch", 443, $null, $null)
        $waited = $ar.AsyncWaitHandle.WaitOne(3000, $false)
        if ($waited -and $tcp.Connected) { $online = $true }
        $tcp.Close()
    } catch {}

    if ($online) {
        $apiKey = Get-ApiKey

        if ($apiKey) {
            Write-Host "  Online. Pulling fresh hash list from MalwareBazaar..." -ForegroundColor Green
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

                $lines     = @("SHA1Hash,MalwareName")
                $fileTypes = @("exe", "dll", "ps1", "bat", "vbs", "doc", "xls", "pdf")

                foreach ($ft in $fileTypes) {
                    try {
                        $body     = "query=get_file_type&file_type=$ft&limit=100"
                        $response = Invoke-WebRequest -Uri "https://mb-api.abuse.ch/api/v1/" `
                            -Method POST `
                            -Body $body `
                            -Headers @{ "Auth-Key" = $apiKey } `
                            -UseBasicParsing `
                            -TimeoutSec 15 `
                            -ErrorAction Stop
                        $json = $response.Content | ConvertFrom-Json
                        if ($json.query_status -eq "ok" -and $json.data) {
                            foreach ($entry in $json.data) {
                                if ($entry.sha1_hash) {
                                    $malwareName = if ($entry.tags) { ($entry.tags -join "/") -replace ",","/" } else { $ft }
                                    $lines += "$($entry.sha1_hash),$malwareName"
                                }
                            }
                        }
                    } catch {}
                }

                if ($lines.Count -gt 1) {
                    $lines | Out-File $HashListPath -Encoding UTF8
                    Write-Host "  Hash list updated: $($lines.Count - 1) entries saved to USB." -ForegroundColor Green
                } else {
                    Write-Host "  MalwareBazaar returned no usable data. Using existing hash list." -ForegroundColor Yellow
                }
            } catch {
                Write-Host "  Failed to pull hash list: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        } else {
            Write-Host "  No API key provided. Skipping live hash update." -ForegroundColor Yellow
        }
    } else {
        Write-Host "  Cannot reach mb-api.abuse.ch - using existing hash list on USB." -ForegroundColor Yellow
    }

    # Load hash list into memory
    $script:HashTable = @{}
    if (Test-Path $HashListPath) {
        Import-Csv $HashListPath | ForEach-Object {
            if ($_.SHA1Hash) {
                $script:HashTable[$_.SHA1Hash.ToLower()] = $_.MalwareName
            }
        }
        Write-Host "  Loaded $($script:HashTable.Count) hashes into memory." -ForegroundColor Cyan
    } else {
        Write-Host "  No hash list found on USB. Hash scan will be skipped." -ForegroundColor Yellow
    }
}

# ============================================================
# PROCESS HASH SCAN
# ============================================================
function Scan-ProcessHashes {
    Write-Section "Process Hash Scan (MalwareBazaar)"

    if (-not $script:HashTable -or $script:HashTable.Count -eq 0) {
        Write-Finding "No hash list available. Skipping hash scan." "INFO"
        return
    }

    $foundAny  = $false
    $processes = Get-Process | Where-Object { $_.Path -ne $null }

    foreach ($proc in $processes) {
        try {
            $hash = (Get-FileHash -Path $proc.Path -Algorithm SHA1 -ErrorAction SilentlyContinue).Hash
            if ($hash) {
                $hashLower = $hash.ToLower()
                if ($script:HashTable.ContainsKey($hashLower)) {
                    $malwareName = $script:HashTable[$hashLower]
                    Write-Finding "Hash match: $($proc.Name) (PID: $($proc.Id)) - $malwareName" "HIGH"
                    $foundAny = $true
                    $procId = $proc.Id
                    Handle-Finding -Severity "HIGH" -ItemType "Process" -ItemName "$($proc.Name) (PID: $($proc.Id)) [$malwareName]" -RemoveAction {
                        Stop-Process -Id $procId -Force
                    }
                }
            }
        } catch {}
    }

    if (-not $foundAny) { Write-Finding "No process hashes matched known malware list." "CLEAN" }
}

$BloatwareList = @(
    "Candy Crush", "Disney", "Twitter", "Facebook", "TikTok",
    "Spotify", "McAfee", "Norton", "Avast", "AVG", "WildTangent",
    "Booking.com", "ExpressVPN", "Skype", "Clipchamp", "Solitaire",
    "BubbleWitch", "FarmVille", "Phototastic", "Priceline",
    "TripAdvisor", "iCloud"
)

# ============================================================
# HELPER FUNCTIONS
# ============================================================
function Write-Banner {
    Clear-Host
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "   Advanced Scan Tool v$Version" -ForegroundColor Cyan
    Write-Host "   Ramsey Homelab Tools" -ForegroundColor Cyan
    Write-Host "   Machine : $MachineName" -ForegroundColor Cyan
    Write-Host "   User    : $CurrentUser" -ForegroundColor Cyan
    Write-Host "   Date    : $(Get-Date -Format 'yyyy-MM-dd HH:mm')" -ForegroundColor Cyan
    Write-Host "=============================================" -ForegroundColor Cyan
}

function Write-Section($title) {
    $line = "-" * 50
    Write-Host "`n$line" -ForegroundColor Cyan
    Write-Host " $title" -ForegroundColor Cyan
    Write-Host "$line" -ForegroundColor Cyan
    $script:Report += "`n$("-"*50)`n $title`n$("-"*50)"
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

function Handle-Finding {
    param(
        [string]$Severity,
        [string]$ItemType,
        [string]$ItemName,
        [scriptblock]$RemoveAction
    )

    $autoRemove = $false
    $prompt     = $false

    switch ($script:ScanMode) {
        1 { $autoRemove = $false; $prompt = $false }
        2 { $autoRemove = $false; $prompt = $true }
        3 {
            if ($Severity -eq "HIGH")   { $autoRemove = $true }
            if ($Severity -eq "MEDIUM") { $prompt = $true }
        }
        4 { $autoRemove = $true }
    }

    if ($autoRemove) {
        try {
            & $RemoveAction
            Write-Host "  [AUTO-REMOVED] $ItemType`: $ItemName" -ForegroundColor Green
            $script:Report += "[AUTO-REMOVED] $ItemType`: $ItemName"
            Log-Action "AUTO-REMOVED"
        } catch {
            Write-Host "  [FAILED] Could not remove $ItemName`: $_" -ForegroundColor Red
            $script:Report += "[FAILED TO REMOVE] $ItemType`: $ItemName - $_"
            Log-Action "FAILED: $_"
        }
    } elseif ($prompt) {
        $choice = Read-Host "`n  Remove $ItemType '$ItemName'? (y/n)"
        if ($choice -eq 'y') {
            try {
                & $RemoveAction
                Write-Host "  [REMOVED] $ItemName" -ForegroundColor Green
                $script:Report += "[REMOVED] $ItemType`: $ItemName"
                Log-Action "REMOVED"
            } catch {
                Write-Host "  [FAILED] $_" -ForegroundColor Red
                $script:Report += "[FAILED TO REMOVE] $ItemType`: $ItemName - $_"
                Log-Action "FAILED: $_"
            }
        } else {
            $script:Report += "[SKIPPED] $ItemType`: $ItemName"
            Log-Action "SKIPPED"
        }
    } else {
        $script:Report += "[REPORTED ONLY] $ItemType`: $ItemName"
        Log-Action "REPORTED"
    }
}

$script:CurrentSection = ""

# ============================================================
# SCAN MODULES
# ============================================================

function Scan-Processes {
    Write-Section "Suspicious Running Processes"
    $foundAny = $false
    foreach ($proc in Get-Process) {
        foreach ($name in $KnownMaliciousProcesses) {
            if ($proc.Name -like "*$name*") {
                Write-Finding "Known malicious process: $($proc.Name) (PID: $($proc.Id))" "HIGH"
                $foundAny = $true
                $procId = $proc.Id
                Handle-Finding -Severity "HIGH" -ItemType "Process" -ItemName "$($proc.Name) (PID: $($proc.Id))" -RemoveAction {
                    Stop-Process -Id $procId -Force
                }
            }
        }
    }
    if (-not $foundAny) { Write-Finding "No known malicious processes found." "CLEAN" }
}

function Scan-StartupEntries {
    Write-Section "Startup Entries"
    $foundAny = $false
    $keys = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    foreach ($key in $keys) {
        if (Test-Path $key) {
            (Get-ItemProperty $key).PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
                $entryName  = $_.Name
                $entryValue = $_.Value
                $entryKey   = $key
                $severity   = "LOW"
                foreach ($badKey in $KnownMaliciousRegKeys) {
                    if ("$key\$entryName" -like $badKey) { $severity = "HIGH" }
                }
                if ($entryValue -match "(%TEMP%|\\AppData\\Roaming|powershell.*-enc|cmd.*\/c|\.vbs|\.bat)") {
                    $severity = "HIGH"
                }
                Write-Finding "Startup: $entryName = $entryValue" $severity
                $foundAny = $true
                Handle-Finding -Severity $severity -ItemType "Startup Entry" -ItemName "$entryName = $entryValue" -RemoveAction {
                    Remove-ItemProperty -Path $entryKey -Name $entryName -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if (-not $foundAny) { Write-Finding "No startup entries found." "CLEAN" }
}

function Scan-ScheduledTasks {
    Write-Section "Scheduled Tasks (Non-Microsoft)"
    $tasks = Get-ScheduledTask | Where-Object {
        $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled"
    }
    foreach ($task in $tasks) {
        $action = ($task.Actions | Select-Object -First 1).Execute
        Write-Finding "$($task.TaskName) | $action" "MEDIUM"
        Handle-Finding -Severity "MEDIUM" -ItemType "Scheduled Task" -ItemName $task.TaskName -RemoveAction {
            Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false
        }
    }
    if (-not $tasks) { Write-Finding "No non-Microsoft scheduled tasks found." "CLEAN" }
}

function Scan-NetworkConnections {
    Write-Section "Active External Network Connections"
    $foundAny = $false
    $connections = Get-NetTCPConnection | Where-Object { $_.State -eq "Established" }
    foreach ($conn in $connections) {
        try {
            $proc     = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
            $procName = if ($proc) { $proc.Name } else { "Unknown" }
            if ($conn.RemoteAddress -notlike "127.*" -and
                $conn.RemoteAddress -notlike "10.*"  -and
                $conn.RemoteAddress -notlike "192.168.*" -and
                $conn.RemoteAddress -notlike "172.1*" -and
                $conn.RemoteAddress -ne "::1") {
                $severity = "MEDIUM"
                Write-Finding "$procName (PID: $($conn.OwningProcess)) -> $($conn.RemoteAddress):$($conn.RemotePort)" $severity
                $foundAny = $true
                $procId = $conn.OwningProcess
                if ($severity -eq "HIGH") {
                    Handle-Finding -Severity "HIGH" -ItemType "Malicious Network Process" -ItemName "$procName -> $($conn.RemoteAddress)" -RemoveAction {
                        Stop-Process -Id $procId -Force
                    }
                }
            }
        } catch {}
    }
    if (-not $foundAny) { Write-Finding "No suspicious external connections found." "CLEAN" }
}

function Scan-OpenPorts {
    Write-Section "Listening Ports"
    $listeners    = Get-NetTCPConnection | Where-Object { $_.State -eq "Listen" }
    $commonPorts  = @(80, 135, 139, 443, 445, 3389, 5040, 7680, 49664, 49665, 49666, 49667, 49668)
    foreach ($listener in $listeners) {
        try {
            $proc     = Get-Process -Id $listener.OwningProcess -ErrorAction SilentlyContinue
            $procName = if ($proc) { $proc.Name } else { "Unknown" }
            $severity = if ($listener.LocalPort -notin $commonPorts) { "MEDIUM" } else { "INFO" }
            Write-Finding "Port $($listener.LocalPort) <- $procName (PID: $($listener.OwningProcess))" $severity
        } catch {}
    }
}

function Scan-LocalAdmins {
    Write-Section "Local Administrator Accounts"
    $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
    foreach ($admin in $admins) {
        Write-Finding "Admin: $($admin.Name) [$($admin.ObjectClass)]" "MEDIUM"
    }
}

function Scan-InstalledPrograms {
    Write-Section "Installed Programs"
    $apps = Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
        Select-Object DisplayName, Publisher, InstallDate, DisplayVersion |
        Where-Object { $_.DisplayName -ne $null } |
        Sort-Object DisplayName
    $script:Report += "`nAll Installed Programs:"
    $apps | ForEach-Object { $script:Report += "  - $($_.DisplayName)" }
    $foundBloat = $false
    foreach ($app in $apps) {
        foreach ($bloat in $BloatwareList) {
            if ($app.DisplayName -like "*$bloat*") {
                Write-Finding "Bloatware: $($app.DisplayName)" "LOW"
                $foundBloat = $true
                $appName = $app.DisplayName
                Handle-Finding -Severity "LOW" -ItemType "Bloatware" -ItemName $app.DisplayName -RemoveAction {
                    $us = (Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* |
                        Where-Object { $_.DisplayName -like "*$appName*" } |
                        Select-Object -First 1).UninstallString
                    if ($us) { Start-Process "cmd.exe" -ArgumentList "/c $us /quiet /norestart" -Wait }
                }
            }
        }
    }
    if (-not $foundBloat) { Write-Finding "No bloatware detected." "CLEAN" }
}

function Scan-WindowsDefender {
    Write-Section "Windows Defender"
    try {
        $status = Get-MpComputerStatus
        if (-not $status.AntivirusEnabled) {
            Write-Finding "Antivirus is DISABLED" "HIGH"
        } else {
            Write-Finding "Antivirus enabled. Definitions: $($status.AntivirusSignatureLastUpdated)" "CLEAN"
        }
        if (-not $status.RealTimeProtectionEnabled) {
            Write-Finding "Real-Time Protection is DISABLED" "HIGH"
        } else {
            Write-Finding "Real-Time Protection is enabled." "CLEAN"
        }
        Write-Host "`n  Running quick scan... this may take a few minutes." -ForegroundColor Cyan
        Start-MpScan -ScanType QuickScan
        $threats = Get-MpThreatDetection
        if ($threats) {
            foreach ($threat in $threats) {
                Write-Finding "Threat: $($threat.ThreatName) in $($threat.Resources)" "HIGH"
            }
        } else {
            Write-Finding "No threats detected by Windows Defender." "CLEAN"
        }
    } catch {
        Write-Finding "Could not query Windows Defender: $_" "MEDIUM"
    }
}

function Scan-TempFiles {
    Write-Section "Temp File Cleanup"
    $paths = @($env:TEMP, "C:\Windows\Temp")
    foreach ($path in $paths) {
        if (Test-Path $path) {
            $size   = (Get-ChildItem $path -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
            $sizeMB = [math]::Round($size / 1MB, 2)
            Write-Finding "Temp '$path': $sizeMB MB" "INFO"
            if ($script:ScanMode -eq 4) {
                Get-ChildItem $path -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "  [AUTO-CLEANED] $path" -ForegroundColor Green
                $script:Report += "[AUTO-CLEANED] $path ($sizeMB MB)"
                Log-Action "AUTO-CLEANED ($sizeMB MB)"
            } else {
                $choice = Read-Host "  Clean '$path'? (y/n)"
                if ($choice -eq 'y') {
                    Get-ChildItem $path -Recurse -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                    Write-Host "  [CLEANED] $path" -ForegroundColor Green
                    $script:Report += "[CLEANED] $path ($sizeMB MB)"
                    Log-Action "CLEANED ($sizeMB MB)"
                } else {
                    Log-Action "SKIPPED"
                }
            }
        }
    }
}

function Run-AllScans {
    Scan-Processes
    Scan-ProcessHashes
    Scan-StartupEntries
    Scan-ScheduledTasks
    Scan-NetworkConnections
    Scan-OpenPorts
    Scan-LocalAdmins
    Scan-InstalledPrograms
    Scan-WindowsDefender
    Scan-TempFiles
}

# ============================================================
# REPORT GENERATION
# ============================================================
function Save-Reports {
    $ScanEnd      = Get-Date
    $ScanDuration = [math]::Round(($ScanEnd - $ScanDate).TotalMinutes, 1)
    $ModeNames    = @{ 1="Report Only"; 2="Prompt All"; 3="Semi-Auto"; 4="Full Auto" }
    $ModeName     = $ModeNames[$script:ScanMode]

    # Save TXT
    $script:Report += "Scan mode     : $ModeName"
    $script:Report += "Scan duration : $ScanDuration minutes"
    $script:Report += "HIGH: $CountHigh  |  MEDIUM: $CountMedium  |  LOW: $CountLow  |  CLEAN: $CountClean"
    $script:Report | Out-File $TxtPath -Encoding UTF8
    Write-Host "`n  TXT report saved: $TxtPath" -ForegroundColor Green

    # Generate Word/HTML report
    Write-Host "  Generating Word report..." -ForegroundColor Cyan

    $NodeCmd = Get-Command node -ErrorAction SilentlyContinue
    $NodePath     = if ($NodeCmd) { $NodeCmd.Source } else { $null }
    $DocxAvailable = $false
    if ($NodePath) {
        node -e "try{require('docx');process.exit(0)}catch{process.exit(1)}" 2>$null
        if ($LASTEXITCODE -eq 0) { $DocxAvailable = $true }
    }

    if (-not $DocxAvailable) {
        $HtmlPath  = $DocxPath -replace '\.docx$', '.html'
        $sevColor  = @{ HIGH="#C0392B"; MEDIUM="#D4891A"; LOW="#555555"; CLEAN="#3D2E8A"; INFO="#555555" }
        $sevBg     = @{ HIGH="#FDEDEC"; MEDIUM="#FEF9E7"; LOW="#F9F9F9"; CLEAN="#F2F0FC"; INFO="#F9F9F9" }
        $sevIcon   = @{ HIGH="&#9888;"; MEDIUM="&#9679;"; LOW="&#9675;"; CLEAN="&#10003;"; INFO="&#8505;" }

        $html = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  body { font-family: Arial, sans-serif; font-size: 13px; color: #1A1A1A; margin: 0; padding: 0; }
  .header { background: #3D2E8A; color: white; padding: 28px 36px 20px; }
  .header h1 { margin: 0 0 6px; font-size: 28px; font-weight: bold; }
  .header .sub { font-size: 14px; color: #C8C0F0; font-style: italic; }
  .header .meta { font-size: 13px; color: #C8C0F0; margin-top: 12px; }
  .summary { padding: 20px 36px; background: #F4F4F4; border-bottom: 2px solid #5B4CC0; }
  .summary table { width: 100%; border-collapse: separate; border-spacing: 8px; margin: 0; }
  .summary td { padding: 14px 18px; border-radius: 6px; text-align: center; width: 25%; border-bottom: none; }
  .summary-count { font-size: 32px; font-weight: bold; display: block; }
  .summary-label { font-size: 12px; margin-top: 4px; font-weight: bold; letter-spacing: 0.5px; display: block; }
  .s-high   { background: #FDEDEC; color: #C0392B; }
  .s-medium { background: #FEF9E7; color: #D4891A; }
  .s-low    { background: #F9F9F9; color: #555555; border: 1px solid #ddd; }
  .s-clean  { background: #F2F0FC; color: #3D2E8A; }
  .mode-bar { padding: 10px 36px; background: #F2F0FC; border-bottom: 1px solid #D0C8F0; font-size: 12px; color: #3D2E8A; }
  .content  { padding: 20px 36px 40px; }
  .section-title { font-size: 16px; font-weight: bold; color: #3D2E8A; border-bottom: 2px solid #5B4CC0; padding-bottom: 6px; margin: 28px 0 10px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 8px; }
  th { background: #3D2E8A; color: white; padding: 8px 12px; text-align: left; font-size: 12px; }
  td { padding: 7px 12px; font-size: 12px; vertical-align: top; border-bottom: 1px solid #EEE; }
  .badge { font-weight: bold; font-size: 11px; white-space: nowrap; }
  .footer { background: #F4F4F4; border-top: 2px solid #5B4CC0; padding: 12px 36px; font-size: 11px; color: #888; text-align: center; }
</style>
</head>
<body>
<div class="header">
  <div style="font-size:12px;color:#A090D8;margin-bottom:6px;">Ramsey Homelab Tools</div>
  <h1>Advanced Scan Tool  -  Report</h1>
  <div class="sub">Corporate Security Scanner with Confidence-Based Remediation</div>
  <div class="meta">
    Machine: <strong style="color:white;">$MachineName</strong> &nbsp;|&nbsp;
    User: <strong style="color:white;">$CurrentUser</strong> &nbsp;|&nbsp;
    Date: <strong style="color:white;">$($ScanDate.ToString('yyyy-MM-dd HH:mm'))</strong> &nbsp;|&nbsp;
    Duration: <strong style="color:white;">$ScanDuration min</strong>
  </div>
</div>
<div class="mode-bar">Scan Mode: <strong>$ModeName</strong></div>
<div class="summary">
  <table><tr>
    <td style="background:#FDEDEC;"><span class="summary-count" style="color:#C0392B;">$CountHigh</span><span class="summary-label" style="color:#C0392B;">HIGH</span></td>
    <td style="background:#FEF9E7;"><span class="summary-count" style="color:#D4891A;">$CountMedium</span><span class="summary-label" style="color:#D4891A;">MEDIUM</span></td>
    <td style="background:#F9F9F9;border:1px solid #ddd;"><span class="summary-count" style="color:#555555;">$CountLow</span><span class="summary-label" style="color:#555555;">LOW</span></td>
    <td style="background:#F2F0FC;"><span class="summary-count" style="color:#3D2E8A;">$CountClean</span><span class="summary-label" style="color:#3D2E8A;">CLEAN</span></td>
  </tr></table>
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
                $html += "<tr style='background:$bg'><td><span class='badge' style='color:$col'>$icon $sev</span></td><td>$msg</td><td style='color:#888;font-size:11px'>$act</td></tr>`n"
            }
            $html += "</table>`n"
        }
        $html += @"
</div>
<div class="footer">Ramsey Homelab Tools &nbsp;|&nbsp; Advanced Scan Tool &nbsp;|&nbsp; Mode: $ModeName &nbsp;|&nbsp; $($ScanDate.ToString('yyyy-MM-dd'))</div>
</body></html>
"@
        $html | Out-File ($DocxPath -replace '\.docx$','.html') -Encoding UTF8
        Write-Host "  HTML report saved: $($DocxPath -replace '\.docx$','.html')" -ForegroundColor Green

    } else {
        $jsonFindings = $Findings | ConvertTo-Json -Depth 3 -Compress
        $nodeScript = @"
const { Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell,
        AlignmentType, BorderStyle, WidthType, ShadingType,
        Header, Footer, PageNumberElement } = require('docx');
const fs = require('fs');
const findings = $jsonFindings;
const purpleDark='3D2E8A'; const purpleMid='5B4CC0'; const purpleLighter='F2F0FC';
const redBg='FDEDEC'; const redText='C0392B';
const yelBg='FEF9E7'; const yelText='D4891A';
const greenBg='F2F0FC'; const greenText='3D2E8A';
const darkText='1A1A1A'; const mutedText='555555';
const border={style:BorderStyle.SINGLE,size:1,color:'CCCCCC'};
const borders={top:border,bottom:border,left:border,right:border};
const noBorder={style:BorderStyle.NONE,size:0,color:'FFFFFF'};
const noBorders={top:noBorder,bottom:noBorder,left:noBorder,right:noBorder};
function sevStyle(sev){
  switch(sev){
    case 'HIGH':   return{bg:redBg,   fg:redText,  icon:'! HIGH'  };
    case 'MEDIUM': return{bg:yelBg,   fg:yelText,  icon:'~ MEDIUM'};
    case 'LOW':    return{bg:'FFFFFF', fg:mutedText,icon:'. LOW'   };
    case 'CLEAN':  return{bg:greenBg, fg:greenText,icon:'+ CLEAN' };
    default:       return{bg:'FFFFFF', fg:mutedText,icon:'i INFO'  };
  }
}
const groups={};
findings.forEach(f=>{if(!groups[f.Section])groups[f.Section]=[];groups[f.Section].push(f);});
const children=[];
function spacer(){return new Paragraph({spacing:{before:80,after:80},children:[new TextRun('')]})}
function sectionTable(title){
  return new Table({width:{size:9360,type:WidthType.DXA},columnWidths:[9360],
    rows:[new TableRow({children:[new TableCell({
      borders:noBorders,shading:{fill:purpleDark,type:ShadingType.CLEAR},
      width:{size:9360,type:WidthType.DXA},margins:{top:100,bottom:100,left:200,right:200},
      children:[new Paragraph({children:[new TextRun({text:title,font:'Arial',size:24,bold:true,color:'FFFFFF'})]})]
    })]})]});
}
function findingRow(f){
  const s=sevStyle(f.Severity);
  return new TableRow({children:[
    new TableCell({borders,shading:{fill:s.bg,type:ShadingType.CLEAR},width:{size:1400,type:WidthType.DXA},margins:{top:70,bottom:70,left:120,right:120},
      children:[new Paragraph({children:[new TextRun({text:s.icon,font:'Arial',size:20,bold:true,color:s.fg})]})] }),
    new TableCell({borders,shading:{fill:s.bg,type:ShadingType.CLEAR},width:{size:6360,type:WidthType.DXA},margins:{top:70,bottom:70,left:120,right:120},
      children:[new Paragraph({children:[new TextRun({text:f.Message,font:'Arial',size:20,color:'1A1A1A'})]})] }),
    new TableCell({borders,shading:{fill:s.bg,type:ShadingType.CLEAR},width:{size:1600,type:WidthType.DXA},margins:{top:70,bottom:70,left:120,right:120},
      children:[new Paragraph({children:[new TextRun({text:f.Action||' - ',font:'Arial',size:19,color:mutedText,italics:true})]})] }),
  ]});
}
Object.keys(groups).forEach(sec=>{
  children.push(spacer());
  children.push(sectionTable(sec));
  const hdr=new TableRow({children:[
    new TableCell({borders,shading:{fill:purpleMid,type:ShadingType.CLEAR},width:{size:1400,type:WidthType.DXA},margins:{top:80,bottom:80,left:120,right:120},children:[new Paragraph({children:[new TextRun({text:'Severity',font:'Arial',size:20,bold:true,color:'FFFFFF'})]})] }),
    new TableCell({borders,shading:{fill:purpleMid,type:ShadingType.CLEAR},width:{size:6360,type:WidthType.DXA},margins:{top:80,bottom:80,left:120,right:120},children:[new Paragraph({children:[new TextRun({text:'Finding',font:'Arial',size:20,bold:true,color:'FFFFFF'})]})] }),
    new TableCell({borders,shading:{fill:purpleMid,type:ShadingType.CLEAR},width:{size:1600,type:WidthType.DXA},margins:{top:80,bottom:80,left:120,right:120},children:[new Paragraph({children:[new TextRun({text:'Action Taken',font:'Arial',size:20,bold:true,color:'FFFFFF'})]})] }),
  ]});
  children.push(new Table({width:{size:9360,type:WidthType.DXA},columnWidths:[1400,6360,1600],rows:[hdr,...groups[sec].map(f=>findingRow(f))]}));
});
const doc=new Document({sections:[{
  properties:{page:{size:{width:12240,height:15840},margin:{top:1008,right:1008,bottom:1008,left:1008}}},
  headers:{default:new Header({children:[new Paragraph({border:{bottom:{style:BorderStyle.SINGLE,size:4,color:purpleMid,space:4}},spacing:{after:60},children:[
    new TextRun({text:'Ramsey Homelab Tools',font:'Arial',size:18,bold:true,color:purpleDark}),
    new TextRun({text:'   |   Advanced Scan Tool   |   Scan Report',font:'Arial',size:18,color:'888888'})
  ]})]})},
  footers:{default:new Footer({children:[new Paragraph({border:{top:{style:BorderStyle.SINGLE,size:4,color:purpleMid,space:4}},alignment:AlignmentType.CENTER,spacing:{before:60},children:[
    new TextRun({text:'Ramsey Homelab Tools  |  Advanced Scan Tool  |  Page ',font:'Arial',size:16,color:'888888'}),
    new TextRun({children:[new PageNumberElement()],font:'Arial',size:16,color:'888888'})
  ]})]})},
  children:[
    new Table({width:{size:9360,type:WidthType.DXA},columnWidths:[9360],rows:[new TableRow({children:[new TableCell({
      borders:noBorders,shading:{fill:purpleDark,type:ShadingType.CLEAR},width:{size:9360,type:WidthType.DXA},
      margins:{top:260,bottom:260,left:360,right:360},
      children:[
        new Paragraph({children:[new TextRun({text:'Ramsey Homelab Tools',font:'Arial',size:20,color:'A090D8'})]}),
        new Paragraph({children:[new TextRun({text:'Advanced Scan Tool  -  Report',font:'Arial',size:48,bold:true,color:'FFFFFF'})]}),
        new Paragraph({children:[new TextRun({text:'Corporate Security Scanner with Confidence-Based Remediation',font:'Arial',size:22,color:'C8C0F0',italics:true})]}),
        new Paragraph({spacing:{before:100},children:[new TextRun({text:'Mode: $ModeName   Machine: $MachineName   User: $CurrentUser   Date: $($ScanDate.ToString("yyyy-MM-dd HH:mm"))   Duration: $ScanDuration min',font:'Arial',size:20,color:'C8C0F0'})]}),
      ]
    })]})]  }),
    new Paragraph({spacing:{before:160,after:80},children:[new TextRun({text:'Scan Summary',font:'Arial',size:26,bold:true,color:purpleDark})]}),
    new Table({width:{size:9360,type:WidthType.DXA},columnWidths:[2340,2340,2340,2340],rows:[new TableRow({children:[
      new TableCell({borders,shading:{fill:redBg,type:ShadingType.CLEAR},width:{size:2340,type:WidthType.DXA},margins:{top:160,bottom:160,left:200,right:200},children:[
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'$CountHigh',font:'Arial',size:56,bold:true,color:redText})]}),
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'HIGH',font:'Arial',size:20,bold:true,color:redText})]}),
      ]}),
      new TableCell({borders,shading:{fill:yelBg,type:ShadingType.CLEAR},width:{size:2340,type:WidthType.DXA},margins:{top:160,bottom:160,left:200,right:200},children:[
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'$CountMedium',font:'Arial',size:56,bold:true,color:yelText})]}),
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'MEDIUM',font:'Arial',size:20,bold:true,color:yelText})]}),
      ]}),
      new TableCell({borders,shading:{fill:'F9F9F9',type:ShadingType.CLEAR},width:{size:2340,type:WidthType.DXA},margins:{top:160,bottom:160,left:200,right:200},children:[
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'$CountLow',font:'Arial',size:56,bold:true,color:mutedText})]}),
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'LOW',font:'Arial',size:20,bold:true,color:mutedText})]}),
      ]}),
      new TableCell({borders,shading:{fill:greenBg,type:ShadingType.CLEAR},width:{size:2340,type:WidthType.DXA},margins:{top:160,bottom:160,left:200,right:200},children:[
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'$CountClean',font:'Arial',size:56,bold:true,color:greenText})]}),
        new Paragraph({alignment:AlignmentType.CENTER,children:[new TextRun({text:'CLEAN',font:'Arial',size:20,bold:true,color:greenText})]}),
      ]}),
    ]})]  }),
    ...children
  ]
}]});
Packer.toBuffer(doc).then(buf=>{
  fs.writeFileSync('${DocxPath -replace '\\','\\\\'}',buf);
  console.log('DOCX_OK');
}).catch(e=>{ console.error('DOCX_ERR: '+e.message); });
"@
        $tmpJs = "$env:TEMP\ast_report_$DateStamp.js"
        $nodeScript | Out-File $tmpJs -Encoding UTF8
        $result = node $tmpJs 2>&1
        Remove-Item $tmpJs -ErrorAction SilentlyContinue
        if ($result -like "*DOCX_OK*") {
            Write-Host "  Word report saved: $DocxPath" -ForegroundColor Green
        } else {
            Write-Host "  Word generation failed. Check Node/docx availability." -ForegroundColor Yellow
        }
    }

    Write-Host "`n  ============================================" -ForegroundColor Cyan
    Write-Host "  Scan complete. Mode: $ModeName" -ForegroundColor Green
    Write-Host "  Duration  : $ScanDuration minutes" -ForegroundColor White
    Write-Host "  HIGH      : $CountHigh" -ForegroundColor Red
    Write-Host "  MEDIUM    : $CountMedium" -ForegroundColor Yellow
    Write-Host "  LOW       : $CountLow" -ForegroundColor White
    Write-Host "  CLEAN     : $CountClean" -ForegroundColor Green
    Write-Host "  ============================================`n" -ForegroundColor Cyan
    pause
}

# ============================================================
# MAIN MENU
# ============================================================
function Show-Menu {
    Write-Banner
    Write-Host "`n  SELECT SCAN MODE:" -ForegroundColor White
    Write-Host ""
    Write-Host "  [1] Full Scan  -  Report Only (no changes made)" -ForegroundColor Gray
    Write-Host "  [2] Full Scan  -  Prompt on all findings" -ForegroundColor White
    Write-Host "  [3] Full Scan  -  Auto-remove HIGH, prompt MEDIUM" -ForegroundColor Yellow
    Write-Host "  [4] Full Scan  -  Auto-remediate everything" -ForegroundColor Red
    Write-Host ""
    Write-Host "  [Q] Quit" -ForegroundColor Gray
    Write-Host ""
}

# Update hash list on startup
Update-HashList

do {
    Show-Menu
    $input = Read-Host "  Enter choice"
    switch ($input.ToUpper()) {
        "1" { $script:ScanMode=1; Write-Host "`n  Mode: Report Only" -ForegroundColor Gray; Run-AllScans; Save-Reports }
        "2" { $script:ScanMode=2; Write-Host "`n  Mode: Prompt on all findings" -ForegroundColor White; Run-AllScans; Save-Reports }
        "3" { $script:ScanMode=3; Write-Host "`n  Mode: Auto-remove HIGH, prompt MEDIUM" -ForegroundColor Yellow; Run-AllScans; Save-Reports }
        "4" {
            $script:ScanMode=4
            Write-Host "`n  [WARNING] Mode: Auto-remediate ALL findings" -ForegroundColor Red
            $confirm = Read-Host "  Are you sure? This will automatically remove items. (yes/no)"
            if ($confirm -eq "yes") { Run-AllScans; Save-Reports }
            else { Write-Host "  Cancelled." -ForegroundColor Gray; continue }
        }
        "Q" { Write-Host "`n  Exiting." -ForegroundColor Gray; exit }
        default { Write-Host "`n  Invalid choice." -ForegroundColor Red; Start-Sleep -Seconds 1; continue }
    }
} while ($true)
