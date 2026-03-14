# ============================================================
# Storage Cleanup Tool (SCT)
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
$ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$MachineName   = $env:COMPUTERNAME
$CurrentUser   = $env:USERNAME
$ScanDate      = Get-Date
$ReportsFolder = "$ScriptDir\Reports"
$DateStamp     = $ScanDate.ToString('yyyy-MM-dd_HH-mm')
$TxtPath       = "$ReportsFolder\${MachineName}_${DateStamp}.txt"
$DocxPath      = "$ReportsFolder\${MachineName}_${DateStamp}.docx"

if (-not (Test-Path $ReportsFolder)) {
    New-Item -ItemType Directory -Path $ReportsFolder | Out-Null
}

# TXT report lines
$Report = @()
$Report += "Storage Cleanup Tool  -  Ramsey Homelab Tools"
$Report += "Machine : $MachineName"
$Report += "User    : $CurrentUser"
$Report += "Date    : $ScanDate"
$Report += "=" * 60

# Structured findings for report output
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
    Write-Host "`n$line" -ForegroundColor Green
    Write-Host " $title" -ForegroundColor Green
    Write-Host "$line" -ForegroundColor Green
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

$script:CurrentSection = ""

Write-Host "`n  Ramsey Homelab Tools  -  Storage Cleanup Tool" -ForegroundColor Green
Write-Host "  Machine: $MachineName" -ForegroundColor Green
Write-Host "  Reports will be saved to: $ReportsFolder`n" -ForegroundColor Green

# ============================================================
# SECTION 1  -  Temp Files
# ============================================================
Write-Section "Temp Files"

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

# ============================================================
# SECTION 2  -  Recycle Bin
# ============================================================
Write-Section "Recycle Bin"

try {
    $shell      = New-Object -ComObject Shell.Application
    $recycleBin = $shell.Namespace(0xA)
    $rbItems    = $recycleBin.Items()
    $rbCount    = $rbItems.Count
    $rbSize     = 0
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

# ============================================================
# SECTION 3  -  Downloads Folder
# ============================================================
Write-Section "Downloads Folder"

$DownloadsPath = [System.IO.Path]::Combine($env:USERPROFILE, "Downloads")
if (Test-Path $DownloadsPath) {
    $dlItems  = Get-ChildItem $DownloadsPath -Recurse -ErrorAction SilentlyContinue
    $dlCount  = $dlItems.Count
    $dlSize   = ($dlItems | Measure-Object -Property Length -Sum).Sum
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
# RECORD END TIME
# ============================================================
$ScanEnd      = Get-Date
$ScanDuration = [math]::Round(($ScanEnd - $ScanDate).TotalMinutes, 1)

# ============================================================
# SAVE TXT REPORT
# ============================================================
Write-Section "Cleanup Complete"
$Report += "Duration: $ScanDuration minutes"
$Report += "HIGH: $CountHigh  |  MEDIUM: $CountMedium  |  LOW: $CountLow  |  CLEAN: $CountClean"
$Report | Out-File $TxtPath -Encoding UTF8
Write-Host "`n  TXT report saved: $TxtPath" -ForegroundColor Green

# ============================================================
# GENERATE WORD REPORT
# ============================================================
Write-Host "  Generating Word report..." -ForegroundColor Green

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$NodePath = if ($NodeCmd) { $NodeCmd.Source } else { $null }
$DocxAvailable = $false

if ($NodePath) {
    $testDocx = node -e "try{require('docx');process.exit(0)}catch{process.exit(1)}" 2>$null
    if ($LASTEXITCODE -eq 0) { $DocxAvailable = $true }
}

if (-not $DocxAvailable) {
    Write-Host "  Node/docx not found  -  generating HTML report (opens in Word)..." -ForegroundColor Yellow
    $HtmlPath = $DocxPath -replace '\.docx$', '.html'

    $sevColor = @{
        HIGH   = "#C0392B"; MEDIUM = "#D4891A"; LOW = "#555555"
        CLEAN  = "#1A7A3C"; INFO   = "#555555"
    }
    $sevBg = @{
        HIGH   = "#FDEDEC"; MEDIUM = "#FEF9E7"; LOW = "#F9F9F9"
        CLEAN  = "#EEF9F0"; INFO   = "#F9F9F9"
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
  .header { background: #1A5C2E; color: white; padding: 28px 36px 20px; }
  .header h1 { margin: 0 0 6px; font-size: 28px; font-weight: bold; }
  .header .sub { font-size: 14px; color: #AADDBB; font-style: italic; }
  .header .meta { font-size: 13px; color: #CCEEDD; margin-top: 12px; }
  .summary { display: flex; gap: 16px; padding: 20px 36px; background: #F4F4F4; border-bottom: 2px solid #2E8B57; }
  .summary-box { flex: 1; padding: 14px 18px; border-radius: 6px; text-align: center; }
  .summary-box .count { font-size: 32px; font-weight: bold; }
  .summary-box .label { font-size: 12px; margin-top: 4px; font-weight: bold; letter-spacing: 0.5px; }
  .s-high   { background: #FDEDEC; color: #C0392B; }
  .s-medium { background: #FEF9E7; color: #D4891A; }
  .s-low    { background: #F9F9F9; color: #555555; border: 1px solid #ddd; }
  .s-clean  { background: #EEF9F0; color: #1A5C2E; }
  .content  { padding: 20px 36px 40px; }
  .section-title { font-size: 16px; font-weight: bold; color: #1A5C2E; border-bottom: 2px solid #2E8B57; padding-bottom: 6px; margin: 28px 0 10px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 8px; }
  th { background: #1A5C2E; color: white; padding: 8px 12px; text-align: left; font-size: 12px; }
  td { padding: 7px 12px; font-size: 12px; vertical-align: top; border-bottom: 1px solid #EEE; }
  .badge { font-weight: bold; font-size: 11px; white-space: nowrap; }
  .footer { background: #F4F4F4; border-top: 2px solid #2E8B57; padding: 12px 36px; font-size: 11px; color: #888; text-align: center; }
</style>
</head>
<body>
<div class="header">
  <div style="font-size:12px;color:#AADDBB;margin-bottom:6px;">Ramsey Homelab Tools</div>
  <h1>Storage Cleanup Tool  -  Report</h1>
  <div class="sub">Disk Cleanup &amp; Temp File Removal</div>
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
  Ramsey Homelab Tools &nbsp;|&nbsp; Storage Cleanup Tool &nbsp;|&nbsp; Run as Administrator &nbsp;|&nbsp; $($ScanDate.ToString('yyyy-MM-dd'))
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
const greenDark = '1A5C2E'; const greenMid = '2E8B57'; const greenLighter = 'EEF9F0';
const redBg = 'FDEDEC'; const redText = 'C0392B';
const yelBg = 'FEF9E7'; const yelText = 'D4891A';
const greenBg = 'EEF9F0'; const greenText = '1A5C2E';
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

function sectionTable(title) {
  return new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [9360],
    rows: [new TableRow({ children: [new TableCell({
      borders: noBorders,
      shading: { fill: greenDark, type: ShadingType.CLEAR },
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
    new TableCell({ borders, shading: { fill: greenMid, type: ShadingType.CLEAR }, width: { size: 1400, type: WidthType.DXA },
      margins: { top: 80, bottom: 80, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: 'Severity', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' })] })] }),
    new TableCell({ borders, shading: { fill: greenMid, type: ShadingType.CLEAR }, width: { size: 6360, type: WidthType.DXA },
      margins: { top: 80, bottom: 80, left: 120, right: 120 },
      children: [new Paragraph({ children: [new TextRun({ text: 'Finding', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' })] })] }),
    new TableCell({ borders, shading: { fill: greenMid, type: ShadingType.CLEAR }, width: { size: 1600, type: WidthType.DXA },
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
      border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: greenMid, space: 4 } },
      spacing: { after: 60 },
      children: [
        new TextRun({ text: 'Ramsey Homelab Tools', font: 'Arial', size: 18, bold: true, color: greenDark }),
        new TextRun({ text: '   |   Storage Cleanup Tool   |   Cleanup Report', font: 'Arial', size: 18, color: '888888' })
      ]
    })] }) },
    footers: { default: new Footer({ children: [new Paragraph({
      border: { top: { style: BorderStyle.SINGLE, size: 4, color: greenMid, space: 4 } },
      alignment: AlignmentType.CENTER, spacing: { before: 60 },
      children: [
        new TextRun({ text: 'Ramsey Homelab Tools  |  Storage Cleanup Tool  |  Page ', font: 'Arial', size: 16, color: '888888' }),
        new TextRun({ children: [new PageNumberElement()], font: 'Arial', size: 16, color: '888888' })
      ]
    })] }) },
    children: [
      new Table({ width: { size: 9360, type: WidthType.DXA }, columnWidths: [9360],
        rows: [new TableRow({ children: [new TableCell({
          borders: noBorders, shading: { fill: greenDark, type: ShadingType.CLEAR },
          width: { size: 9360, type: WidthType.DXA },
          margins: { top: 260, bottom: 260, left: 360, right: 360 },
          children: [
            new Paragraph({ children: [new TextRun({ text: 'Ramsey Homelab Tools', font: 'Arial', size: 20, color: 'AADDBB' })] }),
            new Paragraph({ children: [new TextRun({ text: 'Storage Cleanup Tool  -  Report', font: 'Arial', size: 48, bold: true, color: 'FFFFFF' })] }),
            new Paragraph({ children: [new TextRun({ text: 'Disk Cleanup & Temp File Removal', font: 'Arial', size: 22, color: 'CCEEDD', italics: true })] }),
            new Paragraph({ spacing: { before: 160 }, children: [
              new TextRun({ text: 'Machine: ', font: 'Arial', size: 20, color: 'AADDBB' }),
              new TextRun({ text: '${MachineName}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'User: ', font: 'Arial', size: 20, color: 'AADDBB' }),
              new TextRun({ text: '${CurrentUser}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'Date: ', font: 'Arial', size: 20, color: 'AADDBB' }),
              new TextRun({ text: '${($ScanDate.ToString('yyyy-MM-dd HH:mm'))}   ', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
              new TextRun({ text: 'Duration: ', font: 'Arial', size: 20, color: 'AADDBB' }),
              new TextRun({ text: '${ScanDuration} min', font: 'Arial', size: 20, bold: true, color: 'FFFFFF' }),
            ]}),
          ]
        })] })] }),

      new Paragraph({ spacing: { before: 160, after: 80 }, children: [new TextRun({ text: 'Cleanup Summary', font: 'Arial', size: 26, bold: true, color: greenDark })] }),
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

    $tmpJs = "$env:TEMP\sct_report_$DateStamp.js"
    $nodeScript | Out-File $tmpJs -Encoding UTF8
    $result = node $tmpJs 2>&1
    Remove-Item $tmpJs -ErrorAction SilentlyContinue

    if ($result -like "*DOCX_OK*") {
        Write-Host "  Word report saved: $DocxPath" -ForegroundColor Green
    } else {
        Write-Host "  Word generation failed  -  HTML fallback saved instead." -ForegroundColor Yellow
    }
}

Write-Host "`n  ============================================" -ForegroundColor Green
Write-Host "  Cleanup complete." -ForegroundColor Green
Write-Host "  Duration  : $ScanDuration minutes" -ForegroundColor White
Write-Host "  HIGH      : $CountHigh" -ForegroundColor Red
Write-Host "  MEDIUM    : $CountMedium" -ForegroundColor Yellow
Write-Host "  LOW       : $CountLow" -ForegroundColor White
Write-Host "  CLEAN     : $CountClean" -ForegroundColor Green
Write-Host "  ============================================`n" -ForegroundColor Green
pause
