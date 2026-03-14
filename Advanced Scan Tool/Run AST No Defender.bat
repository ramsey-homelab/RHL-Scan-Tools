@echo off
:: ================================================
:: Advanced Scan Tool (No Defender) - Launcher
:: Ramsey Homelab Tools
:: Right-click this file and select Run as Administrator
:: ================================================

echo.
echo  Ramsey Homelab Tools - Advanced Scan Tool (No Defender)
echo  Checking for administrator privileges...
echo.

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo  [!] This tool must be run as Administrator.
    echo.
    echo  Right-click this file and select "Run as administrator"
    echo.
    pause
    exit /b 1
)

echo  Admin check passed. Launching scanner...
echo.

powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0AST_No_Defender.ps1"

if %errorLevel% neq 0 (
    echo.
    echo  [!] PowerShell exited with an error. See above for details.
    echo.
    pause
)
