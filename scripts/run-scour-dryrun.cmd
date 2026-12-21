@echo off
setlocal
title Scour - Read-Only Windows Dry-Run Diagnostic
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scour-dryrun.ps1" %*
echo.
pause
