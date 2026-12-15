@echo off
title Zvan Programming Language Beta 1.0 — Windows Setup
echo Starting Zvan Beta 1.0 Installer...
powershell.exe -ExecutionPolicy Bypass -File "%~dp0install_zvan.ps1" %*
pause
