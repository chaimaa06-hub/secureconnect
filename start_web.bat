@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -File "%~dp0deployment\start_web.ps1" %*
if errorlevel 1 pause
