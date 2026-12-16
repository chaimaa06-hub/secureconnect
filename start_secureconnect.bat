@echo off
setlocal
cd /d "%~dp0"
set "SECURECONNECT_ENV_FILE=.env.desktop"
powershell.exe -NoProfile -Command "if (-not (Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue)) { Start-Process -FilePath '.\.venv\Scripts\python.exe' -ArgumentList 'run_server.py','enterprise','--host','127.0.0.1' -WindowStyle Hidden -RedirectStandardOutput 'server-data\enterprise.out.log' -RedirectStandardError 'server-data\enterprise.err.log' }"
if errorlevel 1 exit /b 1
call start_client.bat %*
