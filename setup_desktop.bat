@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3.13 -m venv .venv
    if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
if errorlevel 1 exit /b 1
if not exist "server-data\tls\ca.pem" (
    ".venv\Scripts\python.exe" run_server.py init
    if errorlevel 1 exit /b 1
)
echo Desktop setup complete. Configure .env for desktop SMTP and launch start_server.bat and start_client.bat.
