@echo off
cd /d "%~dp0"
set "SECURECONNECT_ENV_FILE=.env.desktop"
".venv\Scripts\python.exe" run_server.py enterprise --host 127.0.0.1 %*
