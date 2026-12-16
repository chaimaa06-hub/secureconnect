@echo off
cd /d "%~dp0"
start "SecureConnect Enterprise" ".venv\Scripts\pythonw.exe" run_client.py %*
