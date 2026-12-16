@echo off
cd /d "%~dp0"
if not defined PLAYWRIGHT_NODEJS_PATH if exist "%~dp0build\node-official\node-v22.20.0-win-x64\node.exe" set "PLAYWRIGHT_NODEJS_PATH=%~dp0build\node-official\node-v22.20.0-win-x64\node.exe"
".venv\Scripts\python.exe" -m pytest -q %*
