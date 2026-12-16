@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3.13 -m venv .venv
    if errorlevel 1 exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements-web.txt
if errorlevel 1 exit /b 1
where node.exe >NUL 2>&1
if errorlevel 1 if exist "%~dp0build\node-official\node-v22.20.0-win-x64\node.exe" set "PATH=%~dp0build\node-official\node-v22.20.0-win-x64;%PATH%"
where npm.cmd >NUL 2>&1
if errorlevel 1 (
    echo Install Node.js 22 LTS from nodejs.org and open a new terminal.
    exit /b 1
)
pushd web
call npm ci --no-audit --no-fund
if errorlevel 1 (popd & exit /b 1)
call npm run build
if errorlevel 1 (popd & exit /b 1)
popd
if not exist .env copy .env.example .env >NUL
".venv\Scripts\python.exe" run_web.py --init-db
if errorlevel 1 exit /b 1
echo Setup complete. Configure SMTP in .env and open start_web.bat.
