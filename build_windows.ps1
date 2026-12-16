param([string]$Python = ".\.venv\Scripts\python.exe")

$ErrorActionPreference = "Stop"
if ($env:OS -ne "Windows_NT") { throw "Run this script on Windows to build Windows executables." }

Push-Location $PSScriptRoot
try {
    & $Python -m PyInstaller --noconfirm --noupx --windowed --onedir --name SecureConnectEnterprise `
        --specpath build\spec --workpath build\client run_client.py
    if ($LASTEXITCODE -ne 0) { throw "SecureConnect client build failed." }

    & $Python -m PyInstaller --noconfirm --noupx --console --onefile --name SecureConnectEnterpriseServer `
        --specpath build\spec --workpath build\server run_server.py
    if ($LASTEXITCODE -ne 0) { throw "SecureConnect relay build failed." }

    Write-Output "Client: dist\SecureConnectEnterprise\SecureConnectEnterprise.exe (distribute the whole folder)"
    Write-Output "Relay:  dist\SecureConnectEnterpriseServer.exe"
} finally {
    Pop-Location
}
