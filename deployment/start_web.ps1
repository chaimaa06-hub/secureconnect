param([switch]$Restart, [string]$PublicUrl, [string]$LanAddress)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path '.\.venv\Scripts\python.exe') -or -not (Test-Path '.\web\dist\index.html')) {
    throw 'Run setup.bat first to prepare Python and the web build.'
}
$scUrl = 'http://localhost:3000'
$scArgs = @('run_web.py')
if ($PublicUrl -and $LanAddress) { throw 'Choose LAN or Cloudflare for this session.' }
if (-not $LanAddress) { $scArgs += '--allow-local-browser' }
if ($LanAddress) {
    if ($LanAddress -notmatch '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)(\d{1,3}\.)*\d{1,3}$') {
        throw 'Enter the classroom Wi-Fi private IPv4 address.'
    }
    $scAddress = [System.Net.IPAddress]::Parse($LanAddress)
    if ($scAddress.ToString() -ne $LanAddress) { throw 'Enter the full classroom IPv4 address.' }
    $scTls = "server-data\web-classroom-$LanAddress"
    if (-not (Test-Path -LiteralPath "$scTls\ca.pem")) {
        & .\.venv\Scripts\python.exe run_server.py init --host $LanAddress --tls-dir $scTls
        if ($LASTEXITCODE -ne 0) { throw 'The classroom certificate could not be created.' }
    }
    $scPublicCA = "build\SecureConnect-Classroom-$LanAddress.pem"
    New-Item -ItemType Directory -Force 'build' | Out-Null
    Copy-Item -LiteralPath "$scTls\ca.pem" -Destination $scPublicCA
    $scArgs += @('--lan-ip', $LanAddress, '--cert', "$scTls\server.pem", '--key', "$scTls\server-key.pem")
    $Restart = $true
}
if ($PublicUrl) {
    if ($PublicUrl -notmatch '^https://[a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)+$') {
        throw 'Use a public HTTPS hostname such as https://chat.example.com.'
    }
    $env:PUBLIC_BASE_URL = $PublicUrl
    $env:SECURECONNECT_WEB_MODE = 'public'
    $env:SC_WEB_DOMAIN = ''
    $Restart = $true
}
if ($Restart) {
    $scListening = netstat.exe -ano -p tcp | Select-String '127\.0\.0\.1:3000\s+\S+\s+LISTENING\s+(\d+)\s*$' | Select-Object -First 1
    if ($scListening) {
        $scProcessId = [int]$scListening.Matches[0].Groups[1].Value
        $scRelay = Get-CimInstance Win32_Process -Filter "ProcessId=$scProcessId"
        if ($scRelay.CommandLine -notmatch '(?i)(?:^|\s|"|\\)run_web\.py(?:$|\s|")') {
            throw 'Port 3000 is occupied by another application. SecureConnect did not stop it.'
        }
        Stop-Process -Id $scProcessId
        Wait-Process -Id $scProcessId -Timeout 5 -ErrorAction SilentlyContinue
    }
}
function Get-SecureConnectHealth {
    $scResponse = & curl.exe --silent --noproxy '*' --fail --max-time 2 'http://127.0.0.1:3000/api/health'
    if ($LASTEXITCODE -eq 0 -and $scResponse) { return $scResponse | ConvertFrom-Json }
    return $null
}
if (-not (Get-SecureConnectHealth).web) {
    New-Item -ItemType Directory -Force 'server-data' | Out-Null
    $scProcess = Start-Process '.\.venv\Scripts\python.exe' -ArgumentList $scArgs -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput 'server-data\web.out.log' -RedirectStandardError 'server-data\web.err.log'
    $scUntil = [DateTime]::UtcNow.AddSeconds(20)
    do {
        if ($scProcess.HasExited) { throw 'The web process exited. See server-data\web.err.log.' }
        if ((Get-SecureConnectHealth).web) { break }
        Start-Sleep -Milliseconds 300
    } until ([DateTime]::UtcNow -ge $scUntil)
}
if (-not (Get-SecureConnectHealth).web) { throw 'The workspace did not start. See server-data\web.err.log.' }
if ($LanAddress) {
    $scLanHealth = @'
import ssl
import sys
import urllib.request
context = ssl.create_default_context(cafile=sys.argv[1])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
with opener.open(sys.argv[2], timeout=5) as response:
    print(response.read().decode())
'@ | & .\.venv\Scripts\python.exe - $scPublicCA "https://${LanAddress}:3443/api/health"
    if ($LASTEXITCODE -ne 0 -or -not ($scLanHealth | ConvertFrom-Json).web) {
        throw 'Classroom HTTPS is unavailable. See server-data\web.err.log.'
    }
    Write-Host "Classroom link: https://${LanAddress}:3443"
    Write-Host "Public certificate: $scPublicCA"
}
Start-Process $scUrl
