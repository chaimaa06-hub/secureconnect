$ErrorActionPreference = 'Stop'
$scCloudflared = Join-Path (Split-Path $PSScriptRoot -Parent) 'build\cloudflare\cloudflared.exe'
if (-not (Test-Path -LiteralPath $scCloudflared -PathType Leaf)) {
    $scCloudflared = (Get-Command cloudflared.exe -ErrorAction Stop).Source
}
$scSecret = Read-Host 'Cloudflare tunnel token' -AsSecureString
if ($scSecret.Length -eq 0) { throw 'Enter the token from your Cloudflare tunnel dashboard.' }
$scPriorToken = [Environment]::GetEnvironmentVariable('TUNNEL_TOKEN', 'Process')
try {
    $env:TUNNEL_TOKEN = [System.Net.NetworkCredential]::new('', $scSecret).Password.Trim()
    & $scCloudflared tunnel --no-autoupdate --loglevel warn run
    if ($LASTEXITCODE -ne 0) { throw "Cloudflare Tunnel exited with code $LASTEXITCODE." }
} finally {
    [Environment]::SetEnvironmentVariable('TUNNEL_TOKEN', $scPriorToken, 'Process')
    $scSecret.Dispose()
}
