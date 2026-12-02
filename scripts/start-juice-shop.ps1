#Requires -Version 5.1
<#
.SYNOPSIS
    Start the bundled OWASP Juice Shop on loopback for native lab mode.

.DESCRIPTION
    Juice Shop is the only permitted scan target. This script starts the local
    release build (`node build/app.js`) on http://127.0.0.1:3000 and waits until
    the storefront answers.

    The release bundle ships a compiled backend and a pre-built Angular
    frontend, so no `npm install` or build step is required.

.PARAMETER Port
    TCP port. Defaults to 3000 and must match the target URL used by the
    backend (http://127.0.0.1:3000 in native mode).

.PARAMETER TimeoutSeconds
    How long to wait for the storefront. Defaults to 120 seconds.

.PARAMETER NoWait
    Start Juice Shop and return immediately.

.EXAMPLE
    .\scripts\start-juice-shop.ps1
#>
[CmdletBinding()]
param(
    [int]$Port = 3000,
    [int]$TimeoutSeconds = 120,
    [switch]$NoWait
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $ProjectRoot '.runtime'
$LogFile = Join-Path $RuntimeDir 'juice-shop.log'
$PidFile = Join-Path $RuntimeDir 'juice-shop.pid'

function Resolve-JuiceShop {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'tools\juice-shop-20.3.0'),
        (Join-Path $ProjectRoot 'vendor\juice-shop'),
        'C:\juice-shop'
    )
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'build\app.js')) { return $candidate }
    }
    throw 'Juice Shop was not found. Install the release bundle (see docs/INSTALLATION.md).'
}

function Resolve-Node {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'tools\node-v26.13.0-win-x64\node.exe'),
        (Join-Path $env:LOCALAPPDATA 'tools\node\node.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    $node = Get-Command 'node' -ErrorAction SilentlyContinue
    if ($node) { return $node.Source }
    throw 'Node.js was not found. Install Node.js 22+ (see docs/INSTALLATION.md).'
}

function Test-Storefront {
    try {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/" -UseBasicParsing -TimeoutSec 5
        if ($response.StatusCode -eq 200 -and $response.Content -match 'Juice Shop') { return $true }
    }
    catch { }
    return $false
}

$juiceShop = Resolve-JuiceShop
$nodeExe = Resolve-Node
New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

if (Test-Storefront) {
    Write-Host "Juice Shop is already running on http://127.0.0.1:$Port." -ForegroundColor Green
    exit 0
}

Write-Host "Juice Shop: $juiceShop" -ForegroundColor DarkGray
Write-Host "Node      : $nodeExe" -ForegroundColor DarkGray

# Juice Shop reads PORT from the environment; config/default.yml ships 3000.
$env:PORT = "$Port"
Write-Host "Starting Juice Shop on 127.0.0.1:$Port ..." -ForegroundColor Cyan
$process = Start-Process -FilePath $nodeExe -ArgumentList 'build/app.js' `
    -WorkingDirectory $juiceShop -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $LogFile -RedirectStandardError (Join-Path $RuntimeDir 'juice-shop.err.log')

Set-Content -Path $PidFile -Value $process.Id -Encoding ASCII
Write-Host "PID $($process.Id); log: $LogFile" -ForegroundColor DarkGray

if ($NoWait) {
    Write-Host 'Returning without waiting (-NoWait).' -ForegroundColor Yellow
    exit 0
}

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    if (Test-Storefront) {
        Write-Host "Juice Shop is ready at http://127.0.0.1:$Port" -ForegroundColor Green
        exit 0
    }
    Start-Sleep -Seconds 2
}

Write-Warning "Juice Shop did not answer within $TimeoutSeconds seconds. Check $LogFile."
exit 1
