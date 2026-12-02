#Requires -Version 5.1
<#
.SYNOPSIS
    Start the React/Vite frontend in development or preview mode.

.DESCRIPTION
    Development mode (`-Mode dev`, default) runs Vite on http://127.0.0.1:5173
    and proxies /api to the backend at http://127.0.0.1:8000.

    Preview mode (`-Mode preview`) builds the production bundle and serves it
    on http://127.0.0.1:4173. Use it to check the real production output
    without Docker.

    Node.js is not installed system-wide in every environment, so this script
    tries the project's known per-user location first and then PATH.

.PARAMETER Mode
    dev (Vite dev server) or preview (build + vite preview).

.EXAMPLE
    .\scripts\start-frontend.ps1
    .\scripts\start-frontend.ps1 -Mode preview
#>
[CmdletBinding()]
param(
    [ValidateSet('dev', 'preview')]
    [string]$Mode = 'dev'
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$FrontendDir = Join-Path $ProjectRoot 'frontend'

function Resolve-NodeDirectory {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'tools\node-v26.13.0-win-x64'),
        (Join-Path $env:ProgramFiles 'nodejs')
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path (Join-Path $candidate 'npm.cmd'))) { return $candidate }
    }
    $npm = Get-Command 'npm.cmd' -ErrorAction SilentlyContinue
    if ($npm) { return (Split-Path -Parent $npm.Source) }
    return $null
}

$nodeDir = Resolve-NodeDirectory
if (-not $nodeDir) {
    throw 'Node.js (npm.cmd) was not found. See README.md section 4 for installation.'
}
$env:PATH = "$nodeDir;$env:PATH"

if (-not (Test-Path (Join-Path $FrontendDir 'node_modules'))) {
    throw 'frontend/node_modules is missing. Run .\scripts\setup.ps1 first.'
}

Push-Location $FrontendDir
try {
    if ($Mode -eq 'preview') {
        Write-Host 'Building the production bundle ...' -ForegroundColor Cyan
        # cmd /c keeps npm's stderr warnings (chunk size) from aborting the
        # script under PowerShell 5.1 and lets us check the real exit code.
        & cmd /c 'npm.cmd run build'
        if ($LASTEXITCODE -ne 0) { throw "Frontend build failed with exit code $LASTEXITCODE." }
        Write-Host 'Serving production build on http://127.0.0.1:4173' -ForegroundColor Cyan
        & cmd /c 'npm.cmd run preview -- --host 127.0.0.1 --port 4173'
    }
    else {
        Write-Host 'Starting Vite dev server on http://127.0.0.1:5173' -ForegroundColor Cyan
        Write-Host 'API requests are proxied to http://127.0.0.1:8000' -ForegroundColor DarkGray
        & cmd /c 'npm.cmd run dev -- --host 127.0.0.1 --port 5173'
    }
}
finally {
    Pop-Location
}
