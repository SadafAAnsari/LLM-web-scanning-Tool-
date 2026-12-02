#Requires -Version 5.1
<#
.SYNOPSIS
    One-time local setup: Python virtual environment, backend dependencies,
    and (optionally) frontend npm packages.

.DESCRIPTION
    This script only installs Python and Node packages into the project. It
    does not install Python, Node.js, Docker, ZAP or Ollama; those are manual
    prerequisites described in README.md.

    It is safe to re-run: existing directories are reused and pip/npm simply
    resolve the current requirements.

.PARAMETER SkipFrontend
    Do not run `npm ci` for the React frontend.

.PARAMETER SkipBackend
    Do not create the virtual environment or install Python packages.

.EXAMPLE
    .\scripts\setup.ps1
    .\scripts\setup.ps1 -SkipFrontend
#>
[CmdletBinding()]
param(
    [switch]$SkipFrontend,
    [switch]$SkipBackend
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $ProjectRoot '.venv'
$Python = Join-Path $VenvDir 'Scripts\python.exe'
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

# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------
if (-not $SkipBackend) {
    if (-not (Test-Path $Python)) {
        Write-Host 'Creating virtual environment in .venv ...' -ForegroundColor Cyan
        $systemPython = Get-Command 'python' -ErrorAction SilentlyContinue
        if (-not $systemPython) {
            throw 'Python 3.11+ was not found on PATH. Install Python and re-run this script.'
        }
        & $systemPython.Source -m venv $VenvDir
        if ($LASTEXITCODE -ne 0) { throw 'python -m venv failed.' }
    }
    else {
        Write-Host 'Reusing existing .venv' -ForegroundColor DarkGray
    }

    Write-Host 'Installing backend requirements ...' -ForegroundColor Cyan
    & $Python -m pip install --upgrade pip | Out-Null
    & $Python -m pip install -r (Join-Path $ProjectRoot 'backend\requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'pip install failed.' }

    Write-Host 'Verifying backend imports ...' -ForegroundColor Cyan
    Push-Location (Join-Path $ProjectRoot 'backend')
    try {
        & $Python -c "import app.main; print('backend import OK', app.main.APP_VERSION)"
        if ($LASTEXITCODE -ne 0) { throw 'Backend import check failed.' }
    }
    finally { Pop-Location }
}

# ---------------------------------------------------------------------------
# Frontend
# ---------------------------------------------------------------------------
if (-not $SkipFrontend) {
    $nodeDir = Resolve-NodeDirectory
    if (-not $nodeDir) {
        Write-Warning 'Node.js (npm.cmd) was not found. Skipping frontend install. See README.md section 4.'
    }
    else {
        Write-Host "Using Node.js from $nodeDir" -ForegroundColor DarkGray
        $env:PATH = "$nodeDir;$env:PATH"
        Push-Location $FrontendDir
        try {
            if (Test-Path (Join-Path $FrontendDir 'package-lock.json')) {
                & cmd /c 'npm.cmd ci --no-audit --no-fund'
            }
            else {
                & cmd /c 'npm.cmd install --no-audit --no-fund'
            }
            if ($LASTEXITCODE -ne 0) { throw 'npm install failed.' }
        }
        finally { Pop-Location }
    }
}

Write-Host ''
Write-Host 'Setup complete.' -ForegroundColor Green
Write-Host 'Next: .\scripts\start-backend.ps1' -ForegroundColor Green
Write-Host '      .\scripts\start-frontend.ps1' -ForegroundColor Green
