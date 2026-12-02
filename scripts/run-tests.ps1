#Requires -Version 5.1
<#
.SYNOPSIS
    Run the automated test suites.

.DESCRIPTION
    Runs the backend pytest suite (123 tests) and optionally the frontend
    TypeScript type-check plus production build.

    Exit code is 0 only when every selected suite passes, so it is suitable for
    CI or for a final verification step in a report.

.PARAMETER Frontend
    Also run `npm run build` (tsc --noEmit && vite build).

.PARAMETER Detailed
    Pass -v to pytest to list every test name.

.EXAMPLE
    .\scripts\run-tests.ps1
    .\scripts\run-tests.ps1 -Frontend -Detailed
#>
[CmdletBinding()]
param(
    [switch]$Frontend,
    [switch]$Detailed
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $ProjectRoot 'backend'
$FrontendDir = Join-Path $ProjectRoot 'frontend'
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'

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

if (-not (Test-Path $Python)) {
    throw "Virtual environment not found at $Python. Run .\scripts\setup.ps1 first."
}

$failures = @()

# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------
Write-Host '=== Backend tests (pytest) ===' -ForegroundColor Cyan
Push-Location $BackendDir
try {
    $pytestArgs = @('-m', 'pytest', '-q')
    if ($Detailed) { $pytestArgs = @('-m', 'pytest', '-v') }
    & $Python @pytestArgs
    if ($LASTEXITCODE -ne 0) { $failures += "pytest (exit $LASTEXITCODE)" }
}
finally { Pop-Location }

# ---------------------------------------------------------------------------
# Frontend
# ---------------------------------------------------------------------------
if ($Frontend) {
    Write-Host ''
    Write-Host '=== Frontend type-check and build ===' -ForegroundColor Cyan
    $nodeDir = Resolve-NodeDirectory
    if (-not $nodeDir) {
        $failures += 'npm.cmd not found'
    }
    else {
        $env:PATH = "$nodeDir;$env:PATH"
        Push-Location $FrontendDir
        try {
            & cmd /c 'npm.cmd run build'
            if ($LASTEXITCODE -ne 0) { $failures += "npm run build (exit $LASTEXITCODE)" }
        }
        finally { Pop-Location }
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ''
if ($failures.Count -gt 0) {
    Write-Host 'FAILED:' -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}

Write-Host 'All selected test suites passed.' -ForegroundColor Green
exit 0
