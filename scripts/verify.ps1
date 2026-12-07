#Requires -Version 5.1
<#
.SYNOPSIS
    Run every local verification step in one command.

.DESCRIPTION
    Runs the backend tests, the frontend type-check and production build, and
    validates the Compose files when Docker is available. The exit code is 0
    only when every selected check passes, so it can gate a release or a demo.

.PARAMETER SkipFrontend
    Skip the frontend type-check and build.

.PARAMETER SkipCompose
    Skip `docker compose config` validation.

.EXAMPLE
    .\scripts\verify.ps1
    .\scripts\verify.ps1 -SkipCompose
#>
[CmdletBinding()]
param(
    [switch]$SkipFrontend,
    [switch]$SkipCompose
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$failures = @()

function Write-Step {
    param([string]$Message)
    Write-Host ''
    Write-Host "=== $Message ===" -ForegroundColor Cyan
}

# ---------------------------------------------------------------------------
# Backend and (optionally) frontend
# ---------------------------------------------------------------------------
$runTests = Join-Path $PSScriptRoot 'run-tests.ps1'
$testArgs = @()
if (-not $SkipFrontend) { $testArgs += '-Frontend' }

Write-Step 'Tests'
try {
    & $runTests @testArgs
    if ($LASTEXITCODE -ne 0) { $failures += "tests (exit $LASTEXITCODE)" }
}
catch {
    $failures += "tests: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# Compose validation
# ---------------------------------------------------------------------------
if (-not $SkipCompose) {
    Write-Step 'Compose validation'
    $docker = Get-Command 'docker' -ErrorAction SilentlyContinue
    if (-not $docker) {
        Write-Host 'Docker is not installed; skipping Compose validation.' -ForegroundColor Yellow
    }
    else {
        $env:ZAP_API_KEY = 'verify-placeholder-key'
        Push-Location $ProjectRoot
        try {
            & docker compose -f compose.yaml config --quiet
            if ($LASTEXITCODE -ne 0) { $failures += "compose.yaml (exit $LASTEXITCODE)" }
            if (Test-Path (Join-Path $ProjectRoot 'compose.ghcr.yaml')) {
                & docker compose -f compose.yaml -f compose.ghcr.yaml config --quiet
                if ($LASTEXITCODE -ne 0) { $failures += "compose.ghcr.yaml (exit $LASTEXITCODE)" }
            }
        }
        finally {
            Pop-Location
        }
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ''
if ($failures.Count -gt 0) {
    Write-Host 'VERIFICATION FAILED:' -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}

Write-Host 'All verification steps passed.' -ForegroundColor Green
exit 0
