#Requires -Version 5.1
<#
.SYNOPSIS
    Start the scanning lab and wait until it is reachable.

.DESCRIPTION
    Two supported topologies:

    docker (default)
        Runs the full stack with Docker Compose: Juice Shop, OWASP ZAP, the
        FastAPI backend and the nginx-served React UI. Only
        127.0.0.1:3000 (Juice Shop), 127.0.0.1:8000 (API) and
        127.0.0.1:8080 (UI) are published; ZAP stays on the private network.

    native
        Assumes you already started Juice Shop on http://127.0.0.1:3000 and
        OWASP ZAP on http://127.0.0.1:8080 yourself (see README.md), then
        starts only the FastAPI backend as a foreground process.

    A `.env` file is created from `.env.example` with a random ZAP_API_KEY the
    first time you run the docker mode. It is git-ignored.

.PARAMETER Mode
    docker (full Compose stack) or native (backend only, foreground).

.PARAMETER NoBuild
    Skip `docker compose build` and reuse existing images.

.PARAMETER TimeoutSeconds
    How long to wait for Juice Shop to answer. Defaults to 240 seconds.

.EXAMPLE
    .\scripts\start-lab.ps1
    .\scripts\start-lab.ps1 -Mode native
#>
[CmdletBinding()]
param(
    [ValidateSet('docker', 'native')]
    [string]$Mode = 'docker',
    [switch]$NoBuild,
    [int]$TimeoutSeconds = 240
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ComposeFile = Join-Path $ProjectRoot 'compose.yaml'
$EnvFile = Join-Path $ProjectRoot '.env'
$EnvExample = Join-Path $ProjectRoot '.env.example'

function Assert-Docker {
    $docker = Get-Command 'docker' -ErrorAction SilentlyContinue
    if (-not $docker) {
        # A fresh Docker Desktop install updates the machine PATH, but the
        # current shell keeps the old value.
        $fallback = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
        if (Test-Path $fallback) {
            $env:Path = "$(Split-Path -Parent $fallback);$env:Path"
            $docker = Get-Command 'docker' -ErrorAction SilentlyContinue
        }
    }
    if (-not $docker) {
        throw 'docker was not found on PATH. Install Docker Desktop (see README.md section 5) or use -Mode native.'
    }

    & docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'The Docker engine is not running; starting Docker Desktop ...' -ForegroundColor Yellow
        & (Join-Path $PSScriptRoot 'start-docker.ps1')
        if ($LASTEXITCODE -ne 0) {
            throw 'The Docker engine is not running. Start Docker Desktop, wait for "Engine running", and retry.'
        }
    }
}

function Initialize-EnvFile {
    if (Test-Path $EnvFile) {
        Write-Host 'Using existing .env' -ForegroundColor DarkGray
        return
    }
    if (-not (Test-Path $EnvExample)) {
        throw '.env.example is missing; cannot create .env automatically.'
    }
    $bytes = New-Object 'byte[]' 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $key = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $content = Get-Content -Raw -Path $EnvExample
    $content = $content -replace '(?m)^ZAP_API_KEY=.*$', "ZAP_API_KEY=$key"
    Set-Content -Path $EnvFile -Value $content -Encoding UTF8 -NoNewline
    Write-Host 'Created .env with a freshly generated ZAP_API_KEY (git-ignored).' -ForegroundColor Yellow
}

function Wait-Http {
    param(
        [Parameter(Mandatory)] [string]$Url,
        [Parameter(Mandatory)] [string]$Label,
        [int]$Timeout = 240
    )
    $deadline = (Get-Date).AddSeconds($Timeout)
    Write-Host "Waiting for $Label at $Url ..." -ForegroundColor Cyan
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) {
                Write-Host "  $Label is up (HTTP $($response.StatusCode))." -ForegroundColor Green
                return $true
            }
        }
        catch {
            Start-Sleep -Seconds 3
        }
    }
    Write-Warning "$Label did not respond within $Timeout seconds. Check container logs: docker compose logs --tail 100"
    return $false
}

if ($Mode -eq 'docker') {
    Assert-Docker
    Initialize-EnvFile

    Push-Location $ProjectRoot
    try {
        if (-not $NoBuild) {
            Write-Host 'Building images (first run downloads Juice Shop, ZAP and base images) ...' -ForegroundColor Cyan
            & docker compose -f $ComposeFile build
            if ($LASTEXITCODE -ne 0) { throw 'docker compose build failed.' }
        }

        Write-Host 'Starting containers ...' -ForegroundColor Cyan
        & docker compose -f $ComposeFile up -d
        if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed.' }
    }
    finally { Pop-Location }

    $null = Wait-Http -Url 'http://127.0.0.1:3000/' -Label 'OWASP Juice Shop' -Timeout $TimeoutSeconds
    $null = Wait-Http -Url 'http://127.0.0.1:8000/api/health' -Label 'FastAPI backend' -Timeout 180
    $null = Wait-Http -Url 'http://127.0.0.1:8080/healthz' -Label 'React UI' -Timeout 120

    Write-Host ''
    Write-Host 'Lab is running:' -ForegroundColor Green
    Write-Host '  UI          http://127.0.0.1:8080' -ForegroundColor Green
    Write-Host '  API docs    http://127.0.0.1:8000/docs' -ForegroundColor Green
    Write-Host '  Juice Shop  http://127.0.0.1:3000' -ForegroundColor Green
    Write-Host ''
    Write-Host 'ZAP is reachable only from the backend container; it has no host port.' -ForegroundColor DarkGray
    Write-Host 'Stop with .\scripts\stop-lab.ps1' -ForegroundColor DarkGray
}
else {
    Write-Host 'Native mode: checking the two external services ...' -ForegroundColor Cyan
    $juice = $false
    $zap = $false
    try { $juice = (Invoke-WebRequest -Uri 'http://127.0.0.1:3000/' -UseBasicParsing -TimeoutSec 5).StatusCode -lt 500 } catch { }
    try { $zap = (Invoke-WebRequest -Uri 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 5).StatusCode -lt 500 } catch { }

    if (-not $juice) {
        Write-Warning 'Juice Shop is not answering on http://127.0.0.1:3000. Start it first (README.md section 5.2).'
    }
    if (-not $zap) {
        Write-Warning 'OWASP ZAP is not answering on http://127.0.0.1:8080. Start it first (README.md section 5.3).'
    }
    if (-not $juice -or -not $zap) {
        Write-Host 'Continuing anyway: the backend will start and report both services as unavailable.' -ForegroundColor Yellow
    }

    # Environment variables win over .env in pydantic-settings, so this forces
    # URL resolution to the native loopback addresses even if .env was created
    # for the Docker topology.
    $env:LAB_NETWORK_MODE = 'native'

    Write-Host 'Starting the backend in the foreground (Ctrl+C stops it) ...' -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'start-backend.ps1')
}
