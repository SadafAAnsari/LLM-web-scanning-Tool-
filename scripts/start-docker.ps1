#Requires -Version 5.1
<#
.SYNOPSIS
    Start Docker Desktop and wait until the engine answers.

.DESCRIPTION
    Docker Desktop on Windows starts its engine asynchronously. `docker compose`
    fails immediately if it runs before the named pipe `\\.\pipe\docker_engine`
    exists, which is common on a fresh boot.

    This script:
      1. Locates the docker CLI (PATH or the default install directory).
      2. Returns immediately if the engine is already reachable.
      3. Otherwise launches "Docker Desktop.exe", waits for the engine and
         prints `docker version` and `docker compose version`.

    No administrator rights are required for the per-user Docker Desktop
    installation, but WSL2 itself must already be installed and enabled (see
    scripts/install-docker.ps1).

.PARAMETER TimeoutSeconds
    How long to wait for the engine. Defaults to 300 seconds (first start
    creates the WSL distro and can be slow).

.EXAMPLE
    .\scripts\start-docker.ps1
    .\scripts\start-docker.ps1 -TimeoutSeconds 600
#>
[CmdletBinding()]
param(
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'

$DockerDesktopExe = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
$DockerCli = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'

function Get-DockerCli {
    $command = Get-Command 'docker' -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    if (Test-Path $DockerCli) { return $DockerCli }
    return $null
}

function Test-Engine {
    param([Parameter(Mandatory)] [string]$Cli)
    # PowerShell 5.1 treats native stderr as a terminating error when
    # $ErrorActionPreference is 'Stop'. "docker info" writes to stderr while the
    # engine is still starting, so relax the preference around the probe.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Cli info --format '{{.ServerVersion}}' *> $null
        return ($LASTEXITCODE -eq 0)
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

$cli = Get-DockerCli
if (-not $cli) {
    Write-Host 'docker CLI not found. Install Docker Desktop or use -Mode native.' -ForegroundColor Red
    exit 1
}

Write-Host "docker CLI: $cli" -ForegroundColor DarkGray

if (Test-Engine -Cli $cli) {
    $server = (& $cli info --format '{{.ServerVersion}}' 2>$null | Out-String).Trim()
    Write-Host "Docker engine already running (server $server)." -ForegroundColor Green
}
else {
    if (-not (Test-Path $DockerDesktopExe)) {
        Write-Host "Docker Desktop is not installed at '$DockerDesktopExe'." -ForegroundColor Red
        Write-Host 'Run scripts\install-docker.ps1 from an elevated shell first.' -ForegroundColor Yellow
        exit 1
    }

    $running = Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue
    if ($running) {
        Write-Host 'Docker Desktop is already running; waiting for the engine ...' -ForegroundColor Cyan
    }
    else {
        Write-Host 'Starting Docker Desktop ...' -ForegroundColor Cyan
        Start-Process -FilePath $DockerDesktopExe | Out-Null
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 5
        if (Test-Engine -Cli $cli) { $ready = $true; break }
        Write-Host '.' -NoNewline -ForegroundColor DarkGray
    }
    Write-Host ''

    if (-not $ready) {
        Write-Host "The Docker engine did not start within $TimeoutSeconds seconds." -ForegroundColor Red
        Write-Host 'Check Docker Desktop -> Troubleshoot. WSL2 must be active (reboot after enabling it).' -ForegroundColor Yellow
        Write-Host 'Diagnose with: wsl --status ; wsl --version ; docker info' -ForegroundColor Yellow
        exit 1
    }
    Write-Host 'Docker engine is running.' -ForegroundColor Green
}

Write-Host '--- docker version ---' -ForegroundColor Cyan
& $cli version
Write-Host '--- docker compose version ---' -ForegroundColor Cyan
& $cli compose version
exit 0
