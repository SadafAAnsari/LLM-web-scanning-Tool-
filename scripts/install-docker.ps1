#Requires -Version 5.1
<#
.SYNOPSIS
    Install the Docker Desktop prerequisites (WSL2) and Docker Desktop itself.

.DESCRIPTION
    MUST be run from an elevated PowerShell window ("Run as administrator").
    A standard user cannot enable Windows features, install the WSL2 kernel or
    install Docker Desktop machine-wide.

    Steps performed:
      1. Verify administrator rights.
      2. Enable the "Windows Subsystem for Linux" and "Virtual Machine Platform"
         optional features.
      3. Install the WSL runtime without a Linux distribution, update it and
         set WSL 2 as the default version.
      4. Install Docker Desktop with winget.
      5. Tell you to reboot and how to verify afterwards.

    This script changes operating-system configuration. Read it before running.
    It does NOT modify the scanner project.

.PARAMETER SkipDockerDesktop
    Only enable WSL2 and the VM platform (useful if Docker Desktop is installed
    by another means).

.PARAMETER NoReboot
    Do not offer to reboot at the end.

.EXAMPLE
    # In an administrator PowerShell:
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\scripts\install-docker.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipDockerDesktop,
    [switch]$NoReboot
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# 1. Elevation check
# ---------------------------------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'This script must run as Administrator.' -ForegroundColor Red
    Write-Host 'Right-click PowerShell -> "Run as administrator", then re-run:' -ForegroundColor Yellow
    Write-Host "  cd `"$PSScriptRoot\..`"" -ForegroundColor Yellow
    Write-Host '  .\scripts\install-docker.ps1' -ForegroundColor Yellow
    exit 1
}

Write-Host 'Administrator rights confirmed.' -ForegroundColor Green

# ---------------------------------------------------------------------------
# 2. Windows features
# ---------------------------------------------------------------------------
$features = @('Microsoft-Windows-Subsystem-Linux', 'VirtualMachinePlatform')
foreach ($feature in $features) {
    $state = (Get-WindowsOptionalFeature -Online -FeatureName $feature -ErrorAction Stop).State
    if ($state -eq 'Enabled') {
        Write-Host "Feature already enabled: $feature" -ForegroundColor DarkGray
    }
    else {
        Write-Host "Enabling Windows feature: $feature ..." -ForegroundColor Cyan
        $result = Enable-WindowsOptionalFeature -Online -FeatureName $feature -All -NoRestart
        if ($result.RestartNeeded) {
            Write-Host "  A restart is required for $feature." -ForegroundColor Yellow
        }
    }
}

# ---------------------------------------------------------------------------
# 3. WSL kernel and default version
# ---------------------------------------------------------------------------
# The optional features alone are not enough on Windows 10/11: the WSL
# application package must exist as well. `--no-distribution` installs the
# runtime without adding a Linux distro, which is all Docker Desktop needs.
Write-Host 'Installing/updating the WSL runtime ...' -ForegroundColor Cyan
try {
    wsl.exe --install --no-distribution
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "wsl --install exited with code $LASTEXITCODE. A reboot may be required before it succeeds."
    }
    wsl.exe --update --web-download
    wsl.exe --set-default-version 2
}
catch {
    Write-Warning "wsl setup failed: $($_.Exception.Message). Reboot and re-run this script."
}

# ---------------------------------------------------------------------------
# 4. Docker Desktop
# ---------------------------------------------------------------------------
if (-not $SkipDockerDesktop) {
    $dockerDesktop = 'C:\Program Files\Docker\Docker\Docker Desktop.exe'
    if (Test-Path $dockerDesktop) {
        Write-Host 'Docker Desktop is already installed.' -ForegroundColor DarkGray
    }
    else {
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if (-not $winget) {
            Write-Warning 'winget not found. Install Docker Desktop manually from https://docs.docker.com/desktop/setup/install/windows-install/'
        }
        else {
            Write-Host 'Installing Docker Desktop (large download) ...' -ForegroundColor Cyan
            winget install --exact --id Docker.DockerDesktop `
                --accept-package-agreements --accept-source-agreements `
                --disable-interactivity
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "winget exited with code $LASTEXITCODE. Install Docker Desktop manually if needed."
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 5. Next steps
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host 'Prerequisites are configured.' -ForegroundColor Green
Write-Host 'A reboot is normally required before WSL2 and Docker Desktop work.' -ForegroundColor Yellow
Write-Host ''
Write-Host 'After rebooting:' -ForegroundColor Cyan
Write-Host '  1. .\scripts\start-docker.ps1     # starts Docker Desktop and waits for the engine'
Write-Host '  2. docker version'
Write-Host '  3. Stop the native lab services (Juice Shop/ZAP use ports 3000 and 8080).'
Write-Host '  4. .\scripts\start-lab.ps1'
Write-Host '  5. Open http://127.0.0.1:8080'
Write-Host ''

if (-not $NoReboot) {
    $answer = Read-Host 'Reboot now? Type YES to reboot'
    if ($answer -ceq 'YES') {
        Restart-Computer -Force
    }
    else {
        Write-Host 'Reboot skipped. Remember to reboot before using Docker.' -ForegroundColor Yellow
    }
}
