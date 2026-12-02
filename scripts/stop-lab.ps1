#Requires -Version 5.1
<#
.SYNOPSIS
    Stop the Docker Compose lab.

.DESCRIPTION
    Stops and removes the four lab containers and the private network. The
    SQLite database and generated reports live in ./data and ./reports on the
    host, so they survive a normal stop.

.PARAMETER Volumes
    Also delete named volumes. The lab does not use named volumes for data, so
    this mainly clears leftover Compose state. It never deletes ./data or
    ./reports unless -PurgeData is also given.

.PARAMETER PurgeData
    Delete ./data/scanner.db and all files in ./reports after stopping.
    Destructive: the scan history cannot be recovered. Prompts for confirmation.

.EXAMPLE
    .\scripts\stop-lab.ps1
    .\scripts\stop-lab.ps1 -PurgeData
#>
[CmdletBinding()]
param(
    [switch]$Volumes,
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ComposeFile = Join-Path $ProjectRoot 'compose.yaml'

$docker = Get-Command 'docker' -ErrorAction SilentlyContinue
if (-not $docker) {
    throw 'docker was not found on PATH. Nothing to stop.'
}

Push-Location $ProjectRoot
try {
    $composeArgs = @('compose', '-f', $ComposeFile, 'down')
    if ($Volumes) { $composeArgs += '-v' }

    # PowerShell 5.1 raises a terminating error for native stderr while
    # $ErrorActionPreference is 'Stop'; Docker prints "Container ... Stopped"
    # there, so capture it and trust only the exit code.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker @composeArgs 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) { Write-Host $_.Exception.Message }
            else { Write-Host $_ }
        }
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previous }

    if ($code -ne 0) { throw "docker compose down failed with exit code $code." }
}
finally { Pop-Location }

if ($PurgeData) {
    $answer = Read-Host 'Delete the scan database and every generated report? Type YES to continue'
    if ($answer -ceq 'YES') {
        $db = Join-Path $ProjectRoot 'data\scanner.db'
        if (Test-Path $db) { Remove-Item $db -Force; Write-Host "Deleted $db" -ForegroundColor Yellow }
        $reports = Join-Path $ProjectRoot 'reports'
        if (Test-Path $reports) {
            Get-ChildItem -Path $reports -File -Recurse | Remove-Item -Force
            Write-Host "Emptied $reports" -ForegroundColor Yellow
        }
    }
    else {
        Write-Host 'Data was kept.' -ForegroundColor DarkGray
    }
}

Write-Host 'Lab stopped.' -ForegroundColor Green
