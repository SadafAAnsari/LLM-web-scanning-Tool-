#Requires -Version 5.1
<#
.SYNOPSIS
    Start the FastAPI backend on http://127.0.0.1:8000.

.DESCRIPTION
    Creates nothing and installs nothing: it only activates the existing
    virtual environment and launches uvicorn. Run setup.ps1 first if the
    environment is missing.

    The backend reads the project `.env` file if present. Without one it uses
    safe development defaults from backend/app/config.py.

.PARAMETER Reload
    Enable uvicorn's auto-reload. Only useful while editing backend code.

.PARAMETER Port
    TCP port to bind. Defaults to 8000 and is always bound to 127.0.0.1.

.EXAMPLE
    .\scripts\start-backend.ps1
    .\scripts\start-backend.ps1 -Reload
#>
[CmdletBinding()]
param(
    [int]$Port = 8000,
    [switch]$Reload
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$BackendDir = Join-Path $ProjectRoot 'backend'
$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'

if (-not (Test-Path $Python)) {
    throw "Virtual environment not found at $Python. Run .\scripts\setup.ps1 first."
}

if (-not (Test-Path (Join-Path $BackendDir 'app\main.py'))) {
    throw "Backend source not found under $BackendDir."
}

Push-Location $BackendDir
try {
    Write-Host "Starting FastAPI on http://127.0.0.1:$Port" -ForegroundColor Cyan
    Write-Host "API docs: http://127.0.0.1:$Port/docs" -ForegroundColor DarkGray
    Write-Host "Health:   http://127.0.0.1:$Port/api/health" -ForegroundColor DarkGray
    Write-Host "Press Ctrl+C to stop." -ForegroundColor DarkGray

    $arguments = @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', "$Port")
    if ($Reload) { $arguments += '--reload' }
    & $Python @arguments
}
finally {
    Pop-Location
}
