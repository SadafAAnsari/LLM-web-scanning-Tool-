#Requires -Version 5.1
<#
.SYNOPSIS
    Stop the services of the native (non-Docker) lab.

.DESCRIPTION
    Stops only the processes that belong to this project, identified by their
    command line and by the pid files under `.runtime\`:

      * the FastAPI backend  (.venv python running `app.main:app`)
      * OWASP ZAP            (java or zap launcher using `.runtime\zap`)
      * OWASP Juice Shop     (node running `build\app.js`)

    Ollama is left running on purpose: it is a shared system service and is
    useful outside this project.

    Use this before `scripts\start-lab.ps1` (Docker mode), because the
    container publishes ports 3000 and 8080, which the native services hold.

.PARAMETER WhatIf
    Only list what would be stopped.

.EXAMPLE
    .\scripts\stop-native.ps1
    .\scripts\stop-native.ps1 -WhatIf
#>
[CmdletBinding()]
param(
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$RuntimeDir = Join-Path $ProjectRoot '.runtime'
$ProjectNeedle = [regex]::Escape($ProjectRoot)

function Get-CommandLine {
    param([int]$ProcessId)
    $info = Get-CimInstance Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction SilentlyContinue
    if ($info) { return $info.CommandLine }
    return $null
}

$found = New-Object System.Collections.ArrayList

function Add-Target {
    param(
        [Parameter(Mandatory)] [string]$Label,
        [Parameter(Mandatory)] [int]$ProcessId,
        [Parameter(Mandatory)] [string]$Command,
        [string]$Name = ''
    )
    if ($ProcessId -eq $PID) { return }
    if ($Command -match 'stop-native\.ps1') { return }
    foreach ($existing in $found) {
        if ($existing.ProcessId -eq $ProcessId) { return }
    }
    [void]$found.Add([pscustomobject]@{
            Label     = $Label
            ProcessId = $ProcessId
            Name      = $Name
            Command   = $Command
        })
}

# 1. Match running processes by their command line.
foreach ($process in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $cmd = $process.CommandLine
    if (-not $cmd) { continue }

    if ($cmd -match 'app\.main:app' -and $cmd -match '\.venv\\Scripts\\python') {
        Add-Target -Label 'backend' -ProcessId $process.ProcessId -Command $cmd -Name $process.Name
    }
    elseif ($cmd -match 'zap' -and $cmd -match "$ProjectNeedle|ZAP_2\.17\.0") {
        Add-Target -Label 'zap' -ProcessId $process.ProcessId -Command $cmd -Name $process.Name
    }
    elseif ($cmd -match 'build[\\/]app\.js' -and ($process.Name -eq 'node.exe' -or $cmd -match 'juice-shop')) {
        Add-Target -Label 'juice-shop' -ProcessId $process.ProcessId -Command $cmd -Name $process.Name
    }
}

# 2. Add pid files as a fallback (Juice Shop is started with a relative path).
foreach ($entry in @(
        @{ Label = 'backend'; File = 'backend.pid' },
        @{ Label = 'zap'; File = 'zap.pid' },
        @{ Label = 'juice-shop'; File = 'juice-shop.pid' }
    )) {
    $pidFile = Join-Path $RuntimeDir $entry.File
    if (-not (Test-Path $pidFile)) { continue }
    $stored = Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1
    $storedId = 0
    $storedText = [string]$stored
    if (-not [int]::TryParse($storedText.Trim(), [ref]$storedId)) { continue }
    $process = Get-Process -Id $storedId -ErrorAction SilentlyContinue
    if (-not $process) { continue }
    $cmd = Get-CommandLine -ProcessId $storedId
    if (-not $cmd) { continue }

    $belongs = switch ($entry.Label) {
        'backend' { $cmd -match 'app\.main:app' }
        'zap' { $cmd -match 'zap' }
        'juice-shop' { $cmd -match 'app\.js|juice-shop' }
        default { $false }
    }
    if ($belongs) {
        Add-Target -Label $entry.Label -ProcessId $storedId -Command $cmd -Name $process.ProcessName
    }
}

if ($found.Count -eq 0) {
    Write-Host 'No native lab processes are running.' -ForegroundColor DarkGray
    exit 0
}

foreach ($target in $found) {
    if ($WhatIf) {
        $short = $target.Command
        if ($short.Length -gt 110) { $short = $short.Substring(0, 107) + '...' }
        Write-Host "Would stop $($target.Label) (pid $($target.ProcessId)): $short" -ForegroundColor Yellow
        continue
    }
    try {
        Stop-Process -Id $target.ProcessId -Force -ErrorAction Stop
        Write-Host "Stopped $($target.Label) (pid $($target.ProcessId))." -ForegroundColor Green
    }
    catch {
        Write-Warning "Could not stop $($target.Label) (pid $($target.ProcessId)): $($_.Exception.Message)"
    }
}

Write-Host ''
Write-Host 'Ollama was intentionally left running.' -ForegroundColor DarkGray
Write-Host 'Start the containerised lab with .\scripts\start-lab.ps1' -ForegroundColor DarkGray
