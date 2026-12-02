#Requires -Version 5.1
<#
.SYNOPSIS
    Start OWASP ZAP as a background daemon for native (no-Docker) lab mode.

.DESCRIPTION
    Starts ZAP 2.17.x from a local installation with the API bound to loopback
    only and protected by the ZAP_API_KEY from the project `.env` file.

    ZAP is started in daemon mode (no GUI) with a dedicated session directory
    under `.runtime\zap`, so scans do not pollute your normal ZAP profile.
    The API key is passed on the command line, exactly as the backend expects.

    On the very first start the `plugin` directory may be empty; ZAP then
    downloads its add-ons from the ZAP marketplace. This can take several
    minutes, so the default wait is 300 seconds.

.PARAMETER Port
    API/proxy port. Defaults to 8080 and must match ZAP_BASE_URL in `.env`.

.PARAMETER HeapSize
    Java heap for ZAP, e.g. 1024m. Defaults to 1024m (ZAP's own default is 512m).

.PARAMETER TimeoutSeconds
    How long to wait for the ZAP API to answer. Defaults to 300 seconds.

.PARAMETER NoWait
    Start ZAP and return immediately without waiting for the API.

.EXAMPLE
    .\scripts\start-zap.ps1

.EXAMPLE
    .\scripts\start-zap.ps1 -Port 8080 -HeapSize 1536m
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [string]$HeapSize = '1024m',
    [int]$TimeoutSeconds = 300,
    [switch]$NoWait
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$EnvFile = Join-Path $ProjectRoot '.env'
$RuntimeDir = Join-Path $ProjectRoot '.runtime'
$SessionDir = Join-Path $RuntimeDir 'zap'
$LogFile = Join-Path $RuntimeDir 'zap.log'
$PidFile = Join-Path $RuntimeDir 'zap.pid'

function Resolve-ZapHome {
    if ($env:ZAP_HOME -and (Test-Path (Join-Path $env:ZAP_HOME 'zap.bat'))) {
        return $env:ZAP_HOME
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'tools\ZAP_2.17.0'),
        (Join-Path $env:LOCALAPPDATA 'Programs\ZAP\ZAP_2.17.0'),
        'C:\Program Files\ZAP\ZAP_2.17.0'
    )
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'zap.bat')) { return $candidate }
    }
    throw 'OWASP ZAP was not found. Install it (see docs/INSTALLATION.md) or set ZAP_HOME.'
}

function Resolve-JavaHome {
    if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\java.exe'))) {
        return $env:JAVA_HOME
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'tools\jdk-17'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Eclipse Adoptium')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'bin\java.exe')) { return $candidate }
    }
    $java = Get-Command 'java' -ErrorAction SilentlyContinue
    if ($java) { return (Split-Path -Parent (Split-Path -Parent $java.Source)) }
    throw 'Java 17 was not found. Install Temurin 17 (see docs/INSTALLATION.md) or set JAVA_HOME.'
}

function Get-ZapApiKey {
    if (-not (Test-Path $EnvFile)) {
        throw ".env not found at $EnvFile. Copy .env.example to .env and set ZAP_API_KEY."
    }
    $line = Get-Content $EnvFile | Where-Object { $_ -match '^ZAP_API_KEY=' } | Select-Object -First 1
    if (-not $line) { throw 'ZAP_API_KEY is missing from .env.' }
    $key = ($line -replace '^ZAP_API_KEY=', '').Trim()
    if (-not $key) { throw 'ZAP_API_KEY in .env is empty.' }
    return $key
}

function Test-ZapApi {
    param([string]$Key)
    try {
        $url = "http://127.0.0.1:$Port/JSON/core/view/version/?apikey=$Key"
        $response = Invoke-RestMethod -Uri $url -TimeoutSec 5
        return $response.version
    }
    catch {
        return $null
    }
}

$zapHome = Resolve-ZapHome
$javaHome = Resolve-JavaHome
$apiKey = Get-ZapApiKey

New-Item -ItemType Directory -Force -Path $RuntimeDir, $SessionDir | Out-Null

$existing = Test-ZapApi -Key $apiKey
if ($existing) {
    Write-Host "ZAP is already running on port $Port (version $existing)." -ForegroundColor Green
    Write-Host "API: http://127.0.0.1:$Port" -ForegroundColor DarkGray
    exit 0
}

Write-Host "ZAP home : $zapHome" -ForegroundColor DarkGray
Write-Host "Java home: $javaHome" -ForegroundColor DarkGray
Write-Host "Session  : $SessionDir" -ForegroundColor DarkGray

$env:JAVA_HOME = $javaHome
$env:PATH = (Join-Path $javaHome 'bin') + ';' + $env:PATH

# Mirror zap.bat's JVM options file so the heap setting survives restarts.
$jvmDir = Join-Path $env:USERPROFILE 'ZAP'
New-Item -ItemType Directory -Force -Path $jvmDir | Out-Null
Set-Content -Path (Join-Path $jvmDir '.ZAP_JVM.properties') -Value "-Xmx$HeapSize" -Encoding ASCII

$zapBat = Join-Path $zapHome 'zap.bat'

# Build one correctly quoted cmd.exe command line. Passing a PowerShell array to
# Start-Process would join elements with spaces without quoting paths, which
# mangles zap.bat's %* and can make ZAP ignore -daemon (starting the GUI instead).
$commandLine = ('/c ""{0}" -daemon -host 127.0.0.1 -port {1} -dir "{2}" ' +
    '-config "api.key={3}" -config "api.addrs.addr.name=127.0.0.1" ' +
    '-config "api.addrs.addr.regex=false""') -f $zapBat, $Port, $SessionDir, $apiKey

Write-Host "Starting ZAP daemon on 127.0.0.1:$Port ..." -ForegroundColor Cyan
$process = Start-Process -FilePath 'cmd.exe' -ArgumentList $commandLine `
    -WorkingDirectory $zapHome -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput $LogFile -RedirectStandardError (Join-Path $RuntimeDir 'zap.err.log')

Set-Content -Path $PidFile -Value $process.Id -Encoding ASCII
Write-Host "Launcher PID $($process.Id); log: $LogFile" -ForegroundColor DarkGray

if ($NoWait) {
    Write-Host 'Returning without waiting (-NoWait).' -ForegroundColor Yellow
    exit 0
}

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
Write-Host 'Waiting for the ZAP API (first start also downloads add-ons) ...' -ForegroundColor Cyan
while ((Get-Date) -lt $deadline) {
    $version = Test-ZapApi -Key $apiKey
    if ($version) {
        Write-Host "ZAP is ready (version $version)." -ForegroundColor Green
        Write-Host "API : http://127.0.0.1:$Port" -ForegroundColor Green
        Write-Host 'Stop with .\scripts\stop-lab.ps1 or by killing the ZAP java process.' -ForegroundColor DarkGray
        exit 0
    }
    Start-Sleep -Seconds 5
}

Write-Warning "ZAP did not answer within $TimeoutSeconds seconds. Check $LogFile and $(Join-Path $RuntimeDir 'zap.err.log')."
exit 1
