param(
    [int]$TimeoutSeconds = 100,
    [string]$Repo = 'C:\src\FiSH\fish_11',
    [string]$Selftest = 'selftest.mrc',
    [string]$ReleaseDir = 'C:\src\FiSH\fish_11\target\i686-pc-windows-msvc\release',
    [string[]]$ClientDirs = @('C:\src\_mirc782', 'C:\src\_mirc782_clone'),
    [string]$ServerAddr = '127.0.0.1',
    [int]$Port = 6667,
    [string]$IrcdLog = ''
)
$ErrorActionPreference = 'Stop'
$dirs = $ClientDirs
$ircdScript = Join-Path $PSScriptRoot 'ircd.py'
$startedServer = $null

& (Join-Path $PSScriptRoot 'setup-clients.ps1') -Repo $Repo -Selftest $Selftest -ReleaseDir $ReleaseDir -ClientDirs $dirs -ServerAddr $ServerAddr -Port $Port

# Start the local IRC test server if nothing is listening on the port.
if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
    $env:FISH11_IRCD_HOST = $ServerAddr
    $env:FISH11_IRCD_PORT = "$Port"
    if ($IrcdLog) { $env:FISH11_IRCD_LOG = $IrcdLog }
    $startedServer = Start-Process -FilePath 'python' -ArgumentList $ircdScript -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
}

try {
    $logs = @()
    for ($i = 0; $i -lt $dirs.Count; $i++) {
        $d = $dirs[$i]
        $role = if ($d -match 'clone') { 'B' } else { 'A' }
        $log = Join-Path $d "selftest-$role.log"
        $logs += $log
        Remove-Item $log -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $d 'logs\status.LocalNet.log') -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $d 'logs\#fish11test.LocalNet.log') -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $d 'logs\#fcep2e2e.LocalNet.log') -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $d 'fcep2-device.bin') -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $d 'fcep2-openmls.db') -ErrorAction SilentlyContinue
    }

    $procs = @()
    foreach ($d in $dirs) {
        $procs += Start-Process -FilePath (Join-Path $d 'mirc.exe') -WorkingDirectory $d -PassThru
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $allDone = $true
        foreach ($log in $logs) {
            if (-not ((Test-Path $log) -and (Select-String -Path $log -Pattern '===== EXIT' -Quiet))) { $allDone = $false }
        }
        if ($allDone) { break }
    }

    Start-Sleep -Seconds 1
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

    foreach ($f in $logs) {
        Write-Host "######## $f"
        if (Test-Path $f) { Get-Content $f } else { Write-Host 'NO LOG' }
    }
}
finally {
    if ($startedServer -and -not $startedServer.HasExited) {
        Stop-Process -Id $startedServer.Id -Force -ErrorAction SilentlyContinue
    }
}
