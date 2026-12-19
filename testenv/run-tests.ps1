param(
    [int]$TimeoutSeconds = 100
)
$ErrorActionPreference = 'Stop'
$repo = 'C:\src\FiSH\fish_11'
$dirs = @('C:\src\_mirc782', 'C:\src\_mirc782_clone')
$ircdScript = Join-Path $repo 'testenv\ircd.py'
$startedServer = $null

& (Join-Path $repo 'testenv\setup-clients.ps1')

# Start the local IRC test server if nothing is listening on 6667.
if (-not (Get-NetTCPConnection -LocalPort 6667 -State Listen -ErrorAction SilentlyContinue)) {
    $startedServer = Start-Process -FilePath 'python' -ArgumentList $ircdScript -WorkingDirectory (Join-Path $repo 'testenv') -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
}

try {
    Remove-Item 'C:\src\_mirc782\selftest-A.log' -ErrorAction SilentlyContinue
    Remove-Item 'C:\src\_mirc782_clone\selftest-B.log' -ErrorAction SilentlyContinue
    Remove-Item 'C:\src\_mirc782\logs\status.LocalNet.log' -ErrorAction SilentlyContinue
    Remove-Item 'C:\src\_mirc782_clone\logs\status.LocalNet.log' -ErrorAction SilentlyContinue
    Remove-Item 'C:\src\_mirc782\logs\#fish11test.LocalNet.log' -ErrorAction SilentlyContinue
    Remove-Item 'C:\src\_mirc782_clone\logs\#fish11test.LocalNet.log' -ErrorAction SilentlyContinue

    $procs = @()
    foreach ($d in $dirs) {
        $procs += Start-Process -FilePath (Join-Path $d 'mirc.exe') -WorkingDirectory $d -PassThru
    }

    $la = 'C:\src\_mirc782\selftest-A.log'
    $lb = 'C:\src\_mirc782_clone\selftest-B.log'
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $doneA = (Test-Path $la) -and (Select-String -Path $la -Pattern '===== EXIT' -Quiet)
        $doneB = (Test-Path $lb) -and (Select-String -Path $lb -Pattern '===== EXIT' -Quiet)
        if ($doneA -and $doneB) { break }
    }

    Start-Sleep -Seconds 1
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

    foreach ($f in @($la, $lb)) {
        Write-Host "######## $f"
        if (Test-Path $f) { Get-Content $f } else { Write-Host 'NO LOG' }
    }
}
finally {
    if ($startedServer -and -not $startedServer.HasExited) {
        Stop-Process -Id $startedServer.Id -Force -ErrorAction SilentlyContinue
    }
}
