param(
    [int]$TimeoutSeconds = 140,
    [int]$Port = 16667,
    [string]$Base = (Join-Path $env:TEMP 'fish11-hybrid-test')
)
$ErrorActionPreference = 'Stop'

# Never touch the real mIRC installs: the user runs them concurrently.
# Everything happens in copies under $Base.
$repo = Split-Path $PSScriptRoot -Parent
$sources = @{ A = 'C:\src\_mirc782'; B = 'C:\src\_mirc782_clone' }
# Role detection in selftest.mrc keys off "clone" in the executable path.
$dirs = @{ A = (Join-Path $Base 'A'); B = (Join-Path $Base 'B_clone') }
$logs = @{ A = (Join-Path $dirs.A 'selftest-A.log'); B = (Join-Path $dirs.B 'selftest-B.log') }
$dll = Join-Path $repo 'target\i686-pc-windows-msvc\debug\fish_11.dll'

Write-Host "building 32-bit debug DLL"
cargo build -p fish_11 --manifest-path (Join-Path $repo 'Cargo.toml') | Out-Host
if (-not (Test-Path $dll)) { throw "missing $dll" }

# Stop leftover test instances from a previous run (only under $Base).
Get-Process mirc -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($Base, 'OrdinalIgnoreCase') } |
    Stop-Process -Force
Start-Sleep -Seconds 1

foreach ($role in 'A', 'B') {
    $dst = $dirs[$role]
    # The source install may be in use by the user: skip locked files briefly.
    robocopy $sources[$role] $dst /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    if (-not (Test-Path (Join-Path $dst 'mirc.exe'))) {
        throw "could not copy $($sources[$role]) to $dst (robocopy $LASTEXITCODE)"
    }

    Copy-Item $dll $dst -Force
    Copy-Item (Join-Path $repo 'scripts\mirc\fish_11.mrc') $dst -Force
    Copy-Item (Join-Path $repo 'testenv\selftest.mrc') $dst -Force
    $assets = Join-Path $dst 'assets'
    if (Test-Path $assets) { Remove-Item $assets -Recurse -Force }
    Copy-Item (Join-Path $repo 'assets') $dst -Recurse -Force

    # Point the self-test at the dedicated IRC port.
    $st = Join-Path $dst 'selftest.mrc'
    $text = [System.IO.File]::ReadAllText($st)
    $text = $text -replace 'server 127\.0\.0\.1 6667', "server 127.0.0.1 $Port"
    [System.IO.File]::WriteAllText($st, $text)

    # Load only the scripts under test in this copy.
    $ini = Join-Path $dst 'mirc.ini'
    $text = [System.IO.File]::ReadAllText($ini)
    $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $m = [regex]::Match($text, '(?ms)^\[rfiles\][^\[]*')
    if (-not $m.Success) { throw "no [rfiles] in $ini" }
    $entries = @()
    foreach ($line in ($m.Value -split "\r?\n")) {
        if ($line -match '^n\d+=(.+)$') { $entries += $Matches[1] }
    }
    $entries = $entries | Where-Object { $_ -notmatch 'selftest\.mrc$' -and $_ -notmatch 'fish_11\.mrc$' -and $_ -notmatch 'fish11_.*\.mrc$' }
    $entries += 'selftest.mrc'
    $entries += 'fish_11.mrc'
    $newblock = '[rfiles]' + $nl
    for ($i = 0; $i -lt $entries.Count; $i++) { $newblock += "n$i=$($entries[$i])$nl" }
    $newblock += $nl
    $text = $text.Substring(0, $m.Index) + $newblock + $text.Substring($m.Index + $m.Length)
    [System.IO.File]::WriteAllText($ini, $text)
    Write-Host "prepared $dst"
}

# Local IRC server on a dedicated port, from a patched copy.
$ircd = Join-Path $Base 'ircd.py'
$ircdText = [System.IO.File]::ReadAllText((Join-Path $repo 'testenv\ircd.py'))
$ircdText = $ircdText -replace 'PORT = 6667', "PORT = $Port"
[System.IO.File]::WriteAllText($ircd, $ircdText)
$startedServer = $null
if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
    $startedServer = Start-Process -FilePath 'python' -ArgumentList $ircd -WorkingDirectory $Base -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
        throw "the IRC test server did not start on port $Port"
    }
}

try {
    foreach ($log in $logs.Values) { Remove-Item $log -ErrorAction SilentlyContinue }

    $procs = @()
    foreach ($role in 'A', 'B') {
        $d = $dirs[$role]
        $procs += Start-Process -FilePath (Join-Path $d 'mirc.exe') -WorkingDirectory $d -PassThru
    }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $doneA = $false
    $doneB = $false
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $doneA = (Test-Path $logs.A) -and (Select-String -Path $logs.A -Pattern '===== EXIT' -Quiet)
        $doneB = (Test-Path $logs.B) -and (Select-String -Path $logs.B -Pattern '===== EXIT' -Quiet)
        if ($doneA -and $doneB) { break }
    }

    Start-Sleep -Seconds 1
    foreach ($p in $procs) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

    $failed = 0
    if (-not ($doneA -and $doneB)) { Write-Host 'TIMEOUT: clients did not reach EXIT'; $failed++ }
    foreach ($role in 'A', 'B') {
        $f = $logs[$role]
        Write-Host "######## $f"
        if (Test-Path $f) {
            Get-Content $f | ForEach-Object {
                Write-Host $_
                if ($_ -match '^FAIL ') { $failed++ }
            }
        } else {
            Write-Host 'NO LOG'
            $failed++
        }
    }
    Write-Host "######## $failed failure(s)"
    exit $failed
}
finally {
    if ($startedServer -and -not $startedServer.HasExited) {
        Stop-Process -Id $startedServer.Id -Force -ErrorAction SilentlyContinue
    }
}
