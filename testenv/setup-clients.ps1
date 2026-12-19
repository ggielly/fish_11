param(
    [switch]$NoCopy,
    [string]$Repo = 'C:\src\FiSH\fish_11',
    [string]$Selftest = 'selftest.mrc',
    [string]$ReleaseDir = 'C:\src\FiSH\fish_11\target\i686-pc-windows-msvc\debug',
    [string[]]$ClientDirs = @('C:\src\_mirc782', 'C:\src\_mirc782_clone'),
    [string]$ServerAddr = '127.0.0.1',
    [int]$Port = 6667
)
$ErrorActionPreference = 'Stop'
$dirs = $ClientDirs
$rel = $ReleaseDir

# Stop test instances so DLLs/scripts are not locked.
foreach ($d in $dirs) {
    Get-Process mirc -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($d, 'OrdinalIgnoreCase') } | Stop-Process -Force
}
Start-Sleep -Seconds 1

foreach ($d in $dirs) {
    if (-not $NoCopy) {
        Copy-Item (Join-Path $rel 'fish_11.dll') $d -Force
        Copy-Item (Join-Path $rel 'fish_11_inject.dll') $d -Force
        Copy-Item (Join-Path $Repo 'scripts\mirc\fish_11.mrc') $d -Force
        Copy-Item (Join-Path $PSScriptRoot $Selftest) (Join-Path $d 'selftest.mrc') -Force
    }

    $ini = Join-Path $d 'mirc.ini'
    $text = [System.IO.File]::ReadAllText($ini)
    $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $m = [regex]::Match($text, '(?ms)^\[rfiles\][^\[]*')
    if (-not $m.Success) { throw "no [rfiles] in $ini" }
    $block = $m.Value
    $lines = $block -split "\r?\n"
    $entries = @()
    foreach ($line in $lines) {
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
    # The self-test reads the server address from this file so several
    # isolated test instances can run against different IRC servers.
    [System.IO.File]::WriteAllText((Join-Path $d 'fish11-test-server.txt'), "$ServerAddr $Port")
    Write-Host "configured $d"
}
