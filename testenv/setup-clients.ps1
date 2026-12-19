param(
    [switch]$NoCopy
)
$ErrorActionPreference = 'Stop'
$repo = 'C:\src\FiSH\fish_11'
$dirs = @('C:\src\_mirc782', 'C:\src\_mirc782_clone')
$rel = Join-Path $repo 'target\i686-pc-windows-msvc\release'

# Stop test instances so DLLs/scripts are not locked.
Get-Process mirc -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -like 'C:\src\_mirc782*') } | Stop-Process -Force
Start-Sleep -Seconds 1

foreach ($d in $dirs) {
    if (-not $NoCopy) {
        Copy-Item (Join-Path $rel 'fish_11.dll') $d -Force
        Copy-Item (Join-Path $rel 'fish_11_inject.dll') $d -Force
        Copy-Item (Join-Path $repo 'scripts\mirc\fish_11.mrc') $d -Force
        Copy-Item (Join-Path $repo 'testenv\selftest.mrc') $d -Force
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
    Write-Host "configured $d"
}
