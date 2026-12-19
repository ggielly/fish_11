$base = 'C:\Users\Guillaume\AppData\Local\Temp\opencode\fish11-mirc-test'
& (Join-Path $PSScriptRoot 'run-tests.ps1') `
  -Repo 'C:\src\FiSH\fish_11_fcep2' `
  -Selftest 'selftest_fcep2.mrc' `
  -ReleaseDir 'C:\src\FiSH\fish_11\target\i686-pc-windows-msvc\release' `
  -ClientDirs @("$base\mircA", "$base\mircA_clone") `
  -TimeoutSeconds 100
