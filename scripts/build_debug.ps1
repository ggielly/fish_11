# Builds and packages FiSH_11 in debug profile locally (no upload).
# Thin entry point over release.ps1; covers Windows, Linux, macOS and FreeBSD.
#
#   .\scripts\build_debug.ps1
#   .\scripts\build_debug.ps1 -SkipTests
#   .\scripts\build_debug.ps1 -SkipLinux -SkipMac -SkipFreeBsd
[CmdletBinding()]
param(
    [string]$Version,
    [string]$Build,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$SkipLinux,
    [switch]$SkipMac,
    [switch]$SkipFreeBsd,
    [switch]$Force
)
$params = @{ NoUpload = $true; Profile = 'debug' }
if ($Version) { $params.Version = $Version }
if ($Build) { $params.Build = $Build }
if ($SkipTests) { $params.SkipTests = $true }
if ($SkipBuild) { $params.SkipBuild = $true }
if ($SkipLinux) { $params.SkipLinux = $true }
if ($SkipMac) { $params.SkipMac = $true }
if ($SkipFreeBsd) { $params.SkipFreeBsd = $true }
if ($Force) { $params.Force = $true }
& "$PSScriptRoot\release.ps1" @params
exit $LASTEXITCODE
