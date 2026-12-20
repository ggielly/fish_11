# Builds and packages FiSH_11 in release profile locally (no upload).
# This is a thin entry point: the actual pipeline lives in release.ps1.
# Covers Windows plus cross-compiled Linux, macOS and FreeBSD artifacts.
# See build_debug.ps1 for the debug profile.
#
#   .\scripts\build_release.ps1
#   .\scripts\build_release.ps1 -SkipTests
#   .\scripts\build_release.ps1 -Version 11.27.0 -Build 20261220
#   .\scripts\build_release.ps1 -SkipMac -SkipFreeBsd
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
$params = @{ NoUpload = $true; Profile = 'release' }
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
