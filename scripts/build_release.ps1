# Builds and packages FiSH_11 locally (no upload).
# This is a thin entry point: the actual pipeline lives in release.ps1.
#
#   .\scripts\build_release.ps1
#   .\scripts\build_release.ps1 -SkipTests
#   .\scripts\build_release.ps1 -Version 11.27.0 -Build 20261220

[CmdletBinding()]
param(
    [string]$Version,
    [string]$Build,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$Force
)

$params = @{ NoUpload = $true }
if ($Version) { $params.Version = $Version }
if ($Build) { $params.Build = $Build }
if ($SkipTests) { $params.SkipTests = $true }
if ($SkipBuild) { $params.SkipBuild = $true }
if ($Force) { $params.Force = $true }

& "$PSScriptRoot\release.ps1" @params
exit $LASTEXITCODE
