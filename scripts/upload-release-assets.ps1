#Requires -Version 5.1
<#
.SYNOPSIS
    Build, package and upload the i686 mIRC binaries to the GitHub release v<Version>.

.DESCRIPTION
    Thin entry point over release.ps1, kept for the existing workflow
    (create-release.ps1 calls it). The version+build package is created and
    uploaded to the release tagged v<Version>. The release notes include a
    Changelog generated from the git commits since the previous tag.

.PARAMETER Version
    Release version, without the 'v' prefix (e.g. 11.26.2).

.PARAMETER GithubToken
    GitHub token with 'repo' scope. Defaults to $env:GITHUB_TOKEN.
    When the GitHub CLI is installed and authenticated, it is used instead.

.PARAMETER SkipTests
    Skip the rustfmt check and the test suite before packaging.

.EXAMPLE
    .\scripts\upload-release-assets.ps1 -Version 11.26.2
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,

    [string]$GithubToken = $env:GITHUB_TOKEN,

    [switch]$SkipTests
)

$params = @{ Version = $Version }
if ($GithubToken) { $params.GithubToken = $GithubToken }
if ($SkipTests) { $params.SkipTests = $true }

& "$PSScriptRoot\release.ps1" @params
exit $LASTEXITCODE
