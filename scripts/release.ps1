#Requires -Version 5.1
<#
.SYNOPSIS
    Build, package and upload a FiSH_11 release.

.DESCRIPTION
    One script for the whole release pipeline:
      1. resolve the version (Cargo.toml) and the build number (git commit count)
      2. optional checks (rustfmt, tests)
      3. compile the workspace in release mode for the mIRC target
      4. stage the distributable files under a fish_11/ sub-folder (extract into the
         mIRC folder to create mIRC/fish_11/) and zip them with an explicit
         version+build name: FiSH_11-v<version>-build<build>-windows-i686.zip
      5. write a SHA-256 checksum
      6. upload the assets to the GitHub release v<version> (created as a
         draft when it does not exist)

    Upload uses the GitHub CLI (`gh`) when it is installed and authenticated,
    otherwise the REST API with $env:GITHUB_TOKEN.

.PARAMETER Version
    Release version, e.g. 11.26.0. Defaults to the version in fish_11_dll/Cargo.toml.

.PARAMETER Build
    Build number appended to the package name. Defaults to the git commit count.

.PARAMETER Target
    Rust target to build. Defaults to i686-pc-windows-msvc (32-bit mIRC).

.PARAMETER SkipTests
    Skip the rustfmt check and the test suite.

.PARAMETER SkipBuild
    Reuse the artifacts already present in target/<Target>/release.

.PARAMETER NoUpload
    Only build and package; print the upload commands.

.PARAMETER DryRun
    Print the GitHub commands instead of running them.

.PARAMETER Publish
    Create the GitHub release published instead of as a draft.

.PARAMETER Force
    Continue even if the working tree is dirty.

.EXAMPLE
    .\scripts\release.ps1

.EXAMPLE
    .\scripts\release.ps1 -NoUpload -SkipTests

.EXAMPLE
    .\scripts\release.ps1 -Version 11.27.0 -Build 20261220 -Publish
#>

[CmdletBinding()]
param(
    [string]$Version,
    [string]$Build,
    [string]$Target = 'i686-pc-windows-msvc',
    [string]$RepoOwner = 'ggielly',
    [string]$RepoName = 'fish_11',
    [string]$GithubToken = $env:GITHUB_TOKEN,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$NoUpload,
    [switch]$DryRun,
    [switch]$Publish,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root

function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "    $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Host "    $Message" -ForegroundColor Yellow }
function Fail([string]$Message) {
    # The finally block below restores the location.
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

try {
    # ---------------------------------------------------------------- version
    if (-not $Version) {
        $manifest = Get-Content (Join-Path $Root 'fish_11_dll\Cargo.toml') -Raw
        $match = [regex]::Match($manifest, '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"')
        if (-not $match.Success) { Fail 'cannot read the version from fish_11_dll/Cargo.toml' }
        $Version = $match.Groups[1].Value
    }
    $Version = $Version.Trim().TrimStart('v')
    if ($Version -notmatch '^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$') {
        Fail "invalid version '$Version' (expected X.Y.Z)"
    }

    if (-not $Build) {
        $Build = (& git rev-list --count HEAD 2>$null)
        if ($LASTEXITCODE -ne 0 -or -not $Build) {
            $Build = Get-Date -Format 'yyyyMMddHHmm'
        }
    }
    if ($Build -notmatch '^[0-9A-Za-z._-]+$') { Fail "invalid build number '$Build'" }

    $Commit = (& git rev-parse --short HEAD 2>$null)
    $Tag = "v$Version"
    $Dirty = (& git status --porcelain 2>$null)
    if ($Dirty -and -not $Force) {
        Write-Warn 'the working tree is dirty: the package will not match the commit exactly (use -Force to silence)'
    }

    $Platform = if ($Target -eq 'i686-pc-windows-msvc') { 'windows-i686' } else { $Target }
    $PackageBase = "FiSH_11-v$Version-build$Build-$Platform"
    $DistDir = Join-Path $Root 'dist'
    $StageDir = Join-Path $DistDir $PackageBase
    $ZipPath = Join-Path $DistDir "$PackageBase.zip"
    $ShaPath = "$ZipPath.sha256"
    $ReleaseDir = Join-Path $Root "target\$Target\release"

    Write-Step "FiSH_11 $Version (build $Build, commit $Commit, target $Target)"

    # ------------------------------------------------------------- toolchain
    $installedTargets = (& rustup target list --installed 2>$null)
    if ($installedTargets -notcontains $Target) {
        Write-Step "installing Rust target $Target"
        & rustup target add $Target
        if ($LASTEXITCODE -ne 0) { Fail "cannot install target $Target" }
    }

    # ----------------------------------------------------------------- tests
    if (-not $SkipTests) {
        Write-Step 'checking formatting'
        & cargo fmt --all -- --check
        if ($LASTEXITCODE -ne 0) { Fail 'formatting check failed (run: cargo fmt --all)' }

        Write-Step 'running the test suite'
        & cargo test --workspace
        if ($LASTEXITCODE -ne 0) { Fail 'tests failed' }
    } else {
        Write-Warn 'tests skipped (-SkipTests)'
    }

    # ----------------------------------------------------------------- build
    if (-not $SkipBuild) {
        Write-Step "building the workspace in release mode ($Target)"
        & cargo build --release --workspace --target $Target
        if ($LASTEXITCODE -ne 0) { Fail 'release build failed' }
    } else {
        Write-Warn 'build skipped (-SkipBuild), reusing existing artifacts'
    }

    # --------------------------------------------------------------- package
    Write-Step 'staging the package'
    if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
    $PkgDir = Join-Path $StageDir 'fish_11'
    New-Item -ItemType Directory -Force -Path $PkgDir | Out-Null

    $artifacts = @(
        @{ Src = Join-Path $ReleaseDir 'fish_11.dll'; Dest = 'fish_11.dll' },
        @{ Src = Join-Path $ReleaseDir 'fish_11_inject.dll'; Dest = 'fish_11_inject.dll' },
        @{ Src = Join-Path $ReleaseDir 'fish_11_cli.exe'; Dest = 'fish_11_cli.exe' }
    )
    foreach ($artifact in $artifacts) {
        if (-not (Test-Path $artifact.Src)) { Fail "missing artifact $($artifact.Src)" }
        Copy-Item $artifact.Src (Join-Path $PkgDir $artifact.Dest) -Force
        Write-Ok "fish_11/$($artifact.Dest)"
    }

    Copy-Item (Join-Path $Root 'scripts\mirc\fish_11.mrc') $PkgDir -Force
    Copy-Item (Join-Path $Root 'README.md') $PkgDir -Force
    Copy-Item (Join-Path $Root 'LICENSE') $PkgDir -Force
    if (Test-Path (Join-Path $Root 'docs\INSTALLATION.md')) {
        Copy-Item (Join-Path $Root 'docs\INSTALLATION.md') $PkgDir -Force
    }

    # Bundled legacy FiSH 10 assets (standalone old DLLs + script), installed in fish_11\
    $legacyAssets = @(
        @{ Src = Join-Path $Root 'scripts\mirc\fish_10.mrc'; Dest = 'fish_10.mrc' },
        @{ Src = Join-Path $Root 'legacy\fish_10\fish_10.dll'; Dest = 'fish_10.dll' },
        @{ Src = Join-Path $Root 'legacy\fish_10\fish_inject.dll'; Dest = 'fish_inject.dll' },
        @{ Src = Join-Path $Root 'legacy\fish_10\libcrypto-3.dll'; Dest = 'libcrypto-3.dll' },
        @{ Src = Join-Path $Root 'legacy\fish_10\libcrypto-legacy.dll'; Dest = 'libcrypto-legacy.dll' },
        @{ Src = Join-Path $Root 'legacy\fish_10\blow.ini-EXAMPLE'; Dest = 'blow.ini-EXAMPLE' },
        @{ Src = Join-Path $Root 'legacy\fish_10\README.BLOWINI'; Dest = 'README.BLOWINI' }
    )
    foreach ($asset in $legacyAssets) {
        if (-not (Test-Path $asset.Src)) { Fail "missing legacy asset $($asset.Src)" }
        Copy-Item $asset.Src (Join-Path $PkgDir $asset.Dest) -Force
        Write-Ok "fish_11/$($asset.Dest)"
    }

    @"
[FiSH11]
encrypt_notice=false
encrypt_action=false
process_incoming=true
process_outgoing=true
mark_encrypted= 12`$chr(183)
no_fish10_legacy=false
plain_prefix=+p
mark_position=1
encryption_prefix=+FiSH
fish_prefix=false
auto_rekey=true
auto_rekey_join=false
bnc_network=
bnc_strip_timestamps=true
use_elligator=true
"@ | Out-File -FilePath (Join-Path $PkgDir 'fish_11.ini.example') -Encoding ASCII

    $builtAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    @"
FiSH_11 $Version - build $Build
====================================

Version    : $Version
Build      : $Build
Commit     : $Commit
Target     : $Target
Packaged   : $builtAt

Installation
------------
1. Unzip this archive directly into your mIRC folder (the one with mirc.exe).
   It creates a single sub-folder named fish_11 with all DLLs, scripts and
   configuration files inside it.
2. In mIRC, remove any old fish_10.mrc / fish_11.mrc entries from the scripts
   list (Alt+R -> Scripts), then load the new script:
       /load -rs fish_11\fish_11.mrc
3. Optional: copy fish_11\fish_11.ini.example to fish_11\fish_11.ini and
   adjust it. The DLL creates fish_11\fish_11.ini automatically on first run.

IMPORTANT - do not load fish_10.mrc and fish_11.mrc at the same time.
Both scripts load a WinSock injector DLL; running both injectors together
crashes mIRC with a stack overflow. FiSH_11 already handles legacy FiSH 10
keys/messages from fish_11.mrc. The bundled fish_10.mrc + old DLLs are kept
in the fish_11 folder for standalone legacy use only (and are automatically
disabled when fish_11.mrc is loaded).

Included files (inside fish_11\)
--------------------------------
- fish_11.dll          core cryptographic library
- fish_11_inject.dll   network injection hooks
- fish_11_cli.exe      command-line testing tool
- fish_11.mrc          mIRC script interface
- fish_11.ini.example  configuration template (never overwrites fish_11.ini)
- fish_10.mrc          legacy FiSH 10 script (standalone only)
- fish_10.dll          legacy FiSH 10 crypto DLL
- fish_inject.dll      legacy FiSH 10 injector DLL
- libcrypto-3.dll      OpenSSL runtime required by fish_10.dll
- libcrypto-legacy.dll OpenSSL legacy provider for FiSH 10 Blowfish
- blow.ini-EXAMPLE     legacy FiSH 10 key file template

Quick start
-----------
1. Exchange keys: /fish11_keyx nickname   (hybrid X25519 + ML-KEM-768)
   Fallback:       /fish11_X25519_INIT nickname
2. Verify the fingerprint with your contact (/fish_fp11 nickname).
3. Chat - messages are encrypted automatically.
"@ | Out-File -FilePath (Join-Path $PkgDir 'INSTALL.txt') -Encoding UTF8

    $rustcVersion = (& rustc --version 2>$null)
    @"
name=$PackageBase
version=$Version
build=$Build
commit=$Commit
dirty=$([bool]$Dirty)
target=$Target
packaged_at=$builtAt
rustc=$rustcVersion
"@ | Out-File -FilePath (Join-Path $PkgDir 'BUILD_INFO.txt') -Encoding ASCII

    Write-Step 'creating the archive'
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    Compress-Archive -Path (Join-Path $StageDir '*') -DestinationPath $ZipPath
    $hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
    "$hash  $(Split-Path $ZipPath -Leaf)" | Out-File -FilePath $ShaPath -Encoding ASCII
    Remove-Item $StageDir -Recurse -Force

    $sizeMb = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
    Write-Ok "$ZipPath ($sizeMb MB)"
    Write-Ok "sha256 $hash"

    # ---------------------------------------------------------------- upload
    if ($NoUpload) {
        Write-Step 'upload skipped (-NoUpload)'
        Write-Host "    gh release upload $Tag `"$ZipPath`" `"$ShaPath`" --repo $RepoOwner/$RepoName --clobber"
        exit 0
    }

        # GitHub only accepts a target that exists on the remote (a branch or an
    # already pushed commit). A local-only commit gives HTTP 422
    # "target_commitish is invalid".
    $Branch = (& git rev-parse --abbrev-ref HEAD 2>$null)
    $TargetRef = $Branch
    $RemoteRef = "origin/$Branch"
    & git rev-parse --verify --quiet $RemoteRef *> $null
    $Pushed = $false
    if ($LASTEXITCODE -eq 0) {
        & git merge-base --is-ancestor HEAD $RemoteRef
        $Pushed = ($LASTEXITCODE -eq 0)
    }
    if ($Branch -eq 'HEAD') {
        # Detached HEAD: the commit must be reachable from a remote branch.
        $OnRemote = (& git branch -r --contains HEAD 2>$null)
        $Pushed = [bool]$OnRemote
        $TargetRef = $Commit
    }
    if (-not $Pushed) {
        if (-not $Force) {
            Fail "commit $Commit is not on any remote branch : push first (git push origin $Branch) or pass -Force"
        }
        Write-Warn "commit $Commit is not on the remote : GitHub may reject the release target"
    }
$gh = Get-Command gh -ErrorAction SilentlyContinue
    $ghReady = $false
    if ($gh) {
        & gh auth status *> $null
        $ghReady = ($LASTEXITCODE -eq 0)
    }

    $releaseUrl = "https://github.com/$RepoOwner/$RepoName/releases/tag/$Tag"

    if ($ghReady) {
        Write-Step "uploading with gh to $Tag"

        if ($DryRun) {
            Write-Host "    [dry-run] gh release view $Tag --repo $RepoOwner/$RepoName"
            $draftFlag = if ($Publish) { '' } else { ' --draft' }
            Write-Host "    [dry-run] gh release create $Tag --title `"FiSH_11 $Version`" --notes `"build $Build`" --target $TargetRef$draftFlag --repo $RepoOwner/$RepoName"
            Write-Host "    [dry-run] gh release upload $Tag `"$ZipPath`" `"$ShaPath`" --repo $RepoOwner/$RepoName --clobber"
        } else {
            & gh release view $Tag --repo "$RepoOwner/$RepoName" *> $null
            if ($LASTEXITCODE -ne 0) {
                $createArgs = @(
                    'release', 'create', $Tag,
                    '--repo', "$RepoOwner/$RepoName",
                    '--title', "FiSH_11 $Version",
                    '--notes', "FiSH_11 $Version - build $Build ($Commit)",
                    '--target', $TargetRef
                )
                if (-not $Publish) { $createArgs += '--draft' }
                & gh @createArgs
                if ($LASTEXITCODE -ne 0) { Fail "gh release create failed for $Tag" }
            }
            & gh release upload $Tag $ZipPath $ShaPath --repo "$RepoOwner/$RepoName" --clobber
            if ($LASTEXITCODE -ne 0) { Fail "gh release upload failed for $Tag" }
        }
    } elseif ($GithubToken) {
        Write-Step "uploading with the GitHub REST API to $Tag"

        if ($DryRun) {
            Write-Host "    [dry-run] GET  https://api.github.com/repos/$RepoOwner/$RepoName/releases/tags/$Tag"
            Write-Host "    [dry-run] POST https://api.github.com/repos/$RepoOwner/$RepoName/releases (if missing)"
            Write-Host "    [dry-run] POST <upload_url>?name=$(Split-Path $ZipPath -Leaf)"
            Write-Host "    [dry-run] POST <upload_url>?name=$(Split-Path $ShaPath -Leaf)"
        } else {
            $headers = @{
                Authorization         = "Bearer $GithubToken"
                Accept                = 'application/vnd.github+json'
                'X-GitHub-Api-Version' = '2022-11-28'
            }
            $api = "https://api.github.com/repos/$RepoOwner/$RepoName"
            $release = $null
            try {
                $release = Invoke-RestMethod "$api/releases/tags/$Tag" -Headers $headers -Method Get
            } catch {
                $release = $null
            }
            if (-not $release) {
                $body = @{
                    tag_name         = $Tag
                    target_commitish = $TargetRef
                    name             = "FiSH_11 $Version"
                    body             = "FiSH_11 $Version - build $Build ($Commit)"
                    draft            = (-not $Publish)
                } | ConvertTo-Json
                $release = Invoke-RestMethod "$api/releases" -Headers $headers -Method Post `
                    -Body $body -ContentType 'application/json'
            }

            $uploadUrl = $release.upload_url -replace '\{.*\}', ''
            foreach ($asset in @(
                @{ Path = $ZipPath; Type = 'application/zip' },
                @{ Path = $ShaPath; Type = 'text/plain' }
            )) {
                $name = [uri]::EscapeDataString((Split-Path $asset.Path -Leaf))
                Invoke-RestMethod "$uploadUrl?name=$name" -Headers $headers -Method Post `
                    -InFile $asset.Path -ContentType $asset.Type | Out-Null
                Write-Ok "uploaded $(Split-Path $asset.Path -Leaf)"
            }
        }
    } else {
        Fail "no GitHub credentials: run 'gh auth login' or set `$env:GITHUB_TOKEN"
    }

    Write-Step 'done'
    Write-Ok "release: $releaseUrl"
}
finally {
    Pop-Location
}
