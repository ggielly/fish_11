#Requires -Version 5.1
<#
.SYNOPSIS
    Build, package and upload a FiSH_11 release.

.DESCRIPTION
    One script for the whole release pipeline:
      1. resolve the version (Cargo.toml) and the build number (git commit count)
      2. optional checks (rustfmt, tests)
      3. compile the workspace for the mIRC target and the cross targets
         (Linux glibc/musl, macOS and FreeBSD: shared library, CLI and bot)
      4. stage the distributable files under a fish_11/ sub-folder (extract into the
         mIRC folder to create mIRC/fish_11/) including the bot and every OS
         binary, then zip them with an explicit version+build name:
         FiSH_11-v<version>-build<build>-windows-i686[-debug].zip
      5. write a SHA-256 checksum and build one zip per platform
      6. upload the assets to the GitHub release v<version> (created as a
         draft when it does not exist)
      7. upload the per-platform zips to the GitLab generic package registry

    GitHub upload uses the GitHub CLI (`gh`) when it is installed and
    authenticated, otherwise the REST API with $env:GITHUB_TOKEN. GitLab
    upload runs when a project id and token are available
    (-GitLabProjectId / $env:GITLAB_PROJECT_ID and $env:GITLAB_TOKEN).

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

.PARAMETER Profile
    Cargo build profile: release (default) or debug (packaged with a -debug suffix).

.PARAMETER LinuxTargets
    Rust Linux targets to build (default: x86_64-unknown-linux-gnu and
    x86_64-unknown-linux-musl).

.PARAMETER MacTargets
    Rust macOS targets to build (default: x86_64-apple-darwin). On Windows/Linux
    cross-compilation cargo-zigbuild uses a macOS SDK (downloaded automatically
    into the cargo-zigbuild cache when missing; override with FISH11_MACOS_SDK or
    SDKROOT).

.PARAMETER FreeBsdTargets
    Rust FreeBSD targets to build (default: x86_64-unknown-freebsd).

.PARAMETER SkipLinux / SkipMac / SkipFreeBsd
    Do not build or package the artifacts for that OS family.

.PARAMETER NoUpload
    Only build and package; print the upload commands.

.PARAMETER DryRun
    Print the GitHub commands instead of running them.

.PARAMETER Publish
    Create the GitHub release published instead of as a draft.

.PARAMETER GitLabUrl
    GitLab instance URL, e.g. https://gitlab.com (default: $env:CI_SERVER_URL
    when running in GitLab CI, else https://gitlab.com).

.PARAMETER GitLabProjectId
    GitLab project id or URL-encoded path (e.g. 42 or mygroup%2Ffish_11).
    Defaults to $env:GITLAB_PROJECT_ID. Uploads are skipped when empty.

.PARAMETER GitLabToken
    GitLab personal/project access token with api scope.
    Defaults to $env:GITLAB_TOKEN.

.PARAMETER SkipGitLab / SkipGitHub
    Do not upload to that service.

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
    [string[]]$LinuxTargets = @('x86_64-unknown-linux-gnu', 'x86_64-unknown-linux-musl'),
    [string[]]$MacTargets = @('x86_64-apple-darwin'),
    [string[]]$FreeBsdTargets = @('x86_64-unknown-freebsd'),
    [ValidateSet('release', 'debug')]
    [string]$Profile = 'release',
    [string]$RepoOwner = 'ggielly',
    [string]$RepoName = 'fish_11',
    [string]$GithubToken = $env:GITHUB_TOKEN,
    [string]$GitLabUrl = $(if ($env:CI_SERVER_URL) { $env:CI_SERVER_URL } else { 'https://gitlab.com' }),
    [string]$GitLabProjectId = $env:GITLAB_PROJECT_ID,
    [string]$GitLabToken = $env:GITLAB_TOKEN,
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$SkipLinux,
    [switch]$SkipMac,
    [switch]$SkipFreeBsd,
    [switch]$SkipGitLab,
    [switch]$SkipGitHub,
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

function Find-Zig {
    $zig = Get-Command zig -ErrorAction SilentlyContinue
    if ($zig) { return $zig.Source }
    $py = Get-Command python -ErrorAction SilentlyContinue
    if ($py) {
        $candidate = (& $py.Source -c "import ziglang, os; print(os.path.join(os.path.dirname(ziglang.__file__), 'zig.exe' if os.name == 'nt' else 'zig'))" 2>$null)
        if ($LASTEXITCODE -eq 0 -and $candidate) {
            $candidate = ($candidate | Select-Object -First 1).Trim()
            if ($candidate -and (Test-Path $candidate)) {
                $dir = Split-Path -Parent $candidate
                if ($env:PATH -notlike "*$dir*") { $env:PATH = "$dir;$env:PATH" }
                return $candidate
            }
        }
    }
    return $null
}

function Ensure-Zig {
    if (Find-Zig) { return }
    Write-Step 'installing ziglang (python -m pip install --user ziglang) for cross-compilation'
    & python -m pip install --user ziglang
    if ($LASTEXITCODE -ne 0) { Fail 'cannot install ziglang; install zig manually and add it to PATH' }
    if (-not (Find-Zig)) { Fail 'zig was installed but zig executable was not found' }
}

function Ensure-CargoZigbuild {
    if (Get-Command cargo-zigbuild -ErrorAction SilentlyContinue) { return }
    Write-Step 'installing cargo-zigbuild for cross-compilation'
    & cargo install cargo-zigbuild --locked
    if ($LASTEXITCODE -ne 0) { Fail 'cannot install cargo-zigbuild' }
}

function Get-MacSdk {
    if ($env:FISH11_MACOS_SDK -and (Test-Path $env:FISH11_MACOS_SDK)) { return $env:FISH11_MACOS_SDK }
    if ($env:SDKROOT) {
        $candidate = Join-Path $env:SDKROOT 'MacOSX.sdk'
        if (Test-Path $candidate) { return $candidate }
        if (Test-Path (Join-Path $env:SDKROOT 'System')) { return $env:SDKROOT }
    }
    $cache = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'cargo-zigbuild\MacOSX.sdk'
    } else {
        Join-Path $HOME '.cache/cargo-zigbuild/MacOSX.sdk'
    }
    if (Test-Path $cache) { return $cache }
    return $null
}

function Ensure-MacSdk {
    $sdk = Get-MacSdk
    if ($sdk) { return $sdk }
    $cacheRoot = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'cargo-zigbuild'
    } else {
        Join-Path $HOME '.cache/cargo-zigbuild'
    }
    $sdk = Join-Path $cacheRoot 'MacOSX.sdk'
    $url = 'https://github.com/joseluisq/macosx-sdks/releases/download/13.3/MacOSX13.3.sdk.tar.xz'
    $archive = Join-Path $cacheRoot 'MacOSX13.3.sdk.tar.xz'
    New-Item -ItemType Directory -Force -Path $cacheRoot | Out-Null
    Write-Step "downloading macOS SDK 13.3 for cross-compilation"
    if (Get-Command curl.exe -ErrorAction SilentlyContinue) {
        & curl.exe -L --fail --retry 3 -o $archive $url
    } else {
        & curl -L --fail --retry 3 -o $archive $url
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $archive)) { Fail 'cannot download macOS SDK' }
    if ($IsWindowsHost) {
        $extractor = @'
import os, sys, tarfile
archive, dest = sys.argv[1], sys.argv[2]
with tarfile.open(archive, "r:xz") as tf:
    for m in tf.getmembers():
        try:
            try:
                tf.extract(m, dest, filter="tar")
            except TypeError:
                tf.extract(m, dest)
        except Exception:
            pass
old = os.path.join(dest, "MacOSX13.3.sdk")
new = os.path.join(dest, "MacOSX.sdk")
if os.path.isdir(old):
    if os.path.isdir(new):
        import shutil
        shutil.rmtree(new)
    os.rename(old, new)
if not os.path.isdir(new):
    raise SystemExit("macOS SDK extraction failed")
'@
        $extractorPath = Join-Path $cacheRoot 'extract-macos-sdk.py'
        Set-Content -Path $extractorPath -Value $extractor -Encoding ASCII
        & python $extractorPath $archive $cacheRoot
        if ($LASTEXITCODE -ne 0) { Fail 'cannot extract macOS SDK' }
    } else {
        & tar -xJf $archive -C $cacheRoot
        if ($LASTEXITCODE -ne 0) { Fail 'cannot extract macOS SDK' }
        $oldSdk = Join-Path $cacheRoot 'MacOSX13.3.sdk'
        if (Test-Path $oldSdk) {
            if (Test-Path $sdk) { Remove-Item $sdk -Recurse -Force }
            Move-Item $oldSdk $sdk
        }
    }
    Remove-Item $archive -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path $sdk)) { Fail "macOS SDK missing after extraction: $sdk" }
    return $sdk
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
    $ProfileDir = if ($Profile -eq 'debug') { 'debug' } else { 'release' }
    $ProfileSuffix = if ($Profile -eq 'debug') { '-debug' } else { '' }
    $PackageBase = "FiSH_11-v$Version-build$Build-$Platform$ProfileSuffix"
    $DistDir = Join-Path $Root 'dist'
    $StageDir = Join-Path $DistDir $PackageBase
    $ZipPath = Join-Path $DistDir "$PackageBase.zip"
    $ShaPath = "$ZipPath.sha256"
    $TargetRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'target' }
    $ReleaseDir = Join-Path $TargetRoot "$Target\$ProfileDir"
    $IsWindowsHost = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
    $IsMacHost = $false
    if (-not $IsWindowsHost) {
        $unameS = (& uname -s 2>$null)
        $IsMacHost = ($unameS -eq 'Darwin')
    }
    $CrossTargets = @()
    if (-not $SkipLinux) { $CrossTargets += $LinuxTargets }
    if (-not $SkipMac) { $CrossTargets += $MacTargets }
    if (-not $SkipFreeBsd) { $CrossTargets += $FreeBsdTargets }

    Write-Step "FiSH_11 $Version (build $Build, commit $Commit, profile $Profile, target $Target)"

    # ------------------------------------------------------------- toolchain
    $installedTargets = (& rustup target list --installed 2>$null)
    $wantedTargets = @($Target) + $CrossTargets
    foreach ($rt in $wantedTargets) {
        if ($installedTargets -notcontains $rt) {
            Write-Step "installing Rust target $rt"
            & rustup target add $rt
            if ($LASTEXITCODE -ne 0) { Fail "cannot install target $rt" }
        }
    }
    $needsZig = $false
    foreach ($ct in $CrossTargets) {
        if ($IsWindowsHost -or $ct -match '(apple-darwin|freebsd)$') { $needsZig = $true }
    }
    if ($needsZig) {
        Ensure-CargoZigbuild
        Ensure-Zig
    }
    $MacSdk = $null
    if (-not $SkipMac -and $MacTargets.Count -gt 0 -and -not $IsMacHost) {
        $MacSdk = Ensure-MacSdk
        Write-Ok "macOS SDK: $MacSdk"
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
    $cargoProfileArgs = @()
    if ($Profile -eq 'release') { $cargoProfileArgs += '--release' }
    if (-not $SkipBuild) {
        Write-Step "building the workspace in $Profile mode ($Target)"
        & cargo build @cargoProfileArgs --workspace --target $Target
        if ($LASTEXITCODE -ne 0) { Fail "$Profile build failed" }

        foreach ($lt in $CrossTargets) {
            Write-Step "building $Profile artifacts ($lt)"
            if ($lt -like '*-musl') {
                $pkgArgs = @('--package', 'fish_11_cli', '--package', 'fish_11_bot')
            } else {
                $pkgArgs = @('--package', 'fish_11', '--package', 'fish_11_cli', '--package', 'fish_11_bot')
            }
            $useZig = $IsWindowsHost -or ($lt -match '(apple-darwin|freebsd)$' -and -not $IsMacHost) -or ($lt -match 'freebsd$' -and $IsMacHost)
            if ($useZig -and -not ($IsMacHost -and $lt -match 'apple-darwin$')) {
                $oldSdk = $env:SDKROOT
                if ($lt -match 'apple-darwin$' -and $MacSdk) { $env:SDKROOT = $MacSdk }
                & cargo zigbuild --locked @cargoProfileArgs --target $lt @pkgArgs
                $buildRc = $LASTEXITCODE
                if ($lt -match 'apple-darwin$') {
                    if ($null -eq $oldSdk) { Remove-Item Env:SDKROOT -ErrorAction SilentlyContinue } else { $env:SDKROOT = $oldSdk }
                }
            } else {
                & cargo build --locked @cargoProfileArgs --target $lt @pkgArgs
                $buildRc = $LASTEXITCODE
            }
            if ($buildRc -ne 0) { Fail "$Profile build failed ($lt)" }
        }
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
        @{ Src = Join-Path $ReleaseDir 'fish_11_cli.exe'; Dest = 'fish_11_cli.exe' },
        @{ Src = Join-Path $ReleaseDir 'fish_11_bot.exe'; Dest = 'fish_11_bot.exe' }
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
    Copy-Item (Join-Path $Root 'fish_11_bot\fish_11_bot.toml.example') $PkgDir -Force
    if (Test-Path (Join-Path $Root 'docs\FISH_11_BOT.md')) {
        Copy-Item (Join-Path $Root 'docs\FISH_11_BOT.md') $PkgDir -Force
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

    foreach ($lt in $CrossTargets) {
        $ltReleaseDir = Join-Path $TargetRoot "$lt\$ProfileDir"
        $arch = ($lt -split '-')[0]
        if ($lt -like '*-musl') {
            $folderName = "linux-$arch-musl"
        } elseif ($lt -like '*-apple-darwin') {
            $folderName = "macos-$arch"
        } elseif ($lt -like '*-freebsd') {
            $folderName = "freebsd-$arch"
        } else {
            $folderName = "linux-$arch"
        }
        $osDir = Join-Path $PkgDir $folderName
        New-Item -ItemType Directory -Force -Path $osDir | Out-Null
        if ($lt -like '*-musl') {
            $osFiles = @('fish_11_bot', 'fish_11_cli')
        } elseif ($lt -like '*-apple-darwin') {
            $osFiles = @('libfish_11.dylib', 'fish_11_cli', 'fish_11_bot')
        } else {
            $osFiles = @('libfish_11.so', 'fish_11_cli', 'fish_11_bot')
        }
        foreach ($name in $osFiles) {
            $src = Join-Path $ltReleaseDir $name
            if (-not (Test-Path $src)) { Fail "missing cross artifact $src" }
            Copy-Item $src (Join-Path $osDir $name) -Force
            Write-Ok "fish_11/$folderName/$name"
        }
        Copy-Item (Join-Path $Root 'fish_11_bot\fish_11_bot.toml.example') $osDir -Force
        if (Test-Path (Join-Path $Root 'docs\FISH_11_BOT.md')) {
            Copy-Item (Join-Path $Root 'docs\FISH_11_BOT.md') $osDir -Force
        }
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
Profile    : $Profile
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
- fish_11_bot.exe      FCEP-2 IRC bot (Windows x86 static)
- fish_11_bot.toml.example  bot configuration template
- FISH_11_BOT.md       bot documentation
- fish_10.mrc          legacy FiSH 10 script (standalone only)
- fish_10.dll          legacy FiSH 10 crypto DLL
- fish_inject.dll      legacy FiSH 10 injector DLL
- libcrypto-3.dll      OpenSSL runtime required by fish_10.dll
- libcrypto-legacy.dll OpenSSL legacy provider for FiSH 10 Blowfish
- blow.ini-EXAMPLE     legacy FiSH 10 key file template

Cross-platform binaries
-----------------------
- fish_11/linux-x86_64/       glibc x86_64: libfish_11.so, fish_11_cli, fish_11_bot
- fish_11/linux-x86_64-musl/  static musl x86_64: fish_11_bot, fish_11_cli
- fish_11/macos-x86_64/       macOS x86_64: libfish_11.dylib, fish_11_cli, fish_11_bot
- fish_11/freebsd-x86_64/     FreeBSD x86_64: libfish_11.so, fish_11_cli, fish_11_bot
  (chmod +x the binaries after extracting on Linux/macOS/FreeBSD; see FISH_11_BOT.md)

Keychain
--------
- /fish11_init [password] creates fish_11\fish_11_keystore.ini and initializes the keychain
- /fish11_unlock [password] unlocks it, /fish11_lock locks it
- /fish11_masterkey_status shows status and the keystore path
- Legacy FiSH 10 keys remain in %APPDATA%\mIRC\blowfish.ini (or fish_11\blow.ini)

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
profile=$Profile
rustc=$rustcVersion
cross_targets=$(if ($CrossTargets.Count -eq 0) { 'skipped' } else { $CrossTargets -join ',' })
"@ | Out-File -FilePath (Join-Path $PkgDir 'BUILD_INFO.txt') -Encoding ASCII

    Write-Step 'creating the archive'
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    Compress-Archive -Path (Join-Path $StageDir '*') -DestinationPath $ZipPath
    $hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
    "$hash  $(Split-Path $ZipPath -Leaf)" | Out-File -FilePath $ShaPath -Encoding ASCII

    $sizeMb = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
    Write-Ok "$ZipPath ($sizeMb MB)"
    Write-Ok "sha256 $hash"

    # ------------------------------------------- per-architecture archives
    Write-Step 'creating the per-architecture archives'
    $PerArchDir = Join-Path $DistDir 'per-arch'
    if (Test-Path $PerArchDir) { Remove-Item $PerArchDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $PerArchDir | Out-Null
    $ArchZips = @()

    # Windows/mIRC package: everything in fish_11\ except the cross-platform folders
    $winStage = Join-Path $PerArchDir 'stage-windows-i686-mirc'
    $winInner = Join-Path $winStage 'fish_11'
    New-Item -ItemType Directory -Force -Path $winInner | Out-Null
    Get-ChildItem $PkgDir -Force | Where-Object { $_.Name -notmatch '^(linux|macos|freebsd)-' } |
        ForEach-Object { Copy-Item $_.FullName $winInner -Recurse -Force }
    $winZip = Join-Path $PerArchDir "FiSH_11-v$Version-build$Build-windows-i686-mirc$ProfileSuffix.zip"
    if (Test-Path $winZip) { Remove-Item $winZip -Force }
    Compress-Archive -Path (Join-Path $winStage '*') -DestinationPath $winZip
    Remove-Item $winStage -Recurse -Force
    $ArchZips += @{ Path = $winZip; Platform = 'windows-i686-mirc' }
    Write-Ok (Split-Path $winZip -Leaf)

    foreach ($folderName in @(
        'linux-x86_64',
        'linux-x86_64-musl',
        'macos-x86_64',
        'freebsd-x86_64'
    )) {
        $srcDir = Join-Path $PkgDir $folderName
        if (-not (Test-Path $srcDir)) { continue }
        $stage = Join-Path $PerArchDir "stage-$folderName"
        $inner = Join-Path $stage 'fish_11'
        New-Item -ItemType Directory -Force -Path $inner | Out-Null
        Copy-Item $srcDir (Join-Path $inner $folderName) -Recurse -Force
        $archZip = Join-Path $PerArchDir "FiSH_11-v$Version-build$Build-$folderName$ProfileSuffix.zip"
        if (Test-Path $archZip) { Remove-Item $archZip -Force }
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archZip
        Remove-Item $stage -Recurse -Force
        $ArchZips += @{ Path = $archZip; Platform = $folderName }
        Write-Ok (Split-Path $archZip -Leaf)
    }

    Remove-Item $StageDir -Recurse -Force

    # ---------------------------------------------------------------- upload
    if ($NoUpload) {
        Write-Step 'upload skipped (-NoUpload)'
        Write-Host "    gh release upload $Tag `"$ZipPath`" `"$ShaPath`" --repo $RepoOwner/$RepoName --clobber"
        Write-Host "    GitLab: PUT $GitLabUrl/api/v4/projects/<project>/packages/generic/fish_11/$Version-build$Build$ProfileSuffix/<zip>"
        exit 0
    }

    $releaseUrls = @()
    $gitlabUploaded = $false

    # ---------------------------------------------------------------- GitLab
    if ($SkipGitLab) {
        Write-Warn 'GitLab upload skipped (-SkipGitLab)'
    } elseif (-not $GitLabProjectId -or -not $GitLabToken) {
        Write-Warn 'GitLab upload skipped: pass -GitLabProjectId (or set GITLAB_PROJECT_ID) and GITLAB_TOKEN'
    } else {
        Write-Step "uploading the per-architecture archives to GitLab project $GitLabProjectId"
        $packageVersion = "$Version-build$Build$ProfileSuffix"
        # Accept a numeric id, a raw path (group/project) or an already
        # URL-encoded path (group%2Fproject).
        $project = if ($GitLabProjectId -match '%') {
            $GitLabProjectId
        } else {
            [uri]::EscapeDataString($GitLabProjectId)
        }
        $apiBase = "$($GitLabUrl.TrimEnd('/'))/api/v4/projects/$project"
        $gitlabHeaders = @{ 'PRIVATE-TOKEN' = $GitLabToken }

        if ($DryRun) {
            foreach ($archZip in $ArchZips) {
                $fileName = [uri]::EscapeDataString((Split-Path $archZip.Path -Leaf))
                Write-Host "    [dry-run] PUT $apiBase/packages/generic/fish_11/$packageVersion/$fileName"
            }
        } else {
            $projectInfo = $null
            try {
                $projectInfo = Invoke-RestMethod -Uri $apiBase -Headers $gitlabHeaders -Method Get
            } catch {
                Write-Warn "could not query the GitLab project: $($_.Exception.Message)"
            }

            foreach ($archZip in $ArchZips) {
                $fileName = Split-Path $archZip.Path -Leaf
                $encodedName = [uri]::EscapeDataString($fileName)
                $uploadUri = "$apiBase/packages/generic/fish_11/$packageVersion/$encodedName"
                try {
                    Invoke-RestMethod -Uri $uploadUri -Method Put -Headers $gitlabHeaders `
                        -InFile $archZip.Path -ContentType 'application/zip' | Out-Null
                    Write-Ok "GitLab: $fileName"
                    $gitlabUploaded = $true
                } catch {
                    Fail "GitLab upload failed for ${fileName}: $($_.Exception.Message)"
                }
            }

            if ($projectInfo -and $projectInfo.web_url) {
                $releaseUrls += "$($projectInfo.web_url)/-/packages"
            } else {
                $releaseUrls += "$($GitLabUrl.TrimEnd('/')) (Generic package registry: fish_11/$packageVersion)"
            }
        }
    }

    # ---------------------------------------------------------------- GitHub
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    $ghReady = $false
    if ($gh) {
        & gh auth status *> $null
        $ghReady = ($LASTEXITCODE -eq 0)
    }
    $githubConfigured = $ghReady -or [bool]$GithubToken

    if ($SkipGitHub) {
        Write-Warn 'GitHub upload skipped (-SkipGitHub)'
    } elseif (-not $githubConfigured -and $gitlabUploaded) {
        Write-Warn 'GitHub upload skipped: no GitHub credentials (GitLab upload succeeded)'
    } else {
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

        $releaseUrls += "https://github.com/$RepoOwner/$RepoName/releases/tag/$Tag"
    }

    Write-Step 'done'
    foreach ($url in $releaseUrls) { Write-Ok "release: $url" }

}
finally {
    Pop-Location
}
