# Installation
This guide covers how to install FiSH-11, either from pre-compiled binaries or by building from source.

## Windows Binaries Installation (Recommended)

FiSH_11 is installed in its own sub-folder so it does not clutter the mIRC
directory and does not collide with a legacy FiSH 10 installation.

1. Download the latest release from the [GitHub Releases](https://github.com/ggielly/fish_11/releases) page.
2. Unzip the archive directly into your mIRC directory (the folder containing
   `mirc.exe`). The archive contains a single `fish_11\` folder and extracts to
   `mIRC\fish_11\`:
    - `fish_11.dll` (core encryption library)
    - `fish_11_inject.dll` (WinSock hooking library)
    - `fish_11_cli.exe` (command-line testing tool)
    - `fish_11_bot.exe` (FCEP-2 IRC bot, Windows x86 static build)
    - `fish_11_bot.toml.example`, `FISH_11_BOT.md` (bot sample config and documentation)
    - `fish_11.mrc` (mIRC script interface)
    - `fish_11.ini.example` (configuration template)
    - `assets\icons\` (toolbar/switchbar padlock icons)
    - `fish_10.mrc`, `fish_10.dll`, `fish_inject.dll`, `libcrypto-3.dll`,
      `libcrypto-legacy.dll`,
      `blow.ini-EXAMPLE`, `README.BLOWINI` (bundled legacy FiSH 10 files,
      standalone use only)
    - `INSTALL.txt`, `INSTALLATION.md`, `README.md`, `LICENSE`
    - `linux-x86_64/` (`libfish_11.so`, `fish_11_cli`, `fish_11_bot` - glibc)
    - `linux-x86_64-musl/` (static `fish_11_cli` and `fish_11_bot`)
    - `macos-x86_64/` (`libfish_11.dylib`, `fish_11_cli`, `fish_11_bot`)
    - `freebsd-x86_64/` (`libfish_11.so`, `fish_11_cli`, `fish_11_bot`)
3. In mIRC, **remove any old `fish_10.mrc` / `fish_11.mrc` entry** from the
   scripts list (Alt+R -> Scripts tab, select and Delete), then load the new
   script:
   ```
   /load -rs fish_11\fish_11.mrc
   ```
4. Optional: copy `fish_11\fish_11.ini.example` to `fish_11\fish_11.ini` and
   adjust it. The DLL creates `fish_11\fish_11.ini` automatically on first run,
   so never overwrite an existing one.
5. The DLLs are loaded automatically by the script in the correct order. From
   this version, the script looks for its DLLs and configuration in
   `<mIRC folder>\fish_11\`; a flat layout (DLLs directly in the mIRC folder)
   is still accepted as a fallback.

### Windows installer (NSIS)

Each release also ships `FiSH_11-v<version>-build<build>-windows-i686-setup.exe`.
The installer:

- detects the mIRC installation folder (mIRC uninstall registry entry, then
  `%ProgramFiles(x86)%\mIRC`, `%LOCALAPPDATA%\mIRC`, ...) and lets you change it;
- copies the whole `fish_11\` package into that folder;
- registers an uninstaller in *Apps & features* (the uninstaller keeps
  `fish_11.ini`, the keychain and `blowfish.ini` unless you explicitly ask to
  delete them).

After installation, load the script in mIRC with `/load -rs fish_11\fish_11.mrc`.

### Keychain and configuration files

With the new layout everything lives in `<mIRC folder>\fish_11\`:

- `fish_11.ini`: main configuration (encrypted if the keychain is unlocked);
- `fish_11_keystore.ini`: password-encrypted master keystore (salt + verifier)
  used by the keychain. It is created on first `/fish11_init` and kept in the
  same directory as `fish_11.ini`;
- legacy FiSH 10 keys used by the legacy DLL loader are stored separately in
  `%APPDATA%\mIRC\blowfish.ini` (old bundled `fish_10.mrc` uses `blow.ini` in
  `fish_11\`).

Useful mIRC commands:

- `/fish11_init [password]` - create/initialize `fish_11_keystore.ini`
  (required once before unlocking if no keystore exists);
- `/fish11_unlock [password]` - unlock the keychain;
- `/fish11_lock` - lock it;
- `/fish11_masterkey_status` - show status and the keystore path
  (`present`/`missing`).

If `/fish11_masterkey_status` says `locked` with `keystore ... missing`, no
keystore file exists yet: run `/fish11_init`. The old flat installation kept
the same file in the mIRC root (`<mIRC folder>\fish_11_keystore.ini`); the new
script looks only in `fish_11\`, so an obsolete root keystore can be deleted
without affecting the new folder layout.

### Legacy FiSH 10 compatibility

FiSH_10 support exists at two levels:

- **Script-level compatibility (active)** - `fish_11.mrc` encrypts/decrypts
  legacy `+OK` Blowfish messages and handles DH1080 exchanges through the
  `FiSH10_*` exports of `fish_11.dll` (`/fish10_setkey`, `/fish10_keyx`, ...).
  It uses the legacy `blowfish.ini` key store.
- **Inject-level legacy engine (incomplete)** - `fish10_engine.rs` is compiled
  into `fish_11.dll`, but `register_engine()` only registers the FiSH_11 engine
  with `fish_11_inject.dll`; the FiSH 10 engine is never registered, so
  transparent in-stream FiSH 10 processing is not active. The bundled old
  `fish_10.dll` + `fish_inject.dll` + `fish_10.mrc` are therefore shipped in
  the `fish_11\` folder as a standalone classic implementation. The bundled
  `fish_10.mrc` loads its DLLs and `blow.ini` from its own folder
  (`$scriptdir`) and automatically disables itself when `fish_11.mrc` is
  loaded.

> **Important:** never load `fish_10.mrc` and `fish_11.mrc` at the same time.
> Both load a WinSock injector DLL; running the old `fish_inject.dll` together
> with the new `fish_11_inject.dll` crashes mIRC with a stack overflow
> (`0xC00000FD`). Use `fish_11.mrc` (which covers legacy FiSH 10) or
> `fish_10.mrc` alone for classic standalone use. If an old root-level
> `fish_10.mrc` is still listed in mIRC's scripts, the new `fish_11.mrc` detects
> it, refuses to load the second injector, and prints an error asking you to
> remove it from the script list (`Alt+R -> Scripts`).

### Bot (Windows + Linux)

The release archive also ships the FCEP-2 bot (`fish_11_bot`) for Windows and
Linux. On Windows run `fish_11\fish_11_bot.exe`; on Linux extract the archive,
`chmod +x fish_11/linux-x86_64/fish_11_bot` (or the static
`linux-x86_64-musl/fish_11_bot`) and run it from any directory. The bot reads
`fish_11_bot.toml` from the executable's folder (copy
`fish_11_bot.toml.example`) and writes `log/` and `data/` next to it. See
[FISH_11_BOT.md](./FISH_11_BOT.md).

## Building from Source

### Prerequisites

- **rust toolchain**: install via [rustup.rs](https://rustup.rs/).
- **windows**: MSVC Build Tools or Visual Studio. For 32-bit mIRC compatibility, you need the `i686-pc-windows-msvc` target.
- **linux**: `gcc` (host compiler) + `musl-tools` for the static musl bot;
  `gcc-mingw-w64-i686` for cross-compiling to Windows.
- **Cross-compilation** (Linux glibc/musl, macOS, FreeBSD): `cargo-zigbuild` +
  `zig`, installed automatically by `scripts/release.ps1` when missing, plus a
  macOS SDK for `x86_64-apple-darwin` (downloaded automatically into
  `cargo-zigbuild\MacOSX.sdk` when missing; override with `FISH11_MACOS_SDK` or
  `SDKROOT`). Rust targets used by the release:
  `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`,
  `x86_64-apple-darwin`, `x86_64-unknown-freebsd`.

### Windows Build Steps

```powershell
# Clone the repository
git clone https://github.com/ggielly/fish_11.git
cd fish_11

# Add 32-bit target for mIRC compatibility
rustup target add i686-pc-windows-msvc

# Build release version (32-bit)
cargo build --release --target i686-pc-windows-msvc --workspace

# Or build debug version (with full logging)
cargo build --target i686-pc-windows-msvc --workspace
```

Binaries will be located in `target/i686-pc-windows-msvc/release/` or `target/i686-pc-windows-msvc/debug/`.

### Linux Cross-compilation (for Windows DLLs)

```bash
# Install cross-compilation target
rustup target add i686-pc-windows-gnu

# Install mingw-w64 toolchain (example for Debian/Ubuntu)
sudo apt-get install gcc-mingw-w64-i686

# Build Windows DLLs from Linux
cargo build --target i686-pc-windows-gnu --release --workspace
```

### Linux Native Compilation

```bash
# Install the Linux targets used by releases
rustup target add x86_64-unknown-linux-gnu x86_64-unknown-linux-musl

# Build the shared library (.so), CLI and bot (glibc)
cargo build --locked --release --target x86_64-unknown-linux-gnu \
  -p fish_11 -p fish_11_cli -p fish_11_bot

# Build the static musl CLI and bot
cargo build --locked --release --target x86_64-unknown-linux-musl \
  -p fish_11_cli -p fish_11_bot
```

`./build-unified.sh` wraps the same native Linux/macOS/FreeBSD build (add
`--debug` for the debug profile). On Windows/PowerShell, `scripts/release.ps1`
installs the Rust targets (`x86_64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `x86_64-apple-darwin`, `x86_64-unknown-freebsd`)
plus `cargo-zigbuild`/zig and the macOS SDK if needed, cross-compiles
`libfish_11.so`/`libfish_11.dylib`, `fish_11_cli` and `fish_11_bot`, and
packages them in the release zip alongside the Windows artifacts under
`fish_11/linux-x86_64*`, `fish_11/macos-x86_64` and `fish_11/freebsd-x86_64`.

### Release, debug and per-OS options

```powershell
# Local release package: Windows + Linux (glibc/musl) + macOS + FreeBSD
.\scripts\build_release.ps1

# Local debug package (zip name gets a -debug suffix, artifacts come from target/*/debug)
.\scripts\build_debug.ps1

# Direct pipeline with options
.\scripts\release.ps1 -Profile debug -NoUpload -SkipTests
.\scripts\release.ps1 -SkipMac -SkipFreeBsd -NoUpload
.\scripts\release.ps1 -LinuxTargets @('x86_64-unknown-linux-gnu') -MacTargets @('x86_64-apple-darwin') -FreeBsdTargets @('x86_64-unknown-freebsd')
```

Parameters: `-Profile release|debug`, `-SkipLinux`, `-SkipMac`, `-SkipFreeBsd`,
`-LinuxTargets`, `-MacTargets`, `-FreeBsdTargets`, `-SkipBuild` and
`-SkipTests`. Note: if `-SkipBuild` is used, the cross artifacts must already
exist under `target/<target>/<release|debug>/` (or `$env:CARGO_TARGET_DIR`).

### Per-architecture archives

The release script also builds one zip per platform in `dist/per-arch/`:

- `FiSH_11-v<version>-build<build>-windows-i686-mirc.zip` (mIRC package: DLLs,
  scripts, Windows bot and legacy FiSH 10 files)
- `...-linux-x86_64.zip` (`libfish_11.so`, `fish_11_cli`, `fish_11_bot`)
- `...-linux-x86_64-musl.zip` (static musl CLI and bot)
- `...-macos-x86_64.zip` (`libfish_11.dylib`, CLI, bot)
- `...-freebsd-x86_64.zip` (`libfish_11.so`, CLI, bot)

The debug profile adds a `-debug` suffix. All of them are uploaded to the
GitHub release together with the combined all-platforms zip and its SHA-256
checksum (`gh release upload` or the REST API with `$env:GITHUB_TOKEN`). Use
`-NoUpload` to only build them locally.
