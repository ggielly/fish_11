# FiSH_11, a modern IRC encryption

[![CI](https://github.com/ggielly/fish_11/workflows/Build%20and%20Release/badge.svg)](https://github.com/ggielly/fish_11/actions)
[![Release](https://img.shields.io/github/v/release/ggielly/fish_11)](https://github.com/ggielly/fish_11/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

FiSH_11 is an IRC encryption plugin/addon written in Rust. It provides strong end-to-end encryption for both private messages and multi-user channels, built on [X25519](https://en.wikipedia.org/wiki/Curve25519), [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) (FIPS 203) for post-quantum protection, [ChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305) and HKDF-SHA256. The message is also hidden with [ElligatorSwift](https://elligator.org/).

Its primary focus is the mIRC client for Windows (with WinSock DLL hooks for transparent operation, c0z it's fun), with cross-platform libraries and a CLI for Linux. 

NEW ! Channel encryption now uses ([MLS / RFC 9420](https://datatracker.ietf.org/doc/rfc9420/)) in a FCEP-2.1 (ML-KEM-1024 / ML-DSA-87) implementation.

## Features

### DLL

- [x] DLL loading in mIRC : core encryption library (`fish_11_core`, `fish_11_dll`) fully loaded
- [x] DLL loading in mIRC : Windows `WinSock` hooking for transparent operation (`fish_11_inject`) : hook all `SSL_Read` and `SSL_Write` silently

### mIRC client

- [x] Right click on a user => key exchange => encrypt/decrypt private messages
- [x] Hybrid post-quantum key exchange : X25519 + ML-KEM-768 (HKX-1), with automatic X25519 fallback when the peer does not support it
- [x] Configuration persistence and key management (`fish_11.ini`)
- [x] Encrypted key storage protected by a master password
- [x] Topic encryption with a manual password
- [x] FCEP-2 channel encryption based on [MLS / RFC 9420](https://datatracker.ietf.org/doc/rfc9420/), multi-user
- [x] Channel member lifecycle : automatic re-keying on PART/QUIT/KICK (and optionally on JOIN), manual `/fish11_rekey` - see [docs/CHANNEL_MEMBER_LIFECYCLE.md](./docs/CHANNEL_MEMBER_LIFECYCLE.md)
- [x] BNC (bouncer) support : bouncer detection, network override and playback normalization - see [docs/BNC_SUPPORT.md](./docs/BNC_SUPPORT.md)

### Other OS binary

- [x] Cross compilation
- [x] Generate `.so` (Linux/FreeBSD) and `.dylib` (macOS) files
- [x] CLI on Windows/Linux/macOS/FreeBSD calling the `.dll`/`.so`/`.dylib` library transparently

### Encryption

- [x] X25519 elliptic-curve key exchange
- [x] ML-KEM-768 (FIPS 203) post-quantum KEM
- [x] Hybrid key exchange HKX-1 : HKDF-SHA256 over `X25519 || ML-KEM-768`, with transcript binding - see [docs/PQC_HYBRID.md](./docs/PQC_HYBRID.md)
- [x] ChaCha20-Poly1305 authenticated encryption
- [x] HKDF-SHA256 key derivation
- [x] SHA-256 key fingerprinting for verification
- [x] Memory zeroization and other security hardening
- [x] Session key expiration/TTL management : automatic expiration of exchange keys after a configurable interval (default 24h)
- [x] FCEP-2 channel encryption (MLS / RFC 9420)
- [x] Legacy DH1080 + Blowfish (FiSH 10) compatibility
- [x] `ElligatorSwift` : improve furtivity over the X25519 key exchange with automatic detection, see [docs/ELLIGATOR.md](./docs/ELLIGATOR.md)

### Tooling

- [x] `fish_11_cli` command-line interface for testing and integration
- [x] Fuzzing integration : `cargo-fuzz` (`libFuzzer`) targets for parsing and cryptographic functions
- [x] Cross-platform `fish_11_core` library with stable C APIs for integration on Linux and other systems
- [x] Refactored logging engine for `fish_11_core`, `fish_11_dll` and `fish_11_inject`
- [x] GitHub Actions CI/CD : build, security audit and tagging
- [x] Unified release script : build, package (version + build number) and upload to GitHub - `scripts/release.ps1`

### Current limitations

- The injection DLL is Windows-only and specific to 32-bit mIRC.
- The `fish_11_core` library is portable, but the `fish_11_dll` wrapper contains Windows-specific FFI code.
- The hybrid exchange needs both clients to speak HKX-1; otherwise the X25519 exchange is used.
- IRC metadata (nicknames, channel, timing, message length) is not hidden.

## Documentation

- **[Project structure](./docs/PROJECT_STRUCTURE.md)** : an overview of the different crates and their roles
- **[Installation guide](./docs/INSTALLATION.md)** : how to install pre-built binaries or build from source
- **[Features](./docs/FEATURES.md)** : a list of core cryptographic, security, and integration features
- **[How it works](./fish_11_inject/README.md)** : an explanation of the message interception via DLL injection
- **[Security model](./docs/SECURITY.md)** : details on key storage and security features (todo)

### Technical references

- **[DLL API reference](./docs/API_REFERENCE.md)**: a detailed reference for all functions exported by the DLL.
- **[CLI reference](./docs/CLI_REFERENCE.md)**: guide for the command-line interface tool.
- **[FCEP-2 protocol](./docs/FCEP-2_DRAFT.txt)**: technical details of the MLS-based channel encryption protocol.
- **[FCEP-2 implementation notes](./docs/FCEP-2_IMPLEMENTATION.md)**: architecture, DLL exports and testing of the FCEP-2 integration.
- **[Channel member lifecycle](./docs/CHANNEL_MEMBER_LIFECYCLE.md)**: re-keying on member departure/join and its settings.
- **[BNC support](./docs/BNC_SUPPORT.md)**: bouncer detection, network override and playback normalization.
- **[Elligator2 stealth encoding](./docs/ELLIGATOR.md)**: uniform-looking X25519 public keys and the `X25519_ES:` token.
- **[Hybrid post-quantum key exchange](./docs/PQC_HYBRID.md)**: HKX-1 (X25519 + ML-KEM-768), wire format and usage.
- **[Fuzzing guide](./fuzz/README.md)**: instructions for running security fuzz tests (requires Linux/WSL).

## Contributing

[Contributing](./CONTRIBUTING.md) and help are welcome !

Reporting issues or feature requests is done on GitHub.

## License

FiSH_11 is free and open source, released under the GNU GPL v3 [License](./LICENSE). You can inspect, modify, and redistribute it freely as long as derivative works remain open source !
