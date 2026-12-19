# FiSH_11, a modern IRC encryption (WiP)

[![CI](https://github.com/ggielly/fish_11/workflows/Build%20Release/badge.svg)](https://github.com/ggielly/fish_11/actions)
[![Release](https://github.com/ggielly/fish_11/workflows/Build%20Release/badge.svg)](https://github.com/ggielly/fish_11/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

FiSH_11 is an IRC encryption plugin/addon, fully written in Rust without external libraries. It provides strong, end-to-end encryption for both private messages and multi-user channels, based on [X25519](https://en.wikipedia.org/wiki/Curve25519) and [ChaCha20-Poly1305](https://en.wikipedia.org/wiki/ChaCha20-Poly1305). With a primary focus on the mIRC client for Windows (with WinSock DLL hooks for transparent operation coz it's fun) but also libraries and CLI for Linux. The program is also capable of handling the DH1080 and Blowfish protocols from the legacy "fish" encryption tool for backward compatibility.

## Development status, bugs and roadmap

### Completed and working features

#### DLL

- [x] DLL loading in mIRC : core encryption library (`fish_11_core`, `fish_11_dll`) fully loaded
- [x] DLL loading in mIRC : Windows `WinSock` hooking for transparent operation (`fish_11_inject`) : hook all `SSL_Read` and `SSL_Write` silently

#### mIRC client

- [x] Right click on a user => key exchange DH X25519 => encrypt/decrypt private messages :)
- [x] Configuration persistence and key management (`fish_11.ini`)
- [x] Read and write the `fish_11.ini` config file
- [x] Topic encryption with manual password
- [x] FCEP-1 channel member lifecycle : automatic re-keying on PART/QUIT/KICK (and optionally on JOIN), manual `/fish11_rekey` - see [docs/CHANNEL_MEMBER_LIFECYCLE.md](./docs/CHANNEL_MEMBER_LIFECYCLE.md)
- [x] BNC (bouncer) support : bouncer detection, network override and playback normalization - see [docs/BNC_SUPPORT.md](./docs/BNC_SUPPORT.md)

#### Other OS binary

- [x] Cross compilation
- [x] Generate a xxx.so file for Linux
- [x] CLI in windows/linux can call the .dll/.so library transparently

#### Encryption

- [x] X25519 key exchange implementation
- [x] ChaCha20-Poly1305 authenticated encryption
- [x] HKDF key derivation for enhanced security
- [x] SHA-256 key fingerprinting for verification
- [x] Memory zeroization and other security hardening features
- [x] Session key expiration/TTL management: automatic expiration of exchange keys after configurable interval (default 24h).

### Work in progress features and/or still bugged

- [ ] Full working mIRC script integration (`fish_11.mrc`)
- [x] WiP : command-line interface (`fish_11_cli`) for testing and integration
- [x] FCEP-2 channel encryption protocol (MLS / RFC 9420, multi-user)
- [x] fuzzing integration: add `cargo-fuzz` (`libfuzzer`) to the project to systematically test for security vulnerabilities in parsing and cryptographic functions
- [x] cross-platform library : mature the `fish_11_core` library and provide stable C-APIs for easy integration on Linux and other systems
- [x] WiP : refactor the logging engine for fish11_core, fish11_dll and fish11_inject
- [x] WiP : master password : implement an option to encrypt the `fish_11.ini` key storage file with a user-provided master password 
- [x] irc bnc parsing/detection support

### Current limitations

- The injection DLL is Windows-only and specific to 32-bit mIRC.
- The `fish_11_core` library is portable, but the `fish_11_dll` wrapper contains Windows-specific FFI code.

### Future roadmap ?

This is a list of desired features and improvements. Contributions are welcome !

- [ ] `ElligatorSwift` : improve furtivity over X25519 key exchange with automatic detection (Keypair u32 -> u64 ; `curve25519_dalek::ristretto` ; `curve25519_dalek::scalar` ?) with parallel functions.
- [x] Add hybrid key exchange post-quantic : X25519 (S1) + ML-KEM-768 (S2) : (HKDF-SHA256(S1 || S2))
- [ ] enhanced forward secrecy: investigate and implement a Double Ratchet algorithm for 1-to-1 conversations to provide stronger forward and post-compromise security.
- [ ] CI/CD pipeline: set up a GitHub Actions pipeline for automated testing, building, and releases.
- [ ] more algorithms/ciphers: explore the possibility of adding other modern cryptographic algorithms as optional choices ?

## Documentation

- **[Project structure](./docs/PROJECT_STRUCTURE.md)**: an overview of the different crates and their roles
- **[Installation guide](./docs/INSTALLATION.md)**: how to install pre-built binaries or build from source
- **[Features](./docs/FEATURES.md)**: a list of core cryptographic, security, and integration features
- **[How it works](./fish_11_inject/README.md)**: an explanation of the message interception via DLL injection
- **[Security model](./docs/SECURITY.md)**: details on key storage and security features (todo)

### Technical references

- **[DLL API reference](./docs/API_REFERENCE.md)**: a detailed reference for all functions exported by the DLL.
- **[CLI reference](./docs/CLI_REFERENCE.md)**: guide for the command-line interface tool.
- **[FCEP-2 protocol](./docs/FCEP-2_DRAFT.txt)**: technical details of the MLS-based channel encryption protocol.
- **[FCEP-2 implementation notes](./docs/FCEP-2_IMPLEMENTATION.md)**: architecture, DLL exports and testing of the FCEP-2 integration.
- **[Channel member lifecycle](./docs/CHANNEL_MEMBER_LIFECYCLE.md)**: re-keying on member departure/join and its settings.
- **[BNC support](./docs/BNC_SUPPORT.md)**: bouncer detection, network override and playback normalization.
- **[Hybrid post-quantum key exchange](./docs/PQC_HYBRID.md)**: HKX-1 (X25519 + ML-KEM-768), wire format and usage.
- **[Fuzzing guide](./fuzz/README.md)**: instructions for running security fuzz tests (requires Linux/WSL).

## Contributing

[Contributing](./CONTRIBUTING.md) and help are welcome !

Reporting issues or feature requests is done on GitHub.

## License

FiSH_11 is free and open source, released under the GNU GPL v3 [License](./LICENSE). You can inspect, modify, and redistribute it freely as long as derivative works remain open source.
