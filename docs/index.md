<div class="migration-banner" markdown>
:material-transition: **Cryptographic transition in progress.** FiSH_11 is progressively migrating its cryptography to follow the [NIST Crypto Transitions](https://csrc.nist.gov/projects/crypto-transitions) recommendation, while keeping legacy interoperability for existing peers.
</div>

<div class="hero" markdown>

![FiSH_11 logo](assets/fish_11_logo.png){ width="600" }

# FiSH_11

**Modern end-to-end encryption for IRC.** Post-quantum hybrid key exchange, MLS channels and a transparent drop-in integration for mIRC — written in Rust.

[Download the latest release :material-download:](https://github.com/ggielly/fish_11/releases/latest){ .md-button .md-button--primary }
[Installation guide :material-book-open-variant:](INSTALLATION.md){ .md-button }
[View source on GitHub :fontawesome-brands-github:](https://github.com/ggielly/fish_11){ .md-button }

</div>

## What is FiSH_11?

FiSH_11 is an IRC encryption add-on for **mIRC** on Windows, with portable
libraries, a CLI and an IRC bot for Linux, macOS and FreeBSD. It encrypts
private messages, channels and topics before they leave your client and
decrypts what you receive.

It builds on the original FiSH lineage: it keeps **FiSH 10 (DH1080 + Blowfish)
compatibility** so you can keep talking to older clients, while adding modern
cryptography: X25519, ML-KEM-768, ChaCha20-Poly1305, HKDF-SHA256 and
ElligatorSwift. Channel encryption uses **MLS (RFC 9420)** through the
**FCEP-2** protocol.

## Why FiSH_11?

<div class="grid cards" markdown>

-   :material-shield-lock: **Post-quantum hybrid exchange**

    ---

    HKX-1 combines X25519 with ML-KEM-768 (FIPS 203) and falls back to X25519
    automatically when a peer does not support it.

-   :material-account-group: **Encrypted channels**

    ---

    FCEP-2 / MLS (RFC 9420) gives multi-user channels forward secrecy and
    automatic re-keying on PART, QUIT, KICK and JOIN.

-   :material-eye-off: **Stealthy key exchange**

    ---

    ElligatorSwift encodes X25519 public keys as uniform-looking bytes, with
    automatic detection of peers that support it.

-   :material-plug: **Transparent in mIRC**

    ---

    A 32-bit WinSock hook DLL encrypts and decrypts SSL traffic silently.
    Right-click a nick to exchange keys and start talking.

-   :material-key-chain: **Keys you control**

    ---

    Keys are stored locally in `fish_11.ini`, protected by a master password
    and zeroized from memory when no longer needed.

-   :material-server-network: **Bouncer friendly**

    ---

    BNC detection, per-network key overrides and scrollback normalisation so
    encryption works through ZNC, psyBNC and others.

</div>

## How it works

```
mIRC  ──▶  fish_11.mrc  ──▶  fish_11.dll  (crypto: X25519, ML-KEM, ChaCha20, MLS)
                              ▲
                    fish_11_inject.dll  (WinSock hooks: SSL_Read / SSL_Write)
```

- **`fish_11_core`** — portable encryption core with a stable C API.
- **`fish_11_dll`** — Windows DLL wrapper and mIRC interface.
- **`fish_11_inject`** — WinSock hooking DLL for transparent operation.
- **`fish_11_cli`** — command-line tool for testing and scripting.
- **`fish_11_bot`** — standalone multi-OS IRC bot with native FCEP-2/MLS.
- **`fish_11_mls`** — MLS (RFC 9420) implementation powering channel encryption.

## Quick start

1. Download the latest release and unzip `fish_11\` into your mIRC folder
   (or run the Windows installer).
2. In mIRC: `/load -rs fish_11\fish_11.mrc`
3. Right-click a user → **FiSH_11** → exchange keys.
4. Encrypt private messages, channels and topics.

See the [installation guide](INSTALLATION.md) for the full package layout,
keychain files and legacy FiSH 10 setup.

## Good to know

!!! info "Compatibility"
    - Hybrid HKX-1 requires both clients to support it; otherwise X25519 is used.
    - Legacy FiSH 10 (DH1080 + Blowfish) is supported for interoperability.
    - Works through IRC bouncers and with multi-network setups.

!!! warning "Current limitations"
    - The injection DLL is Windows-only and specific to 32-bit mIRC.
    - `fish_11_core` is portable, but `fish_11_dll` contains Windows FFI code.
    - IRC metadata (nicknames, channel, timing, message length) is not hidden.

## Learn more

- [Hybrid post-quantum key exchange (HKX-1)](PQC_HYBRID.md)
- [FCEP-2 / MLS channel encryption](FCEP-2_IMPLEMENTATION.md)
- [Elligator2 stealth encoding](ELLIGATOR.md)
- [FiSH_11 bot](FISH_11_BOT.md)
- [CLI reference](CLI_REFERENCE.md) and [DLL API reference](API_REFERENCE.md)
- [Project structure](PROJECT_STRUCTURE.md)

## Community

- **Issues and feature requests:** [GitHub Issues](https://github.com/ggielly/fish_11/issues)
- **Contributing:** [CONTRIBUTING.md](https://github.com/ggielly/fish_11/blob/stable/CONTRIBUTING.md)
- **License:** GNU GPL v3 — free to inspect, modify and redistribute.
