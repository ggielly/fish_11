# FiSH 11 CLI Reference

The `fish_11_cli` is a command-line interface tool designed to interact with the `fish_11.dll` (on Windows), `libfish_11.so` (Linux/FreeBSD) or `libfish_11.dylib` (macOS). It allows users to test cryptographic functions, manage keys, and verify system behavior without needing an IRC client like mIRC.

## Usage

```sh
fish_11_cli [options] <library_path> <command> [parameters...]
```

### Options

*   `-q`, `--quiet`: Minimize output messages (useful for scripting).
*   `-v`, `--version`: Display version information.
*   `--debug`: Write a debug log to `fish11_cli_debug.log`.
*   `--mircdir <path>`: Directory used for the configuration and state files
    (default: the current directory). The DLL requires it for FCEP-2.
*   `--unlock <password>`: Unlock the keychain in this process before running
    the command (needed by FCEP-2 and master-key commands). Use
    `--unlock -` to read the password from `FISH11_KEYCHAIN_PASSWORD`.
*   `--batch <file>`: Run commands from a file in the same process (one command
    per line, `#`/`;` comments allowed). FCEP-2 group state lives in the process,
    so a sequence like device init -> group creation -> encryption must run in
    one batch. `$LAST` in a line is replaced by the previous command output.

### Arguments

*   `<library_path>`: Path to the `fish_11.dll`, `libfish_11.so` or `libfish_11.dylib` file.
*   `<command>`: The specific command to execute.
*   `[parameters...]`: Arguments required by the command.

## Available Commands

### Core

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `help` | Show the help message | None |
| `list` | List available functions in the library | None |
| `getversion` | Get the DLL version | None |
| `genkey` | Generate a new encryption key for a target | `<target_name>` |
| `setkey` | Set a specific key for a target | `<target_name> <key>` |
| `setkeyfromplaintext` | Derive and set a key from plaintext | `<target_name> <key>` |
| `getkey` | Get the key for a target | `<target_name>` |
| `delkey` | Delete a key for a target | `<target_name>` |
| `listkeys` | List all stored keys | `[config_path]` |
| `listkeysitem` | List a specific key item | `<index>` |
| `encrypt` | Encrypt a message | `<target_name> <message>` |
| `decrypt` | Decrypt a message | `<target_name> <ciphertext>` |
| `testcrypt` | Test encryption/decryption cycle | `<message>` |
| `exchangekey` | Start an X25519 key exchange | `<nickname>` |
| `processkey` | Process received exchange data | `<nickname> <data>` |
| `hybridinit` | Start a hybrid PQ exchange (X25519 + ML-KEM-768) | `<nickname>` |
| `kexnext` | Continue a hybrid exchange | `<nickname>` |
| `kexreceive` | Process hybrid exchange data | `<nickname> <data>` |
| `getkeyttl` | Get the time-to-live for a key | `<target_name>` |
| `getkeyfingerprint` | Get the SHA-256 fingerprint of a key | `<target_name>` |
| `getencryptionstats` | Show encryption statistics | None |
| `setnetwork` | Set the current IRC network | `<network_name>` |
| `setnickname` | Set the current nickname | `<nickname>` |
| `setencryptionprefix` | Set the encryption prefix | `<prefix>` |
| `setfishprefix` | Set the FiSH prefix flag | `<0\|1>` |
| `getconfigpath` | Get the configuration file path | None |
| `setmircdir` | Set the mIRC directory | `<path>` |

### Configuration (INI)

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `ini_getbool` | Get a boolean value from the config | `<key> [default]` |
| `ini_getstring` | Get a string value from the config | `<key> [default]` |
| `ini_getint` | Get an integer value from the config | `<key> [default]` |
| `ini_setint` | Set an integer value in the config | `<key> <value>` |
| `ini_setstring` | Set a string value in the config | `<key> <value>` |

### Keychain / master key

The keystore is `fish_11_keystore.ini`, stored next to `fish_11.ini` (the
`--mircdir` directory, e.g. `mIRC\fish_11\`).

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `masterkey_init` | Initialize the keychain | `<password>` |
| `masterkey_unlock` | Unlock the keychain | `<password>` |
| `masterkey_lock` | Lock the keychain | None |
| `masterkey_status` | Show the keychain status | None |
| `masterkey_isunlocked` | Return 1 when unlocked | None |
| `masterkey_changepassword` | Change the keychain password | `<old> <new>` |

### FCEP-2 (MLS channel encryption)

Unlock the keychain first (`--unlock`, or `masterkey_unlock` in the same
batch). The group state is kept in memory: use `--batch` for multi-step
sequences.

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `fcep2_initdevice` | Initialize the FCEP-2 device | `[label]` |
| `fcep2_genkeypackage` | Generate a KeyPackage | `[label]` |
| `fcep2_fillpool` | Fill the KeyPackage pool | `[count]` |
| `fcep2_requestkp` | Request KeyPackage(s) | `<#channel> <device_id\|ALL>` |
| `fcep2_creategroup` | Create a group | `<#channel> [keypackage...]` |
| `fcep2_state` | Show the group state (alias `getratchetstate`) | `<#channel>` |
| `fcep2_settrust` | Set device trust | `<device_hex> <UNKNOWN\|TOFU\|VERIFIED\|CHANGED\|REVOKED>` |
| `fcep2_submitproposal` | Submit an MLS proposal | `<#channel> ...` |
| `fcep2_sendcommit` | Send an MLS commit | `<#channel> ...` |
| `fcep2_removedevice` | Remove a device from the group | `<#channel> <device_id>` |
| `fcep2_processmessage` | Process an incoming `+FCEP2` line | `<nick> <#channel> <line>` |
| `fcep2_encrypt` | Encrypt with MLS | `<#channel> <message>` |
| `fcep2_decrypt` | Decrypt an MLS line | `<#channel> <line>` |
| `fcep2_syncgroup` | Sync the group | `<#channel>` |
| `fcep2_processsync` | Process a sync line | `<line>` |
| `fcep2_exportstate` | Export the group state | `<#channel>` |
| `fcep2_importstate` | Import a group state | `<#channel> <data>` |
| `fcep2_diagnostics` | Show FCEP-2 diagnostics | None |
| `fcep2_setpolicy` | Set the encryption policy | `<#channel> <policy>` |
| `fcep2_resolveconflict` | Resolve a commit conflict | `<#channel>` |

### Legacy FiSH 10 compatibility

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `fish10_haskey` | Check for a legacy key | `<target>` |
| `fish10_getkey` | Get a legacy key | `<target>` |
| `fish10_getkeyinfo` | Get legacy key info | `<target>` |
| `fish10_setkey` | Set a legacy key | `<target> <key>` |
| `fish10_delkey` | Delete a legacy key | `<target>` |
| `fish10_encrypt` | Encrypt with FiSH 10 (Blowfish) | `<target> <message>` |
| `fish10_decrypt` | Decrypt with FiSH 10 | `<target> <message>` |
| `fish10_dh1080_gen` | Generate a DH1080 key pair | `<target>` |
| `fish10_dh1080_secret` | Compute a DH1080 shared secret | `<target> <pubkey>` |
| `fish10_dh1080_setkey` | Set a DH1080 key | `<target> <key>` |
| `fish10_engineversion` | Show the legacy engine version | None |
| `fish10_isavailable` | Check if the legacy engine exists | None |
| `fish10_registerengine` | Register the legacy engine | None |
| `fish10_settopic` | Set an encrypted topic | `<#channel> <topic>` |
| `fish10_gettopic` | Get the topic | `<#channel>` |
| `fish10_removetopic` | Remove the topic | `<#channel>` |
| `fish10_gettopicsetting` | Get the topic encryption setting | `<#channel>` |
| `fish10_settopicsetting` | Set the topic encryption setting | `<#channel> <0\|1>` |

### Channel keys and topics

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `setmanualchannelkey` | Set a manual channel key | `<#channel> <key>` |
| `setmanualchannelkeyfrompassword` | Derive a manual channel key | `<#channel> <password>` |
| `hasmanualchannelkey` | Check a manual channel key | `<#channel>` |
| `removemanualchannelkey` | Remove a manual channel key | `<#channel>` |
| `settopic` | Set the topic | `<#channel> <topic>` |
| `gettopic` | Get the topic | `<#channel>` |
| `removetopic` | Remove the topic | `<#channel>` |

### Bouncer helpers

| Command | Description | Parameters |
| :--- | :--- | :--- |
| `bncdetect` | Detect a bouncer | `<server>` |
| `bncnorm` | Normalize bouncer playback | `<line>` |

## Examples

### General Checks

```sh
# Check version
fish_11_cli fish_11.dll getversion

# List all functions
fish_11_cli fish_11.dll list
```

### Key Management

```sh
# Generate a key for a user or channel
fish_11_cli fish_11.dll genkey #channel

# Set a specific key (manual)
fish_11_cli fish_11.dll setkey alice "+OK 123456..."

# Get a key
fish_11_cli fish_11.dll getkey alice

# List all keys
fish_11_cli fish_11.dll listkeys c:\path\to\fish_11.ini
```

### Encryption & Decryption

```sh
# Encrypt a message
fish_11_cli fish_11.dll encrypt #channel "Hello World"

# Decrypt a message
fish_11_cli fish_11.dll decrypt #channel "+OK ...encrypted..."
```

### Keychain and FCEP-2

```sh
# Initialize the keychain once (creates fish_11_keystore.ini)
fish_11_cli fish_11.dll masterkey_init "My strong password"

# Run an FCEP-2 sequence in one process (group state is in memory)
fish_11_cli fish_11.dll --unlock "My strong password" --batch fcep2-seq.txt
```

`fcep2-seq.txt` example:

```
fcep2_initdevice mIRC_User
fcep2_genkeypackage mIRC_User
fcep2_creategroup #secret
fcep2_state #secret
fcep2_encrypt #secret hello
fcep2_decrypt #secret $LAST
```

## Session Management

The CLI supports checking session key status:

```sh
# Check time-to-live for an exchange key
fish_11_cli fish_11.dll getkeyttl alice
```

Exchange keys are valid for 24 hours by default.
