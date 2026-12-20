# FiSH-11 FCEP-2 Bot (`fish_11_bot`)

Single-binary, multi-OS IRC bot with:

- async IRC client (tokio, plain TCP, reconnect with capped exponential backoff);
- **FCEP-2** (MLS over IRC, RFC 9420) natively embedded: links `fish_11_mls` /
  OpenMLS directly, no DLL or FFI at runtime;
- **cluster mode**: authenticated recognition of other FiSH-11 bots;
- eggdrop-like simple channel management (no loadable modules);
- TOML configuration next to the binary and logs in `log/`.

## Build

```sh
cargo build --release -p fish_11_bot
```

Fully static builds need no dynamic library at runtime besides the OS libc:

- Windows: `fish_11_bot.exe` is a standalone executable.
- Linux (fully static): `rustup target add x86_64-unknown-linux-musl` then
  `cargo build --release -p fish_11_bot --target x86_64-unknown-linux-musl`
  (SQLite is bundled in-crate via `rusqlite/bundled`).
- Cross-compilation from Windows: install the Linux targets (`rustup target add
  x86_64-unknown-linux-gnu x86_64-unknown-linux-musl`) and `cargo-zigbuild` +
  `zig`; `scripts/release.ps1` does this automatically and builds both the glibc
  and static musl bot.

Prebuilt binaries in the release zip:

- `fish_11/fish_11_bot.exe` (Windows);
- `fish_11/linux-x86_64/fish_11_bot` (glibc x86_64, alongside
  `libfish_11.so` and `fish_11_cli`);
- `fish_11/linux-x86_64-musl/fish_11_bot` (fully static x86_64; run
  `chmod +x fish_11_bot` after extracting);
- `fish_11/macos-x86_64/fish_11_bot` (macOS x86_64, alongside
  `libfish_11.dylib` and `fish_11_cli`);
- `fish_11/freebsd-x86_64/fish_11_bot` (FreeBSD x86_64, alongside
  `libfish_11.so` and `fish_11_cli`).

Debug packages are produced by `scripts/build_debug.ps1` (`-debug` zip suffix;
binaries under `target/<target>/debug/`).

## Configuration

The bot reads `fish_11_bot.toml` from the directory of the executable by
default (`--config <path>` overrides it). Copy the bundled
`fish_11_bot.toml.example` to `fish_11_bot.toml` or generate a default file:

```sh
fish_11_bot --init-config
```

See [`fish_11_bot.toml.example`](../fish_11_bot.toml.example) for every field:

| Section | Purpose |
| --- | --- |
| `[bot]` | nickname, alt nicks, server/port, channels, reconnect delays, auto-op hostmasks, command prefix |
| `[owner]` | hostmasks allowed to run bot commands |
| `[cluster]` | enable cluster mode, shared `name` and `secret`, peer timeout |
| `[logger]` | log directory (relative to the config/binary folder) and console echo |
| `[fcep2]` | enable MLS, data directory, encryption secret, KeyPackage pool size, auto-join channels |

Relative directories (`logger.dir`, `fcep2.data_dir`) are resolved against the
folder containing the configuration file.

## Logs

- `<log dir>/bot-YYYYMMDD.log`: connection, cluster, FCEP-2 lifecycle events.
- `<log dir>/channel-<name>-YYYYMMDD.log`: plaintext channel traffic
  (including messages decrypted by the bot; `+FCEP2` / control frames are
  never logged as raw ciphertext).

## Eggdrop-like commands

Commands are prefixed by `bot.command_prefix` (default `.`), sent as a channel
`PRIVMSG` (or privately). Allowed for owners (`owner.hosts`) and channel
operators; `.help` and `.status`-style commands are informational.

| Command | Action |
| --- | --- |
| `.help` | list commands |
| `.status` | uptime, joined channels, cluster name, peers, FCEP-2 state |
| `.bots` | list verified cluster peers |
| `.op <nick>` / `.deop <nick>` / `.voice <nick>` / `.devoice <nick>` | channel modes |
| `.kick <nick> [reason]` | kick a user |
| `.ban <mask>` / `.unban <mask>` | `+b` / `-b` channel ban |
| `.topic <text>` | set channel topic |
| `.say <text>` | say in the channel (FCEP-2 encrypted when an MLS group exists) |
| `.join <#chan>` / `.part <#chan> [reason]` | join / leave channel |
| `.fcep state [chan]` | MLS group id and epoch |
| `.fcep kp [chan]` | publish a fresh KeyPackage notice |
| `.fcep sync [chan]` | send an MLS sync request |
| `.fcep create [chan] [kp...]` | create a group (solo or inviting KeyPackages) |
| `.fcep add <chan> <kp>` / `.fcep remove <chan> <device>` | add/remove a member |
| `.logs [n]` | tail `n` lines of today's system log |
| `.die` | quit and stop the bot (owners only) |

Other simple eggdrop-like behaviours built in: automatic reconnect and
channel rejoin, auto-rejoin after being kicked, `auto_op` hostmasks that grant
`+o` when a matching user joins, owner/operator hostmask checks with `*` / `?`
wildcards, channel member tracking from `NAMES`, `MODE`, `JOIN`, `PART`,
`KICK`, `QUIT`, `NICK`.

## FCEP-2 (MLS) behaviour

- On startup the bot opens its encrypted SQLite MLS store
  (`<data_dir>/fcep2-openmls.db`, XChaCha20-Poly1305 with keys derived from
  `fcep2.data_key`) and loads/creates its device identity
  (`<data_dir>/fcep2-device.bin`, sealed with the same key). A fresh pool of
  KeyPackages is generated (`fcep2.keypackages`).
- On joining a channel the bot publishes one KeyPackage as
  `NOTICE #chan :+FISHBOT KP <base64url>` and an MLS group binding is
  persisted in `<data_dir>/bindings.json` so groups survive restarts.
- On channels listed in `fcep2.auto_channels`, when two bots share the channel
  and one receives the other's KeyPackage:
  - the bot with the lexicographically smaller nickname creates the MLS group
    and sends the Welcome (fragmented `+FCEP2 F ... W` notices when needed);
  - the other bot reassembles the fragments, processes the Welcome and joins
    the group.
- `+FCEP2` envelopes are processed with OpenMLS (`fish_11_mls`):
  application messages are decrypted and logged; Commits/Proposals are
  validated and applied; tampered or malformed ciphertext is rejected safely
  (panics in debug OpenMLS assertions are caught and reported as errors);
  duplicates are ignored; fragmented objects are reassembled.
- `.say` (or encrypted `.command`) in a channel with a group is encrypted as
  `+FCEP2 A ...` (fragmented if larger than the IRC line budget). Owners can
  send commands encrypted; they are executed after decryption and the reply
  is encrypted as well when sent with `.say`.
- Without a group, `.say` sends plaintext. Commits are sent for membership
  changes (`add`/`remove`), Welcomes by notice.

## Cluster mode

When `cluster.enabled = true`, bots with the same `cluster.name` and
`cluster.secret` recognise each other with signed NOTICE frames:

```text
+FISHBOT CLUSTER HELLO <cluster> <nick> <nonce> <mac>
+FISHBOT CLUSTER ACK   <cluster> <nick> <nonce> <mac>
+FISHBOT CLUSTER PING  <cluster> <nick> <nonce> <mac>
+FISHBOT CLUSTER PONG  <cluster> <nick> <nonce> <mac>
```

`mac = sha256(secret | verb | cluster | nick | nonce)` (lowercase hex,
constant-time compared). On join the bot broadcasts `HELLO`; on receiving a
valid `HELLO` it replies with `ACK` privately and registers the peer. A peer
is only accepted if the claimed nickname matches the IRC source prefix and
the MAC verifies. Every 25 seconds a `PING` is broadcast and peers that have
not been heard of for `peer_timeout_secs` are dropped. `.bots` and `.status`
show the verified peers. Verified peers trigger KeyPackage publication on
auto channels where no group exists yet, which enables the automatic MLS
group setup described above.

## Tests

```sh
cargo test -p fish_11_bot
```

Unit tests cover config parsing/validation, hostmask wildcards, IRC parsing,
cluster handshake (mutual recognition, wrong secret rejection, spoofed nick
rejection, ping/pong), FCEP-2 device/KeyPackage persistence, wrong data key
rejection, a full two-bot MLS exchange (Welcome, fragmented lines, encrypted
application message, replay rejection, tampered ciphertext rejection).

Real two-bot integration test (local Python IRC server, cluster + auto MLS
group + owner commands `.status`, `.bots`, `.fcep state`, `.say`):

```sh
python fish_11_bot/tests/integration_cluster.py \
  target/i686-pc-windows-msvc/debug/fish_11_bot.exe
```
