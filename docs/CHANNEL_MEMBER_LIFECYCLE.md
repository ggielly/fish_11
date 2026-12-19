# Channel member lifecycle and re-keying (FCEP-1)

This document describes how FiSH_11 handles membership changes on FCEP-1
encrypted channels, why re-keying is required, and how to configure and test
it.

## Why re-keying is required

A FCEP-1 channel key is shared by every member, and the channel ratchet derives
the next key from the current key and the nonce carried in each message. A
member who leaves keeps the last key they received. Because the ratchet is
one-way but deterministic for anyone holding the current key, a departed member
who can still observe the channel traffic (second client, bouncer, another
nick) could otherwise follow the conversation.

FCEP-1 (`docs/FCEP-1_DRAFT.txt`) therefore requires the coordinator to
distribute a fresh channel key whenever membership changes:

- member leaves (PART, QUIT, KICK): the remaining members get a new key and
  the departed member is excluded (§6.2, §8.3);
- member joins: the coordinator re-keys to include the new member (§6.2,
  §8.2);
- a dedicated `FiSH11_RekeyChannel` DLL export is specified in §9.4.

Re-keying also resets the ratchet epoch, discards the previous-key window and
is the right response to a suspected key compromise.

## Implementation

### DLL

`FiSH11_RekeyChannel <#channel> <nick1> [nick2] ...` lives in
`fish_11_dll/src/channel_encryption/init_key.rs`, next to
`FiSH11_InitChannelKey`. Both share the same distribution code:

1. a fresh random 32-byte channel key is generated;
2. the key is wrapped (XChaCha20-Poly1305, channel and coordinator bound) for
   every listed member using the pairwise key established with X25519;
3. if any member has no pairwise key, the command aborts **before** touching
   channel state;
4. otherwise the channel key is stored and the ratchet state is reset
   atomically.

`FiSH11_RekeyChannel` additionally requires that a channel key already exists,
so a typo in the channel name cannot silently install a brand-new key.

### mIRC script

`scripts/mirc/fish_11.mrc` installs lifecycle handlers:

| Event | Behaviour |
|-------|-----------|
| `PART` | schedule a re-key of the channel |
| `KICK` | schedule a re-key; a notice is shown when *you* are kicked |
| `QUIT` | schedule a re-key for every channel where the quitter may hold the key |
| `JOIN` | re-key when `auto_rekey_join` is enabled |

Scheduling is debounced: pending channels are collected in the
`fish11.rekey.pending` hash table and one five-second timer performs the
re-key(s), so a netsplit burst results in a single rotation per channel.

Before re-keying, the script:

- verifies that the channel still has a ratchet key;
- only reacts to a departure when a pairwise key with that nick exists (without
  it, that nick could never have received the channel key);
- builds the recipient list from the current channel members that have a
  pairwise key;
- warns about current members without a pairwise key (they will not receive the
  new key);
- skips the rotation when no recipient remains.

### Settings

The settings are stored in the `[FiSH11]` section of `fish_11.ini`:

| Key | Default | Meaning |
|-----|---------|---------|
| `auto_rekey` | `true` | Re-key on member departure (PART/QUIT/KICK) |
| `auto_rekey_join` | `false` | Re-key on member join |

They can be read and changed through `INI_GetBool` / `INI_SetInt` (and the
mIRC helpers `fish11_GetIniBoolValue` / `fish11_SetIniIntValue`), from the
FiSH_11 menu (*Misc config*), or from the channel key info window.

Automatic re-keying on join is opt-in because busy channels and netsplit
rejoins would otherwise trigger frequent rotations.

### Manual re-keying

```
/fish11_rekey #channel
/fish11_rekey #channel nick1 nick2
```

Without a member list, every current member of the channel is included
(strict mode: the DLL aborts and lists the members without a pairwise key).
The channel menu also offers *Re-key channel (FCEP-1)*.

## Tests

Unit tests (DLL):

```
cargo test -p fish_11 rekey
```

They cover key rotation, epoch reset, distribution commands, rejection when no
channel key exists, rejection of an unknown member without touching state, and
invalid channel names.

Integration test (`testenv/selftest.mrc`, two mIRC clients against the Python
IRC server `testenv/ircd.py`):

1. client A initializes an FCEP-1 channel key with client B;
2. B sends one ratchet message, advancing both epochs to 1;
3. B parts, which schedules an automatic re-key (no recipient remains, so the
   rotation is skipped);
4. B rejoins, which triggers the automatic re-key (both epochs return to 0);
5. A sends a ratchet message and B decrypts it (B's epoch becomes 1 again).

Run it with:

```
./testenv/run-tests.ps1
```

For an isolated run (separate mIRC portable copies and IRC server port, useful
when several test sessions share the machine):

```
./testenv/run-tests.ps1 `
  -ClientDirs @('C:\src\_subq_mirc_a','C:\src\_subq_mirc_b_clone') `
  -Port 6671 `
  -ReleaseDir 'C:\Users\Guillaume\AppData\Local\Temp\opencode\fish11-target-subq\i686-pc-windows-msvc\release'
```

`setup-clients.ps1` writes the server address to `fish11-test-server.txt` in
each client directory, which `selftest.mrc` reads at startup.

## Limitations

- The coordinator role is not authenticated: anyone who holds pairwise keys
  with the members can re-key. FCEP-1 relies on IRC authentication (services,
  SASL) to bind nicknames to identities.
- A departed member keeps the keys received before leaving and can still
  decrypt past messages. Re-keying only protects future traffic.
- Re-keying requires a pairwise X25519 key with every remaining member; members
  without one cannot receive the new channel key.
