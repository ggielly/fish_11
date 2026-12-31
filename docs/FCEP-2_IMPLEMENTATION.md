# FCEP-2 implementation notes

Status: FCEP-2 is the channel encryption protocol of FiSH-11. It replaces
FCEP-1 (shared channel key + symmetric ratchet), which has been removed from
the code base.

The normative protocol specification is [FCEP-2_DRAFT.txt](FCEP-2_DRAFT.txt).
This document describes how the repository implements it.

## Architecture

```
mIRC script (scripts/mirc/fish_11.mrc)
   |  $dll(FiSH11_FCEP2_*)
   v
fish_11_dll  (src/dll_interface/fish11_fcep2.rs  - mIRC ABI glue)
             (src/fcep2/state.rs                 - provider, device, groups)
   |
   v
fish_11_mls  (OpenMLS 0.10.0, RFC 9420, FCEP-2.1)
   |  group / keypackage / identity / envelope / fragment / persistence
   v
SQLite encrypted storage (<mircdir>/fcep2-openmls.db)
```

- `fish_11_mls` is the only cryptographic core. It owns all MLS operations
  (group creation, add/remove, proposals, commits, application messages)
  through OpenMLS and the mandatory FCEP-2.1 ciphersuite
  `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`.
- `fish_11_dll` does not implement any group crypto. It only translates the
  mIRC `$dll()` strings into calls on `fish_11_mls` and keeps session state.
- `fish_11_relay` and `fish_11_mls_bot` provide the optional IRC
  synchronization/relay and backlog service. They use the same DLL exports.

## Local state and storage

- OpenMLS storage is provided by `fish_11_mls::storage::SqliteOpenMlsProvider`.
  Every stored value is encrypted with XChaCha20-Poly1305 using keys derived
  with HKDF-SHA-256 from the FiSH-11 master key
  (`StorageKeys::derive_from_master_key`).
- Because of that, FCEP-2 requires an **unlocked master key**.
  `FiSH11_MasterKeyUnlock` (or `/fish11_unlock`) must succeed first.
- The local MLS device (signing key pair, label, network id) is persisted in
  `<mircdir>/fcep2-device.bin`, sealed with ChaCha20-Poly1305 under the master
  key. The credential identity is `<label>|<device_id_hex>`.
- Group bindings map IRC channel -> MLS group id
  (`GroupBinding`: protocol version, network id, canonical channel, MLS group
  id, creator fingerprint, creation time).

## DLL exports

All exports use the standard 6-argument mIRC DLL ABI and return
`Error: ...` on failure.

| Export | Input | Output |
| --- | --- | --- |
| `FiSH11_FCEP2_InitDevice` | `[label]` | `OK <device_id_hex> <fingerprint_hex>` |
| `FiSH11_FCEP2_GenKeyPackage` | `[label]` | `KEYPACKAGE <b64url>` |
| `FiSH11_FCEP2_FillKeyPackagePool` | `<count>` | `POOL_FILLED count=<n> ready=<n>` |
| `FiSH11_FCEP2_RequestKeyPackage` | `<#chan> <device_hex|ALL>` | `KEYPACKAGE_RESPONSE <kp...|NONE>` |
| `FiSH11_FCEP2_CreateGroup` | `<#chan> [<kp_b64> ...]` | `GROUP_CREATED<1><gid><1><welcome line|NONE><1><commit line|NONE>` |
| `FiSH11_FCEP2_ProcessMessage` | `<src> <target> <+FCEP2 line>` | `DECRYPTED ...`, `JOINED ...`, `COMMIT_APPLIED epoch=<n>`, `PROPOSAL_RECEIVED ...`, `CONFLICT_DETECTED epoch=<n>`, `FRAGMENT_WAIT n/total`, `CONTROL ...`, `DUPLICATE_SKIPPED` |
| `FiSH11_FCEP2_EncryptMsg` | `<#chan> <plaintext>` | `+FCEP2 A ...` (possibly several fragment lines, LF separated) |
| `FiSH11_FCEP2_DecryptMsg` | `<#chan> <+FCEP2 A line>` | plaintext |
| `FiSH11_FCEP2_GetGroupState` | `<#chan>` | `STATE channel=<c> group_id=<hex> epoch=<n> in_conflict=<0/1>` or `NO_GROUP <c>` |
| `FiSH11_FCEP2_SubmitProposal` | `<#chan> <ADD|REMOVE|UPDATE> <arg>` | `PROPOSAL_CACHED <id> pending=<n>` |
| `FiSH11_FCEP2_SendCommit` | `<#chan>` | `COMMIT_SENT epoch=<n> <+FCEP2 C line>` |
| `FiSH11_FCEP2_RemoveDevice` | `<#chan> <device_hex>` | `REMOVAL_COMMITTED epoch=<n> <+FCEP2 C line>` |
| `FiSH11_FCEP2_SyncGroup` | `<#chan>` | `SYNC_REQUEST <+FCEP2 S line>` |
| `FiSH11_FCEP2_ProcessSync` | `<src> <target> <+FCEP2 S|R line>` | `SYNC_RESPONSE <b64>` or `SYNC_NO_CHANGE` |
| `FiSH11_FCEP2_ExportState` | `<#chan>` | `EXPORT <b64 json>` (non-secret metadata only) |
| `FiSH11_FCEP2_ImportState` | `<#chan> <b64 json>` | `IMPORTED epoch=<n> members=<n>` |
| `FiSH11_FCEP2_ResolveConflict` | `<#chan>` | `OK conflict resolved for <#chan>` |
| `FiSH11_FCEP2_SetTrust` | `<device_hex> <UNKNOWN|TOFU|VERIFIED|CHANGED|REVOKED>` | `OK trust updated for <device>` |
| `FiSH11_FCEP2_SetEncryptionPolicy` | `<#chan> <ALWAYS|REQUIRE_ALL|BEST_EFFORT|DISABLED>` | `POLICY_SET <#chan> <policy>` |
| `FiSH11_FCEP2_GetDiagnostics` | `<#chan> [n]` | `DIAGNOSTICS <count> \| <lines>` |

`FiSH11_SetNickname` is a general export used by the script so the DLL knows
the local nick (needed for FCEP-2 commit authoring and for messages such as the
channel key notices).

## mIRC integration

- `fish11_startup` initializes the DLL paths and the FCEP-2 device.
- Incoming `+FCEP2` lines are dispatched from the generic TEXT/NOTICE handlers
  to `fish11_fcep2_process`, which calls `FiSH11_FCEP2_ProcessMessage` and
  renders the result. FCEP-1 `+FiSH-CEP-KEY` handling no longer exists.
- Outgoing channel messages go through FCEP-2 when a group is bound to the
  channel, otherwise the manual channel key path is used.
- The Welcome is sent as a NOTICE to the channel and the Commit as PRIVMSG.
  New members join through the Welcome; the Commit is only for members that
  were already in the group.
- The encryption mark configured in `fish_11.ini` (`mark_encrypted`) is
  converted from its stored `12$chr(183)` form to the real character.

## FCEP-1 removal

Removed from the code base:

- `FiSH11_InitChannelKey`, `FiSH11_ProcessChannelKey`, `FiSH11_HasRatchetChannelKey`,
  `FiSH11_RemoveRatchetChannelKey`, `FiSH11_GetRatchetState`;
- the per-channel ratchet state and nonce cache (`config::state_management`,
  `RatchetState`, `NonceCache`);
- the `+FiSH-CEP-KEY` mIRC handler and the associated menus/aliases;
- the corresponding CLI commands and tests.

Manual channel keys (`FiSH11_SetManualChannelKey`) are not FCEP-1 and remain
available as an explicit shared-key mode, including for legacy FiSH 10
interoperability.

## Testing

Rust:

```
cargo test -p fish_11 -p fish_11_mls
```

mIRC integration (two real mIRC 7.82 clients + local IRC server):

```
powershell -File testenv\run-fcep2-tests.ps1
```

The harness copies two portable mIRC installations into a temporary
directory, deploys the built DLL and script, connects both clients to the
local IRC server and runs:

- 16 local FCEP-2 checks per client (device, KeyPackage, pool, group,
  encrypt/decrypt, state, policy, diagnostics, export/import, sync, proposal,
  commit, trust);
- a two-client MLS end-to-end test: KeyPackage exchange, group creation,
  fragmented Welcome delivery, `JOINED`, encrypted application message and its
  decryption on the second client.

Results at the time of writing: 0 failing checks, two-client MLS message
decryption confirmed (`*** TestA: hello e2e mls` in the receiver's channel
log).

## Known limitations

- `ExportState`/`ImportState` only transport non-secret group metadata; the
  MLS state itself stays in the encrypted SQLite store.
- Synchronization objects do not mutate group state (as required by the
  draft); resynchronization currently reports `SYNC_NO_CHANGE` when no
  backlog is available.
- Trust states are kept in memory for the session.
- The relay/bot are optional; direct client-to-client operation works
  without them.
