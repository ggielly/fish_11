# mIRC runtime audit

Working document: findings from the long-term mIRC logs, the integration
harness and the script inventory, plus the planned correction passes.

## Method

- **Long-term logs**: every `*.log` from the two mIRC installs
  (`C:\Program Files (x86)\mIRC_755\logs`, `C:\src\_mirc782\logs` and its
  clone), 134 files, 2916 sessions spanning **2020-04-07 .. 2026-12-20**.
  Control characters were stripped and error-like lines grouped by message.
- **Integration harness**: `testenv/run-hybrid-tests.ps1`, two mIRC clients
  against the Python IRC server (`testenv/ircd.py`) on the current tree.
- **Static inventory**: all 134 aliases of `fish_11.mrc` were compared with the
  names referenced by `testenv/selftest.mrc`.

Limitations: the logs come from many old versions (line numbers no longer
match), several files were locked by the running client, and interactive
`$input`/dialog flows cannot be automated.

## Current status (latest run)

- Harness: **0 failure**.
- No script error in the current session log.
- Rust test suite: 331 passed.

## Long-term log findings

Counts are error-like lines over 2020-2026, not per-version.

| # | Message | Count | Interpretation | Status |
|---|---------|-------|----------------|--------|
| H1 | `NO Unknown command` | 880 | Text `NO` evaluated as a command by an old script | needs reproduction |
| H2 | `INVALID Unknown command` | 88 | Same class | needs reproduction |
| H3 | `/setenv: not connected to server` | 68 | Old script called `/setenv` while disconnected; no `setenv` remains in the tree | obsolete |
| H4 | `Invalid parameters: $dll` | 40 | Old DLL calling convention | obsolete |
| H5 | `$dll: unable to open ...\fish_11.dll` | 36 | Old flat layout / bad path | obsolete |
| H6 | `/c:\src\_mirc782\: not connected to server` | 32 | A directory path executed as a command | needs reproduction |
| H7 | `no keys found or error occurred` | 32 | Key listing on an empty/broken store | recheck |
| H8 | `LEGACY Unknown command` | 30 | Same class as H1 | needs reproduction |
| H9 | `/encrypted:: not connected to server` | 28 | Message text executed as a command | needs reproduction |
| H10 | `ELSE Unknown command` | 26 | `else` evaluated outside its `if` (old script) | needs reproduction |
| H11 | `$dll: no such routine 'INI_SetString'` | 14 | Old DLL version | obsolete |
| H12 | `/echo: insufficient parameters` | 20 | `echo` with empty text | recheck |
| H13 | key exchange failed, `FiSH11-PubKey:` | 16 | Old PQ token format | obsolete |
| H14 | `invalid keypair detected (all zeros)` | 12 | Corrupted/empty keypair | recheck |
| H15 | `*** FiSH_10: error setting key` | 12 | Legacy key path | recheck |
| H16 | `BUTTON Unknown command` | 8 | `button` used in a custom window | **fixed** |
| H17 | `hadd: no such hash table 'fish11.fcep2.groups'` | 1 | Table not created | **fixed** (`hadd -m`) |

Other one-off entries: `J`, `FISH:`, `ENCRYPTED:`, `DECRYPTED:`,
`CONFIGURATION` unknown commands, missing `fish_inject.dll`, server-side
`no such user`.

## Findings with IDs

| ID | Severity | Finding | Status |
|----|----------|---------|--------|
| AUD-01 | high | `button` used outside a dialog in `fish11_show_channel_key_info` | fixed |
| AUD-02 | high | `hadd` without `hmake` for `fish11.chansettings` | fixed |
| AUD-03 | high | obsolete FCEP-1 DLL calls (`FiSH11_HasRatchetChannelKey`) after the FCEP-2 migration | fixed (main + modules) |
| AUD-04 | medium | `hadd` on `fish11.fcep2.groups` without `-m` | fixed |
| AUD-05 | medium | only `FCEP2_InitDevice` unlocks the keychain; other FCEP-2 commands can fail with "keychain is locked" | fixed (pass 2) |
| AUD-06 | medium | `fish11_ViewIniFile` halted the self-test on blank INI lines | fixed |
| AUD-07 | medium | historical `NO/INVALID/ELSE/... Unknown command` lines | open - reproduce on current code |
| AUD-08 | low | historical `/echo: insufficient parameters` | open - recheck current echoes |
| AUD-09 | low | `auto_rekey` / `auto_rekey_join` settings remain after the FCEP-1 removal | open - cleanup |
| AUD-10 | info | 76 aliases not referenced by the self-test | open - coverage |

## Alias coverage

134 aliases; 58 referenced by the self-test; **76 not**. Main groups:

- **FCEP-2 commands** (18): `fish11_fcep2_create_group`, `_commit`,
  `_propose`, `_remove`, `_sync`, `_state`, `_export`, `_import`, `_policy`,
  `_diag`, `_trust`, `_resolve`, `_fill_pool`, `_gen_keypackage`,
  `_init_device`, `_encrypt`, `_decrypt`, `_process`, `_help`.
  They need an unlocked keychain and a group fixture.
- **Interactive / UI**: `fish11_channel_settings` (`fcs`),
  `fish11_set_manual_key_dialog`, `fish11_create_keychain`,
  `fish11_unlock_keychain`, `fish11_init`, `fish11_unlock`,
  `fish11_masterkey_status`, `fish11_show_channel_key_info`,
  `fish11_show_lock_status`, toolbar/titlebar helpers.
- **Helpers**: colour/mark helpers, `fish11_try_decrypt*`,
  `fish11_bnc_normalize`, `fish11_isvalidkey`, `fish11_check_keyexpired`.
- **Short aliases**: `fish_*11`, `keyx`, `gettopic`, `fish11_writekey`,
  `fish11_setkey_safe`, `fish11_kex_drain`, `fish11_kex_timeout`.

## Correction passes

1. **Done**: invalid commands, on-demand hash tables, obsolete FCEP-1 calls.
2. **Done (pass 2)**: every user-invoked FCEP-2 command
   (`create_group`, `gen_keypackage`, `propose`, `commit`, `remove`, `sync`,
   `resolve`, `trust`, `export`, `import`, `fill_pool`, `policy`) calls
   `fish11_require_masterkey` first, which creates or unlocks the keychain.
   Automatic paths (`process`, `encrypt`, `decrypt`) do not prompt.
3. **Unknown-command classes**: reproduce H1/H2/H8/H9/H10/H6 with the current
   script, fix what still occurs, classify the rest as obsolete.
4. **Coverage**: add self-test cases for the non-interactive untested aliases;
   write a manual checklist for interactive ones.
5. **Cleanup**: remove dead settings/constants, update documentation.
