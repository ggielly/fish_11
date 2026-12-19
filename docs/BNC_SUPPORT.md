# BNC (bouncer) support

FiSH_11 works through any IRC bouncer, but bouncers add two complications:

1. the network name used for key lookup can differ from the real IRC network;
2. replayed scrollback can be decorated with timestamps or wrapper text that
   hides the encrypted payload.

This document describes the support implemented for both.

## Bouncer detection

`FiSH11_BncDetect <server>` classifies the server name mIRC connected to:

| Server name contains | Result |
|----------------------|--------|
| `znc` | `znc` |
| `psybnc` | `psybnc` |
| `bnc` or `bouncer` | `bnc` |
| anything else | `none` |

The mIRC script calls it in `on CONNECT` and displays a status line when a
bouncer is detected. Detection is only informational: it never changes how
messages are encrypted.

## Network override

Keys are stored per `nick@network`. Through a bouncer, mIRC's `$network` may be
the bouncer name rather than the real network. The inject layer already tracks
`NETWORK=` from the server's `005` line; on top of that the mIRC script now:

- reads `bnc_network` from `fish_11.ini`;
- uses it instead of `$network` for `FiSH11_SetNetwork` when it is set;
- falls back to `$network` otherwise.

Set it with `/fish11_SetIniValue bnc_network LiberaNet` (or from the FiSH_11
menu). Leave it empty to keep mIRC's network name.

## Playback normalization

`FiSH11_BncNormalize <line>` removes replay decorations around a FiSH payload
and returns `<nick>|<payload>` (nick empty when the wrapper has none), or
`none` when the line does not need normalization.

Recognized forms:

```
Thu Dec 27 20:52:38 :(nick!ident@host) +OK encrypted      (psyBNC)
lk~Thu Nov 29 00:01:43 :(nick!ident@host) +OK encrypted   (psyBNC multi-network)
[12:34:56] <nick> +FiSH encrypted                          (generic BNC)
12:34 +FiSH encrypted                                     (bare timestamp)
[12:34] +FiSH encrypted [12:34:57]                         (trailing timestamp)
```

Rules:

- only lines whose payload starts with a known FiSH prefix are rewritten
  (configured `encryption_prefix`, `+FiSH`, `+OK`, `mcps `, `+FCEP`,
  `+FiSH-CEP`), so ordinary playback is left untouched;
- the psyBNC network prefix (`lk~`, `ef'`) is parsed and reported by the DLL
  but is **not** prepended to the nickname: networks are stored separately in
  FiSH_11;
- trailing `[HH:MM:SS]` / `HH:MM:SS` decorations are removed from the payload.

The mIRC helper `fish11_bnc_normalize` calls the DLL from
`fish11_try_decrypt`, before looking for an encryption prefix, so replayed
private messages, notices and actions are decrypted transparently. The
behaviour is controlled by `bnc_strip_timestamps` (default: enabled).

## Settings

| Key | Default | Meaning |
|-----|---------|---------|
| `bnc_network` | empty | Network name used for keys instead of `$network` |
| `bnc_strip_timestamps` | `true` | Normalize BNC playback before decryption |

Both are stored in the `[FiSH11]` section and exposed through
`INI_GetString`/`INI_SetString` and `INI_GetBool`/`INI_SetInt`.

## Tests

Rust unit tests:

```
cargo test -p fish_11 bnc
```

They cover bouncer detection, psyBNC wrappers with and without a network
prefix, generic leading and trailing timestamps, custom encryption prefixes and
the refusal to rewrite plain playback.

The mIRC integration test (`testenv/selftest.mrc`) additionally exchanges a
real encrypted message between the two clients, then feeds it to
`FiSH11_BncNormalize` inside psyBNC and generic wrappers and decrypts the
result. Expected lines:

```
PASS E2E-A-bnc-detect
PASS E2E-A-bnc-detect-none
PASS E2E-A-bnc-normalize
PASS E2E-A-bnc-decrypt :: dec=[bnc replay hello]
PASS E2E-A-bnc-generic
PASS E2E-A-bnc-plain
```

## Limitations

- Detection is a heuristic on the server name; use `bnc_network` when the
  bouncer is reached through an IP address or an unrelated hostname.
- ZNC normally replays messages with IRCv3 `server-time` tags, which mIRC
  handles itself; normalization is mainly useful for psyBNC-style playback and
  timestamp prefixes embedded in the message body.
- psyBNC playback still arrives from the `-psyBNC` pseudo-nick, so the
  decrypted text is displayed in the bouncer window even though it is decrypted
  with the real contact's key.
- A bouncer sees plaintext if it terminates TLS. FiSH_11 protects the IRC
  conversation end-to-end only when the bouncer is trusted or the client
  connects to it securely and the bouncer itself is not decrypting FiSH.
