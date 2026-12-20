# Elligator2 stealth encoding

## Goal

A raw X25519 public key is recognizable: it is the Montgomery u-coordinate of
a curve point, so `u^3 + A*u^2 + u` is always a square. A censor can separate
FiSH_11 key-exchange traffic from random traffic with a single Legendre symbol.

Elligator2 removes that distinguisher. A representative string is mapped to a
curve point, and about half of the points have a representative. The rule is:

> **the representative goes on the wire; the Montgomery point goes into the
> protocol.**

FiSH_11 uses the [`elligator2`](https://crates.io/crates/elligator2) crate
(no_std, no unsafe, formally verified field arithmetic).

## Implementation

### Key generation

`fish_11_dll/src/crypto/x25519.rs` generates the long-term keypair with
`elligator2::generate`, which loops until it finds a point that is both
torsion-dirty and representable. The resulting `X25519KeyPair` carries:

- `private_key`: the X25519 scalar;
- `public_key`: the Montgomery u-coordinate (possibly torsion-dirty);
- `representative`: the uniform-looking 32-byte wire encoding.

The representative is persisted in the `[KeyPair]` section of `fish_11.ini`
(`representative=`). Existing keypairs have no representative and keep working
unchanged.

### Exchange

- Outgoing: `FiSH11_ExchangeKey` returns `X25519_ES:<base64>` when a
  representative exists and `use_elligator` is enabled, otherwise the classic
  `X25519_INIT:<base64>`.
- Incoming: `extract_public_key` accepts both prefixes. For `X25519_ES:` it
  decodes the representative back to the Montgomery point before the usual
  validation and Diffie-Hellman computation.
- The mIRC script accepts both token formats in the `X25519_INIT` /
  `X25519_FINISH` notice handlers.

Decoding is total: any 32-byte string maps to a point, so an observer cannot
filter on "decodes to nothing".

### Torsion and shared secrets

The published point may differ from the plain X25519 public key by a
small-order torsion component. X25519 clamps the scalar (a multiple of 8), so
that component is annihilated in the shared secret: both peers still derive
the same key. `validate_keypair` accepts this case only when the stored
representative decodes to the stored point **and** both points derive the same
Diffie-Hellman secret.

## Settings

| Key | Default | Meaning |
|-----|---------|---------|
| `use_elligator` | `true` | Send `X25519_ES:` tokens when the keypair has a representative |

Because only newly generated keypairs have a representative, enabling this
option does not break existing installations or peers that only understand
`X25519_INIT:`.

## Tests

Rust:

```
cargo test -p fish_11 elligator
cargo test -p fish_11 x25519
```

Covered: representative roundtrip on generated keys, totality of decoding,
custom/plain prefix parsing, and a two-party shared-secret equality check using
`X25519_ES:` tokens.

mIRC integration (`testenv/run-hybrid-tests.ps1`, two clients against the Python
IRC server) with a freshly generated keypair logs:

```
E2E-A-key-format=[X25519_ES]
PASS E2E-A-key-format
```

and the rest of the exchange suite reports zero failures.

## Limitations

- The representative is tied to the long-term keypair, so repeated exchanges
  are linkable to each other; Elligator only hides the curve structure of a
  single key, not traffic correlation.
- A peer that does not understand `X25519_ES:` cannot complete an exchange with
  a stealth token. Existing keypairs keep sending `X25519_INIT:` for backward
  compatibility; interoperability with older clients is preserved until a
  keypair is regenerated.
- This is Elligator2 for Curve25519, not the ElligatorSwift encoding used by
  secp256k1.
