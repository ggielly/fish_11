# Hybrid post-quantum key exchange (HKX-1)

FiSH-11 can agree a private-message session key using a **hybrid** key
exchange: classic X25519 together with **ML-KEM-768**, the post-quantum KEM
standardized as FIPS 203 (formerly CRYSTALS-Kyber). The result is wire
protocol **HKX-1**, identified by the `FiSH11-KEX1` notice prefix.

The hybrid exchange is an addition, not a replacement: the existing X25519
exchange and the legacy DH1080/Blowfish (FiSH 10) path are unchanged.

## Why hybrid?

A quantum computer running Shor's algorithm would break X25519. ML-KEM-768 is
believed to resist that attack, but its security assumptions are newer than
those of X25519. Combining both means the derived key stays secret unless
**both** X25519 and ML-KEM-768 are broken:

- an attacker who breaks only X25519 still has to break ML-KEM;
- an attacker who breaks only ML-KEM still has to break X25519.

This also defends against "harvest now, decrypt later": traffic captured
today cannot be decrypted later even if X25519 falls.

ML-KEM is never used on its own. When a peer cannot do HKX-1, FiSH-11 falls
back to plain X25519.

## What is exchanged

Both sides generate a fresh ephemeral X25519 keypair and, for ML-KEM, an
ephemeral keypair per exchange:

- the initiator creates an ML-KEM-768 keypair and sends the encapsulation
  key (`ek`, 1184 bytes) plus its X25519 public key;
- the responder encapsulates against that `ek` and returns the ML-KEM
  ciphertext (`ct`, 1088 bytes) plus its own X25519 public key.

Two shared secrets are produced:

```
ss_x25519 = X25519(my_secret, peer_public)
ss_mlkem  = ML-KEM-768 shared secret (encapsulate / decapsulate)
```

They are combined with HKDF-SHA256 (see [Key derivation](#key-derivation)).

## Wire format: `FiSH11-KEX1`

Messages travel as ordinary IRC NOTICE text, in the same style as the
existing `X25519_INIT:` exchange. Because an IRC line is limited, a logical
object is split into **numbered fragments** that the receiver reassembles:

```
FiSH11-KEX1 F <object-id> <index>/<count> <type> <b64url-data>
```

| Field | Meaning |
| --- | --- |
| `FiSH11-KEX1 F` | fixed prefix (the `F` marks a fragment) |
| `object-id` | 16 random bytes, base64url without padding (22 chars) |
| `index/count` | zero-based fragment index and total count: `1 <= count <= 64`, `0 <= index < count` |
| `type` | one ASCII character (see below) |
| `b64url-data` | base64url (RFC 4648 §5), no padding |

Fragment types:

| Type | Name | Payload |
| --- | --- | --- |
| `P` | probe | version byte `0x01` |
| `A` | probe accept | version byte `0x01` |
| `U` | unsupported | empty (the field is still present) |
| `K` | key exchange | `version ‖ role ‖ x25519 ‖ kem_blob` |

The `K` payload is:

```
version  : 1 byte,  0x01
role     : 1 byte,  0x01 = INIT, 0x02 = RESPONSE
x25519   : 32 bytes, sender's ephemeral X25519 public key
kem_blob : INIT     = ML-KEM-768 encapsulation key (1184 bytes)
           RESPONSE = ML-KEM-768 ciphertext          (1088 bytes)
```

Sizes: INIT payload = 1218 bytes (1624 base64url chars), RESPONSE payload =
1122 bytes (1496 chars).

### Numbered-fragment example

A probe and an accept are a single fragment each:

```
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 0/1 P AQ
FiSH11-KEX1 F 9dK4mN2pQr7sT1uV3wX5yZ 0/1 A AQ
```

An INIT object, with the default 280 data characters per fragment, needs six
fragments (5 × 280 + 224 = 1624):

```
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 0/6 K <280 chars>
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 1/6 K <280 chars>
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 2/6 K <280 chars>
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 3/6 K <280 chars>
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 4/6 K <280 chars>
FiSH11-KEX1 F 3q2-7wZk1sJp0aQxR8bTnL 5/6 K <224 chars>
```

All fragments of an object share the same `object-id`, `count` and `type`.
They may arrive out of order; the receiver buffers them by `index` until the
object is complete.

## Exchange flow

1. Initiator → responder: probe `P`.
2. Responder → initiator: `A` if HKX-1 is supported, `U` otherwise.
3. On `A`, the initiator sends the `K`/INIT fragments. On `U` or timeout it
   falls back to X25519.
4. The responder reassembles INIT, generates its ephemeral X25519 keypair,
   encapsulates ML-KEM against the received `ek`, derives the key, stores it,
   and sends back `K`/RESPONSE fragments.
5. The initiator reassembles RESPONSE, decapsulates with its stored
   decapsulation key, derives the same key, and stores it.

A `K`/INIT may be processed even if no probe was seen, for interoperability
with peers that start the exchange directly. A peer that does not understand
the fragments simply ignores them.

## X25519 fallback

HKX-1 is opportunistic. If the peer answers `U`, does not answer, or does not
support the fragments, the initiator times out and uses the classic X25519
exchange instead. This keeps interoperability with older FiSH-11 builds at
the cost of losing post-quantum protection for that session.

## Key derivation

```
transcript = "FiSH11-HKX1" || init_x25519_pk || resp_x25519_pk
             || mlkem_ek || mlkem_ct
ikm        = ss_x25519 || ss_mlkem
salt       = SHA-256(transcript)
key        = HKDF-SHA256(salt, ikm,
                         info = "FiSH11-HKX1 X25519-MLKEM768 key", 32)
```

Both roles know every transcript field, so both derive the same 32-byte key.
The final key is used exactly like an X25519 result (ChaCha20-Poly1305 for
message encryption).

## Usage

Start a hybrid exchange with a user:

```
/fish11_keyx <nick>
```

FiSH-11 probes the peer and, if supported, runs HKX-1. The key is stored in
`fish_11.ini` like any other private-message key.

If the peer does not support HKX-1, or if you want to force the classic
exchange, use the existing X25519 command:

```
/fish11_X25519_INIT <nick>
```

The right-click key-exchange menu keeps working as before; HKX-1 is used when
both sides support it and X25519 otherwise.

## Security properties

- **Hybrid combiner.** The key depends on both shared secrets. Breaking one
  algorithm alone is not enough.
- **HKDF-SHA256.** The concatenated secrets are expanded with HKDF, with the
  full public transcript hashed into the salt.
- **Transcript binding.** Every public value (`init_x25519_pk`,
  `resp_x25519_pk`, `mlkem_ek`, `mlkem_ct`) is bound into the derivation, so
  tampering with any of them changes the resulting key.
- **Ephemeral keys.** X25519 secrets and ML-KEM decapsulation keys are
  per-exchange, kept in memory only, expire after 300 seconds, and are
  zeroized on drop. They never touch the INI file.
- **TOFU (trust on first use).** The derived key is stored under the peer's
  nickname. An existing different key is **not** silently overwritten, the
  same policy as the classic exchange. Verify fingerprints out of band if you
  need stronger assurance.
- **Input validation.** The exchange is rejected on a wrong version, an
  unexpected role, wrong payload lengths, an all-zero or low-order X25519
  peer key, an all-zero X25519 shared secret, or a failed ML-KEM
  decapsulation.

## Limitations

- **IRC line size.** IRC lines are limited (512 bytes including CRLF, less
  the prefix and command). HKX-1 therefore fragments, but the sender must
  still keep each resulting line under the server's limit. The default of
  280 data characters per fragment is configurable within `[64, 400]`.
- **Metadata is still visible.** Fragments are plain NOTICE text: the
  server sees the nicknames, channel, timing and the fact that a key
  exchange took place. Only the message content is protected, not who talks
  to whom.
- **Reassembly limits.** At most 64 fragments and 1 MiB per object, at most
  32 concurrent assemblies per source, and incomplete assemblies expire
  after 120 seconds. Inconsistent fragment metadata is rejected.
- **Legacy DH1080 unchanged.** The FiSH 10 (DH1080/Blowfish) path is not
  modified and provides no post-quantum protection.
- **Symmetric cipher unchanged.** ChaCha20-Poly1305 with 256-bit keys is
  already considered quantum-resistant at the required level; HKX-1 only
  strengthens the key agreement.
- **Opportunistic, not mandatory.** A peer that does not support HKX-1
  silently gets the X25519 fallback, which is not post-quantum safe.
