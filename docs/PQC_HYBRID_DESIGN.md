# FiSH-11 Hybrid Post-Quantum Key Exchange (HKX-1) — Design

Status: implementation spec (authoritative for this branch)
Algorithm: X25519 + ML-KEM-768 (FIPS 203), hybrid KEM, HKDF-SHA256
Wire prefix: `FiSH11-KEX1`

## 1. Goals and non-goals

Goal: add a post-quantum-safe key agreement to FiSH-11 while keeping the
existing X25519 exchange as a fallback.

- The hybrid shared secret stays secret unless BOTH X25519 and ML-KEM-768
  are broken.
- ML-KEM is always used together with X25519, never alone.
- The legacy DH1080/Blowfish (FiSH 10) path is NOT modified.

Non-goals: changing the symmetric cipher (ChaCha20-Poly1305 with 256-bit
keys is already quantum-resistant at the required level), replacing
X25519, or changing FCEP-1/FCEP-2 channel encryption.

## 2. Wire format

All messages are plain IRC NOTICE text (same style as `X25519_INIT:`), and
are fragmented with an explicit index/count so that a logical object can
exceed the IRC 512-byte line limit.

    FiSH11-KEX1 F <object-id> <index>/<count> <type> <b64url-data>

- `object-id`: 16 random bytes, base64url without padding (22 chars).
- `index`: zero-based decimal, `count`: total fragments, `1 <= count <= 64`,
  `0 <= index < count`.
- `type`: one ASCII char:
  - `P`: probe (initiator asks whether the peer supports HKX-1)
  - `A`: probe accept (responder supports HKX-1)
  - `U`: unsupported (peer asks to fall back)
  - `K`: key exchange payload
- `data`: base64url (RFC 4648 §5) without padding.

Object `P`: `data` = base64url of the single version byte `0x01`.
Object `A`: `data` = base64url of the single version byte `0x01`.
Object `U`: `data` is empty (the field is still present: `U `).

Object `K` (logical payload, before base64url):

    version  : 1 byte, 0x01
    role     : 1 byte, 0x01 = INIT, 0x02 = RESPONSE
    x25519   : 32 bytes, sender ephemeral X25519 public key
    kem_blob : INIT = ML-KEM-768 encapsulation key (1184 bytes)
               RESPONSE = ML-KEM-768 ciphertext (1088 bytes)

Sizes: INIT payload = 1218 bytes -> 1624 base64url chars; RESPONSE = 1122
bytes -> 1496 chars. With 280 data chars per fragment that is 6 fragments
each. A sender MUST keep every resulting IRC line below the server limit
(see §6).

## 3. Exchange flow

Initiator (I) and responder (R):

1. I -> R: probe `P` (1 fragment).
2. R -> I: `A` if supported, `U` otherwise.
3. I: on `A`, sends the `K`/INIT fragments. On `U` or timeout, falls back
   to the classic `X25519_INIT:` exchange.
4. R: reassembles INIT, generates an ephemeral X25519 keypair, encapsulates
   ML-KEM-768 against the received `ek`, derives the key, stores it, and
   sends back `K`/RESPONSE fragments.
5. I: reassembles RESPONSE, decapsulates with its stored `dk`, derives the
   key, stores it.

A `K`/INIT may be processed even if no probe was seen (interoperability).
An unknown/unsupported peer simply ignores the fragments; the initiator's
timeout triggers the X25519 fallback.

## 4. Key schedule

    transcript = "FiSH11-HKX1" || init_x25519_pk || resp_x25519_pk
                 || mlkem_ek || mlkem_ct
    ikm        = ss_x25519 || ss_mlkem
    salt       = SHA-256(transcript)
    key        = HKDF-SHA256(salt, ikm, info = "FiSH11-HKX1 X25519-MLKEM768 key", 32)

Both roles know every transcript field (INIT carries `init_x25519_pk` and
`mlkem_ek`; RESPONSE carries `resp_x25519_pk` and `mlkem_ct`), so both derive
the same key. The transcript is bound into the salt so that tampering with
any public value changes the key.

Reject the exchange if:
- `ss_x25519` is all zeros (low-order peer point);
- ML-KEM decapsulation fails;
- version != 1, role is unexpected, or payload lengths are wrong;
- the peer X25519 key is all-zero / a known low-order point
  (`crypto::validate_public_key`).

## 5. Storage and state

- The derived 32-byte key is stored exactly like the X25519 result:
  `config::set_key(nickname, key, network, overwrite, is_exchange)`.
  An existing different key MUST NOT be silently overwritten (same TOFU
  policy as `FiSH11_ProcessPublicKey`).
- Per-exchange ephemeral state (X25519 secret, ML-KEM decapsulation key,
  transcript fields) lives in memory only, keyed by `nick@network`, with a
  300-second TTL and pruned on access. It is zeroized on drop.
- The long-term keypair in the INI file is unchanged; it is used only by
  the classic fallback exchange.

## 6. Fragment limits (reassembly)

Same bounds as FCEP-2 §10.3:
- max 64 fragments per object, max 1 MiB reassembled;
- max 32 concurrent assemblies per IRC source;
- incomplete assemblies expire after 120 s;
- inconsistent count/type/object-id is rejected;
- a fragment for an unknown object-id starts an assembly only if under the
  per-source limit;
- configured data chars per fragment: default 280
  (`DEFAULT_FRAGMENT_DATA_CHARS`), bounded to `[64, 400]`.

## 7. Module and file layout (ownership)

| Path | Owner | Content |
|---|---|---|
| `fish_11_dll/src/crypto/hybrid.rs` | agent A | payload codec, key schedule, initiator/responder state, unit tests |
| `fish_11_dll/src/crypto/mod.rs` | agent A | `pub mod hybrid;` + re-export |
| `fish_11_dll/src/kex/mod.rs` | agent B | `pub mod fragment;` |
| `fish_11_dll/src/kex/fragment.rs` | agent B | envelope parse/serialize, fragmentation, reassembly + limits, unit tests |
| `fish_11_dll/src/lib.rs` | agent B | `pub mod kex;` |
| `scripts/mirc/modules/fish11_key_exchange.mrc` | agent C | probe/INIT/RESPONSE handlers, fallback timer, aliases |
| `scripts/mirc/fish_11.mrc` (only if not generated) | agent C | mirror of the module changes |
| `fuzz/fuzz_targets/fuzz_hybrid_kex.rs` + `fuzz/Cargo.toml` | agent D | fuzz envelope parsing/reassembly and K payload parsing |
| `docs/PQC_HYBRID.md` + `README.md` | agent D | user documentation and roadmap tick |
| `fish_11_dll/src/kex/session.rs` | wave 2 | pending exchanges, command generation, processing |
| `fish_11_dll/src/dll_interface/fish11_hybrid.rs` | wave 2 | `FiSH11_HybridInit`, `FiSH11_KexReceive` |
| `fish_11_dll/src/dll_interface/mod.rs` | wave 2 | module + re-exports |
| `fish_11_dll/tests/hybrid_kex_test.rs` | wave 2 | end-to-end initiator/responder test |

Rules: one owner per file, no cross-file edits outside the table, no
`Cargo.toml` changes (`ml-kem = "0.2"` is already added), no git commits.

## 8. Public API contract

`crypto/hybrid.rs`:

```rust
pub const HYBRID_VERSION: u8 = 1;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const INIT_PAYLOAD_LEN: usize = 1218;   // 1 + 1 + 32 + 1184
pub const RESPONSE_PAYLOAD_LEN: usize = 1122; // 1 + 1 + 32 + 1088

pub enum HybridRole { Init, Response }

/// Parse role/version/lengths. Returns role and the two public fields.
pub fn parse_payload(payload: &[u8]) -> Result<(HybridRole, [u8; 32], Vec<u8>)>;

/// Initiator: generate ephemeral X25519 + ML-KEM-768 keypair.
/// Returns the state (keep it) and the INIT payload (send it).
pub fn initiator_start() -> Result<(InitiatorState, Vec<u8>)>;

/// Initiator: consume the RESPONSE payload and derive the final key.
pub fn initiator_finish(state: InitiatorState, response: &[u8]) -> Result<[u8; 32]>;

/// Responder: consume the INIT payload, derive the final key and build the
/// RESPONSE payload.
pub fn responder_process(init: &[u8]) -> Result<([u8; 32], Vec<u8>)>;

/// Key schedule, exposed for tests.
pub fn derive_hybrid_key(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8; 32],
    transcript: &[u8],
) -> [u8; 32];
```

`InitiatorState` holds the X25519 secret and the ML-KEM decapsulation key,
zeroized on drop. Errors use `crate::error::FishError`.

`kex/fragment.rs`:

```rust
pub const WIRE_PREFIX: &str = "FiSH11-KEX1";
pub const DEFAULT_FRAGMENT_DATA_CHARS: usize = 280;

pub struct Envelope<'a> { pub object_id: &'a str, pub index: usize,
    pub count: usize, pub kind: char, pub data: &'a str }

pub fn parse_envelope(line: &str) -> Result<Option<Envelope<'_>>>; // None if prefix mismatch
pub fn encode_fragment(object_id: &str, index: usize, count: usize,
    kind: char, data_b64: &str) -> String;
pub fn fragment_object(kind: char, payload: &[u8], data_chars: usize)
    -> Result<(String, Vec<String>)>; // (object_id, lines)

pub struct Reassembler { /* per-source assemblies */ }
impl Reassembler {
    pub fn new() -> Self;
    pub fn ingest(&mut self, source: &str, line: &str, now: Instant)
        -> Result<Ingest>;  // Incomplete { index, count } | Complete { kind, payload } | Ignored
    pub fn prune(&mut self, now: Instant);
}
```

`Ingest::Complete` returns the decoded payload bytes and the type char.

## 9. DLL exports (wave 2)

- `FiSH11_HybridInit <nickname>` -> one `/notice <nick> :FiSH11-KEX1 F ...`
  line (or a status), parts separated by ` ~ ` (never ` | `: mIRC treats a
  substituted `|` as a command separator).
- `FiSH11_KexReceive <nickname> <full notice text>` -> same convention.
  Incomplete fragments return an empty string (nothing to display).
- `FiSH11_KexNext <nickname>` -> the next queued wire line, or empty when
  the queue is drained.

Why one line per call: mIRC caps each `$dll` result at 900 bytes
(`MIRC_DLL_RESULT_PAYLOAD_CAP`), while one HKX-1 object is ~1600 base64url
characters. The DLL therefore keeps a per-peer outbox and the script drains
it. The script also sends the drained fragments one at a time on a 2-second
timer, because mIRC's flood protection drops rapid bursts (`PING
FLOODCHECK`).

## 10. Testing requirements

- `crypto/hybrid.rs`: initiator/responder round trip derives equal keys;
  X25519-only and ML-KEM-only assumptions fail (different keys when either
  shared secret changes); wrong version, truncated payload, bad role,
  all-zero X25519 key rejected.
- `kex/fragment.rs`: round trip of a 1624-char payload; out-of-order
  fragments; duplicate metadata mismatch rejected; count/index bounds;
  expiry; per-source limit; oversized object rejected; malformed base64url
  rejected; a non-FiSH notice returns `None`.
- Fuzz target: feed arbitrary bytes to `parse_envelope` + `Reassembler::ingest`
  and to `hybrid::parse_payload`; must never panic.

## 11. Build and verification

From the worktree root:

    cargo check -p fish_11
    cargo test -p fish_11 hybrid
    cargo test -p fish_11 fragment
    cargo clippy -p fish_11 --all-targets -- -D warnings   # if clippy is installed
