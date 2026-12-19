//! HKX-1 session state machine.
//!
//! This module drives one hybrid key exchange per peer, keyed by the
//! normalized `nick@network` tuple (design §3 and §5):
//!
//! - outgoing probes/accepts and the ephemeral initiator state are kept in
//!   memory only, with a 300-second TTL pruned on every access;
//! - incoming fragments are reassembled by a single global
//!   [`Reassembler`](crate::kex::fragment::Reassembler);
//! - the final 32-byte key is stored through the same configuration path as
//!   the X25519 exchange, with the same no-silent-overwrite TOFU policy.
//!
//! No secret ever leaves this module: the [`InitiatorState`] returned by
//! `initiator_start` is kept in [`PENDING`] and zeroized on drop by the
//! underlying `x25519-dalek` / `ml-kem` types. Status strings returned to the
//! interface layer are user-facing and contain no key material.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};

use crate::config;
use crate::crypto::hybrid::{self, HYBRID_VERSION, HybridRole, InitiatorState};
use crate::error::{FishError, Result};
use crate::kex::KexError;
use crate::kex::fragment::{self, DEFAULT_FRAGMENT_DATA_CHARS, Ingest, Reassembler};
use crate::utils::{base64_decode, normalize_nick};

/// How long an in-flight exchange is kept without progress.
pub const PENDING_TTL: Duration = Duration::from_secs(300);

/// In-memory pending exchanges, keyed by `nick@network`.
static PENDING: Lazy<RwLock<HashMap<String, Pending>>> = Lazy::new(|| RwLock::new(HashMap::new()));

/// Single global reassembler for incoming HKX-1 fragments.
static REASSEMBLER: Lazy<Mutex<Reassembler>> = Lazy::new(|| Mutex::new(Reassembler::new()));

/// Per-peer outgoing queue: creation time and pending wire lines.
type Outbox = HashMap<String, (Instant, VecDeque<String>)>;

/// Outgoing wire lines waiting to be handed to the client, keyed by peer.
///
/// mIRC caps each `$dll` result at 900 bytes
/// (`MIRC_DLL_RESULT_PAYLOAD_CAP`), while one HKX-1 object is ~1600
/// base64url characters. Every export therefore returns at most one line, and
/// the client drains the rest with `FiSH11_KexNext`.
static OUTBOX: Lazy<Mutex<Outbox>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// State of one in-flight exchange.
///
/// Holds ephemeral secrets for the initiator phase; those are zeroized when
/// the variant is dropped.
enum Pending {
    /// A probe was sent, waiting for the peer's accept/unsupported reply.
    ProbeSent {
        /// Object id of the probe (kept for correlation/diagnostics).
        #[allow(dead_code)]
        object_id: String,
        sent_at: Instant,
    },
    /// Our INIT was sent, waiting for the peer's RESPONSE.
    InitSent {
        /// Boxed: the ML-KEM decapsulation key is large, and the probe
        /// phase must not pay for it in every `Pending` value.
        initiator_state: Box<InitiatorState>,
        /// INIT payload already sent (public data: X25519 pk + ML-KEM ek).
        #[allow(dead_code)]
        init_payload: Vec<u8>,
        /// Object id of the INIT object (kept for correlation/diagnostics).
        #[allow(dead_code)]
        object_id: String,
        sent_at: Instant,
    },
}

/// Result of feeding one incoming NOTICE line to [`handle_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A fragmented object is still incomplete: display nothing.
    Incomplete,
    /// Nothing to do or to display.
    Nothing,
    /// Wire lines to send back to the peer.
    Lines(Vec<String>),
    /// A user-facing status message.
    Status(String),
}

impl Pending {
    fn sent_at(&self) -> Instant {
        match self {
            Self::ProbeSent { sent_at, .. } | Self::InitSent { sent_at, .. } => *sent_at,
        }
    }
}

/// Drop expired exchanges. Must be called with the lock held.
fn prune_locked(pending: &mut HashMap<String, Pending>, now: Instant) {
    pending.retain(|_, entry| now.saturating_duration_since(entry.sent_at()) < PENDING_TTL);
}

/// Normalized storage key for a peer.
fn peer_id(nickname: &str, network: &str) -> String {
    format!("{}@{}", normalize_nick(nickname), network)
}

/// Map a transport error onto the crate error type.
fn kex_error(error: KexError) -> FishError {
    FishError::InvalidInput(format!("HKX-1 transport error: {}", error))
}

/// Fragment a logical object into wire lines.
fn fragment_lines(kind: char, payload: &[u8]) -> Result<Vec<String>> {
    let (_object_id, lines) =
        fragment::fragment_object(kind, payload, DEFAULT_FRAGMENT_DATA_CHARS).map_err(kex_error)?;
    Ok(lines)
}

/// Queue all lines for `peer` and return at most the first one.
///
/// The caller (the mIRC script) sends the returned line, then calls
/// [`next_outgoing`] until it returns `None`.
fn queue_lines(nickname: &str, network: &str, lines: Vec<String>) -> Outcome {
    if lines.is_empty() {
        return Outcome::Nothing;
    }

    let peer = peer_id(nickname, network);
    let now = Instant::now();
    let mut outbox = OUTBOX.lock();
    outbox.retain(|_, (created, _)| now.saturating_duration_since(*created) < PENDING_TTL);

    let first = {
        let (_, queue) = outbox.entry(peer).or_insert_with(|| (now, VecDeque::new()));
        queue.extend(lines);
        queue.pop_front().unwrap_or_default()
    };

    Outcome::Lines(vec![first])
}

/// Pop the next queued outgoing wire line for `nickname`, if any.
pub fn next_outgoing(nickname: &str, network: &str) -> Option<String> {
    let peer = peer_id(nickname, network);
    let now = Instant::now();
    let mut outbox = OUTBOX.lock();
    outbox.retain(|_, (created, _)| now.saturating_duration_since(*created) < PENDING_TTL);

    let line = outbox.get_mut(&peer).and_then(|(_, queue)| queue.pop_front());
    if outbox.get(&peer).is_some_and(|(_, queue)| queue.is_empty()) {
        outbox.remove(&peer);
    }
    line
}

/// Fragment a logical object, also returning its object id.
fn fragment_with_id(kind: char, payload: &[u8]) -> Result<(String, Vec<String>)> {
    fragment::fragment_object(kind, payload, DEFAULT_FRAGMENT_DATA_CHARS).map_err(kex_error)
}

/// Our own nickname as configured (`FiSH11_SetNickname`), normalized.
fn local_nickname() -> String {
    config::with_config(|cfg| Ok(normalize_nick(&cfg.fish11.nickname))).unwrap_or_default()
}

/// Short SHA-256 fingerprint (first 8 bytes, hex) for display only.
///
/// Fingerprints are one-way digests, safe to show and log.
fn fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

/// Exact `nick@network` key lookup (with the legacy network-less fallback),
/// mirroring the X25519 TOFU path.
fn exact_key(nickname: &str, network: &str) -> Option<Vec<u8>> {
    let normalized = normalize_nick(nickname);
    config::with_config(|cfg| {
        let entry_key = format!("{}@{}", normalized, network);
        if let Some(encoded) = cfg.entries.get(&entry_key).and_then(|entry| entry.key.as_ref()) {
            return Ok(base64_decode(encoded).ok());
        }
        Ok(cfg.keys.get(&normalized).and_then(|key| base64_decode(key).ok()))
    })
    .ok()
    .flatten()
}

/// Refusal message for a key that would overwrite a different pinned key.
fn overwrite_refusal(
    nickname: &str,
    network: &str,
    existing: &[u8],
    derived: &[u8; 32],
) -> FishError {
    FishError::DuplicateEntry(format!(
        "HKX-1 key for {}@{} was not stored: an existing key is already pinned \
         (sha256:{}), but the derived key is sha256:{}. If you trust the new key, \
         delete the existing one explicitly first (FiSH11_FileDelKey {}), then retry.",
        normalize_nick(nickname),
        network,
        fingerprint(existing),
        fingerprint(derived),
        nickname
    ))
}

/// Store a derived key under `nick@network` without ever silently
/// overwriting a different existing key (TOFU, design §5).
///
/// - identical key already stored: keep it untouched;
/// - different key stored: refuse with SHA-256 fingerprints (never key bytes);
/// - no key: `config::set_key(..., overwrite = false, is_exchange = true)`.
fn store_peer_key(nickname: &str, network: &str, key: &[u8; 32]) -> Result<()> {
    match exact_key(nickname, network) {
        Some(existing) if existing.as_slice() == key => Ok(()),
        Some(existing) => Err(overwrite_refusal(nickname, network, &existing, key)),
        None => {
            config::set_key(nickname, key, Some(network), false, true).map_err(
                |error| match error {
                    FishError::DuplicateEntry(_) => match exact_key(nickname, network) {
                        Some(existing) => overwrite_refusal(nickname, network, &existing, key),
                        None => overwrite_refusal(nickname, network, &[], key),
                    },
                    other => other,
                },
            )
        }
    }
}

/// Start an HKX-1 exchange with `nickname` on `network`.
///
/// Returns the probe fragment line(s) to send.
pub fn start_exchange(nickname: &str, network: &str) -> Result<Vec<String>> {
    let nick = normalize_nick(nickname);
    if nick.is_empty() {
        return Err(FishError::InvalidInput("nickname is required".to_string()));
    }

    let now = Instant::now();
    let mut pending = PENDING.write();
    prune_locked(&mut pending, now);

    let peer = peer_id(&nick, network);
    if pending.contains_key(&peer) {
        return Err(FishError::InvalidInput(format!(
            "an HKX-1 exchange with {} is already in progress",
            nick
        )));
    }

    let (object_id, lines) = fragment_with_id('P', &[HYBRID_VERSION])?;
    pending.insert(peer, Pending::ProbeSent { object_id, sent_at: now });
    drop(pending);

    Ok(match queue_lines(&nick, network, lines) {
        Outcome::Lines(lines) => lines,
        _ => Vec::new(),
    })
}

/// Cancel any pending exchange with `nickname` (timeout fallback).
pub fn cancel(nickname: &str, network: &str) {
    let mut pending = PENDING.write();
    prune_locked(&mut pending, Instant::now());
    pending.remove(&peer_id(nickname, network));
}

/// Feed one incoming NOTICE line received from `nickname`.
pub fn handle_line(nickname: &str, network: &str, line: &str) -> Result<Outcome> {
    let nick = normalize_nick(nickname);
    if nick.is_empty() {
        return Err(FishError::InvalidInput("nickname is required".to_string()));
    }

    let source = peer_id(&nick, network);
    let ingest = {
        let mut reassembler = REASSEMBLER.lock();
        reassembler.ingest(&source, line, Instant::now()).map_err(kex_error)?
    };

    match ingest {
        Ingest::Ignored => Ok(Outcome::Nothing),
        Ingest::Incomplete { .. } => Ok(Outcome::Incomplete),
        Ingest::Complete { kind, payload } => process_object(&nick, network, kind, &payload),
    }
}

/// Dispatch one fully reassembled object.
fn process_object(nick: &str, network: &str, kind: char, payload: &[u8]) -> Result<Outcome> {
    match kind {
        'P' => on_probe(nick, network, payload),
        'A' => on_accept(nick, network, payload),
        'U' => on_unsupported(nick, network),
        'K' => on_key(nick, network, payload),
        _ => Ok(Outcome::Nothing),
    }
}

/// Peer probe: always answer with an accept.
///
/// Refusing while an exchange is pending would deadlock two peers that
/// probe each other at the same time. Simultaneous initiation is resolved
/// deterministically later, when the INIT objects cross (see [`on_init`]).
fn on_probe(nick: &str, _network: &str, payload: &[u8]) -> Result<Outcome> {
    if payload != [HYBRID_VERSION] {
        return Err(FishError::InvalidInput(format!(
            "unsupported HKX-1 probe version from {}",
            nick
        )));
    }

    Ok(Outcome::Lines(fragment_lines('A', &[HYBRID_VERSION])?))
}

/// Peer accept: only meaningful after our probe; sends our INIT.
fn on_accept(nick: &str, network: &str, payload: &[u8]) -> Result<Outcome> {
    if payload != [HYBRID_VERSION] {
        return Err(FishError::InvalidInput(format!(
            "unsupported HKX-1 accept version from {}",
            nick
        )));
    }

    let peer = peer_id(nick, network);
    let now = Instant::now();
    let mut pending = PENDING.write();
    prune_locked(&mut pending, now);

    if !matches!(pending.get(&peer), Some(Pending::ProbeSent { .. })) {
        return Ok(Outcome::Nothing);
    }
    pending.remove(&peer);

    let (initiator_state, init_payload) = hybrid::initiator_start()?;
    let (object_id, lines) = fragment_with_id('K', &init_payload)?;
    pending.insert(
        peer,
        Pending::InitSent {
            initiator_state: Box::new(initiator_state),
            init_payload,
            object_id,
            sent_at: now,
        },
    );
    drop(pending);

    Ok(queue_lines(nick, network, lines))
}

/// Peer does not support HKX-1: clear state and tell the user to fall back.
fn on_unsupported(nick: &str, network: &str) -> Result<Outcome> {
    let mut pending = PENDING.write();
    prune_locked(&mut pending, Instant::now());
    pending.remove(&peer_id(nick, network));
    Ok(Outcome::Status(format!(
        "HKX-1: {} does not support the hybrid key exchange; falling back to X25519.",
        nick
    )))
}

/// A `K` object: INIT or RESPONSE.
fn on_key(nick: &str, network: &str, payload: &[u8]) -> Result<Outcome> {
    let (role, _x25519_public, _kem_blob) = hybrid::parse_payload(payload)?;

    match role {
        HybridRole::Init => on_init(nick, network, payload),
        HybridRole::Response => on_response(nick, network, payload),
    }
}

/// Peer INIT: resolve simultaneous initiation, then act as responder.
fn on_init(nick: &str, network: &str, payload: &[u8]) -> Result<Outcome> {
    let peer = peer_id(nick, network);
    let mut pending = PENDING.write();
    prune_locked(&mut pending, Instant::now());

    // Snapshot the phase as a Copy value to release the map borrow before
    // any mutation (removing an `InitSent` drops its zeroized secrets).
    let phase = pending.get(&peer).map(|entry| match entry {
        Pending::ProbeSent { .. } => 1u8,
        Pending::InitSent { .. } => 2u8,
    });

    let respond = match phase {
        Some(2) => {
            // Simultaneous initiation: the lexicographically smaller
            // normalized nickname wins as initiator.
            let local = local_nickname();
            let peer_wins = local.is_empty() || nick < local.as_str();
            if peer_wins {
                // Drop our ephemeral state (zeroized) and answer as responder.
                pending.remove(&peer);
                true
            } else {
                false
            }
        }
        Some(_) => {
            // The peer initiated first: our probe is moot.
            pending.remove(&peer);
            true
        }
        None => true,
    };
    drop(pending);

    if !respond {
        return Ok(Outcome::Status(format!(
            "HKX-1: ignoring the INIT from {} (simultaneous initiation, our INIT wins).",
            nick
        )));
    }

    let (key, response) = hybrid::responder_process(payload)?;
    store_peer_key(nick, network, &key)?;

    Ok(queue_lines(nick, network, fragment_lines('K', &response)?))
}

/// Peer RESPONSE: finish our INIT if one is pending.
fn on_response(nick: &str, network: &str, payload: &[u8]) -> Result<Outcome> {
    let peer = peer_id(nick, network);
    let mut pending = PENDING.write();
    prune_locked(&mut pending, Instant::now());

    let state = if matches!(pending.get(&peer), Some(Pending::InitSent { .. })) {
        pending.remove(&peer)
    } else {
        None
    };
    drop(pending);

    let Some(Pending::InitSent { initiator_state, .. }) = state else {
        return Ok(Outcome::Nothing);
    };

    // On failure the pending state is already gone: a bad RESPONSE cannot be
    // retried against the same ephemeral state.
    let key = hybrid::initiator_finish(*initiator_state, payload)?;
    store_peer_key(nick, network, &key)?;

    Ok(Outcome::Status(format!(
        "HKX-1: key exchange with {} complete (X25519 + ML-KEM-768).",
        nick
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_peer_id_is_normalized() {
        assert_eq!(peer_id("  Alice ", "net"), "alice@net");
    }

    #[test]
    fn test_fingerprint_is_stable_and_short() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_eq!(fingerprint(&a), fingerprint(&a));
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&a).len(), 16);
    }

    #[test]
    fn test_prune_drops_expired_entries() {
        let now = Instant::now();
        let mut map = HashMap::new();
        map.insert(
            "old@net".to_string(),
            Pending::ProbeSent { object_id: "x".to_string(), sent_at: now - PENDING_TTL },
        );
        map.insert(
            "fresh@net".to_string(),
            Pending::ProbeSent { object_id: "y".to_string(), sent_at: now },
        );

        prune_locked(&mut map, now);

        assert!(!map.contains_key("old@net"));
        assert!(map.contains_key("fresh@net"));
    }

    #[test]
    fn test_non_fragment_line_is_nothing() {
        let outcome = handle_line("test_nothing_peer", "testnet", "hello there").unwrap();
        assert_eq!(outcome, Outcome::Nothing);
    }

    #[test]
    fn test_start_exchange_rejects_empty_nick() {
        assert!(start_exchange("   ", "testnet").is_err());
    }

    #[test]
    fn test_overwrite_refusal_contains_fingerprints_not_keys() {
        let existing = [7u8; 32];
        let derived = [9u8; 32];
        let error = overwrite_refusal("alice", "net", &existing, &derived);
        let message = error.to_string();

        assert!(message.contains(&fingerprint(&existing)));
        assert!(message.contains(&fingerprint(&derived)));
        assert!(message.contains("FiSH11_FileDelKey"));
        assert!(!message.contains(&hex::encode(existing)));
        assert!(!message.contains(&hex::encode(derived)));
    }
}
