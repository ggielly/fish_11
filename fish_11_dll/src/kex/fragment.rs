//! Numbered-fragment transport for HKX-1 objects.
//!
//! Wire grammar (design §2):
//!
//! ```text
//! FiSH11-KEX1 F <object-id> <index>/<count> <type> <b64url-data>
//! ```
//!
//! Every field is bounded and validated before use, so arbitrary input from
//! the network can never trigger a panic or an unbounded allocation.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;

use super::{KexError, Result};

/// Prefix that identifies an HKX-1 transport line.
pub const WIRE_PREFIX: &str = "FiSH11-KEX1";

/// Default number of base64url data characters carried per fragment.
pub const DEFAULT_FRAGMENT_DATA_CHARS: usize = 280;

/// Minimum configurable fragment data size.
pub const MIN_FRAGMENT_DATA_CHARS: usize = 64;

/// Maximum configurable fragment data size.
pub const MAX_FRAGMENT_DATA_CHARS: usize = 400;

/// Maximum number of fragments in one logical object.
pub const MAX_FRAGMENTS: usize = 64;

/// Maximum reassembled object size (1 MiB).
pub const MAX_OBJECT_SIZE: usize = 1024 * 1024;

/// Maximum number of concurrent assemblies kept per IRC source.
pub const MAX_ASSEMBLIES_PER_SOURCE: usize = 32;

/// How long an incomplete assembly is kept without progress.
pub const ASSEMBLY_EXPIRY: Duration = Duration::from_secs(120);

/// Maximum object-id length.
const MAX_OBJECT_ID_LEN: usize = 64;

/// Marker field that follows the wire prefix.
const FRAGMENT_MARKER: char = 'F';

/// One parsed fragment envelope, borrowing from the input line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Logical object identifier (base64url, 1..=64 chars).
    pub object_id: &'a str,
    /// Zero-based fragment index.
    pub index: usize,
    /// Total number of fragments in the object.
    pub count: usize,
    /// Object type character (probe/accept/unsupported/key).
    pub kind: char,
    /// base64url fragment data (may be empty).
    pub data: &'a str,
}

/// Outcome of feeding one line to a [`Reassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingest {
    /// More fragments are needed.
    Incomplete { index: usize, count: usize },
    /// The object is complete and decoded.
    Complete { kind: char, payload: Vec<u8> },
    /// The line was not a fragment, or was a duplicate of a finished object.
    Ignored,
}

fn is_object_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OBJECT_ID_LEN
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_data(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_kind(s: &str) -> Option<char> {
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_alphanumeric() => Some(c),
        _ => None,
    }
}

/// Parse one wire line.
///
/// Returns `Ok(None)` when the line does not start with [`WIRE_PREFIX`], so a
/// caller can safely feed every incoming NOTICE to it. A line that starts with
/// the prefix but is malformed is an error.
pub fn parse_envelope(line: &str) -> Result<Option<Envelope<'_>>> {
    let line = line.trim_end_matches(['\r', '\n']);
    if !line.starts_with(WIRE_PREFIX) {
        return Ok(None);
    }

    let rest = &line[WIRE_PREFIX.len()..];
    let rest = rest
        .strip_prefix(' ')
        .ok_or_else(|| KexError::InvalidEnvelope("missing separator after prefix".into()))?;

    let mut fields = rest.split(' ');
    let marker =
        fields.next().ok_or_else(|| KexError::InvalidEnvelope("missing fragment marker".into()))?;
    if marker.len() != 1 || !marker.starts_with(FRAGMENT_MARKER) {
        return Err(KexError::InvalidEnvelope("unexpected fragment marker".into()));
    }

    let object_id =
        fields.next().ok_or_else(|| KexError::InvalidEnvelope("missing object id".into()))?;
    if !is_object_id(object_id) {
        return Err(KexError::InvalidEnvelope("invalid object id".into()));
    }

    let index_count =
        fields.next().ok_or_else(|| KexError::InvalidEnvelope("missing index/count".into()))?;
    let (index_str, count_str) = index_count
        .split_once('/')
        .ok_or_else(|| KexError::InvalidEnvelope("index/count must be <index>/<count>".into()))?;
    let index: usize = index_str
        .parse()
        .map_err(|_| KexError::InvalidEnvelope("invalid fragment index".into()))?;
    let count: usize = count_str
        .parse()
        .map_err(|_| KexError::InvalidEnvelope("invalid fragment count".into()))?;
    if count == 0 || count > MAX_FRAGMENTS {
        return Err(KexError::InvalidEnvelope("fragment count out of range".into()));
    }
    if index >= count {
        return Err(KexError::InvalidEnvelope("fragment index out of range".into()));
    }

    let kind_str = fields.next().ok_or_else(|| KexError::InvalidEnvelope("missing type".into()))?;
    let kind = is_kind(kind_str).ok_or(KexError::InvalidKind)?;

    // The data field may be empty (`U ` lines) and IRC may trim the trailing
    // space, so a missing final field is accepted as empty data.
    let data = fields.next().unwrap_or("");
    if fields.next().is_some() {
        return Err(KexError::InvalidEnvelope("too many fields".into()));
    }
    if !is_data(data) {
        return Err(KexError::InvalidEnvelope("invalid fragment data characters".into()));
    }

    Ok(Some(Envelope { object_id, index, count, kind, data }))
}

/// Serialize one fragment line.
///
/// The caller is responsible for having validated the fields; use
/// [`parse_envelope`] on the result if that matters.
pub fn encode_fragment(
    object_id: &str,
    index: usize,
    count: usize,
    kind: char,
    data_b64: &str,
) -> String {
    format!("{} F {} {}/{} {} {}", WIRE_PREFIX, object_id, index, count, kind, data_b64)
}

fn random_object_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Split a logical payload into fragments.
///
/// Returns the fresh object id and the ordered wire lines. `data_chars` is the
/// number of base64url characters per fragment, clamped to
/// `[64, 400]`.
pub fn fragment_object(
    kind: char,
    payload: &[u8],
    data_chars: usize,
) -> Result<(String, Vec<String>)> {
    if !kind.is_ascii_alphanumeric() {
        return Err(KexError::InvalidKind);
    }
    if payload.len() > MAX_OBJECT_SIZE {
        return Err(KexError::ObjectTooLarge);
    }

    let data_chars = data_chars.clamp(MIN_FRAGMENT_DATA_CHARS, MAX_FRAGMENT_DATA_CHARS);
    let encoded = URL_SAFE_NO_PAD.encode(payload);

    let count = if encoded.is_empty() { 1 } else { encoded.len().div_ceil(data_chars) };
    if count > MAX_FRAGMENTS {
        return Err(KexError::TooManyFragments);
    }

    let object_id = random_object_id();
    let mut lines = Vec::with_capacity(count);

    if encoded.is_empty() {
        lines.push(encode_fragment(&object_id, 0, 1, kind, ""));
    } else {
        for (index, chunk) in encoded.as_bytes().chunks(data_chars).enumerate() {
            // The encoded payload is ASCII, so this conversion is lossless.
            let data = std::str::from_utf8(chunk)
                .map_err(|_| KexError::InvalidEnvelope("non-ASCII fragment data".into()))?;
            lines.push(encode_fragment(&object_id, index, count, kind, data));
        }
    }

    debug_assert_eq!(lines.len(), count);
    Ok((object_id, lines))
}

struct Assembly {
    kind: char,
    count: usize,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    total_len: usize,
    last_seen: Instant,
    complete: bool,
}

impl Assembly {
    fn assemble(&self) -> Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(self.total_len);
        for part in &self.parts {
            match part {
                Some(bytes) => payload.extend_from_slice(bytes),
                None => return Err(KexError::InconsistentMetadata),
            }
        }
        Ok(payload)
    }
}

#[derive(Default)]
struct SourceState {
    assemblies: HashMap<String, Assembly>,
}

/// Reassembles fragmented objects, keyed per IRC source.
#[derive(Default)]
pub struct Reassembler {
    sources: HashMap<String, SourceState>,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one line received from `source` at time `now`.
    ///
    /// Expired assemblies are pruned first. Non-fragment lines yield
    /// [`Ingest::Ignored`].
    pub fn ingest(&mut self, source: &str, line: &str, now: Instant) -> Result<Ingest> {
        self.prune(now);

        let envelope = match parse_envelope(line)? {
            Some(envelope) => envelope,
            None => return Ok(Ingest::Ignored),
        };

        let decoded = URL_SAFE_NO_PAD.decode(envelope.data)?;

        let state = self.sources.entry(source.to_string()).or_default();

        if let Some(assembly) = state.assemblies.get_mut(envelope.object_id) {
            if assembly.complete {
                return Ok(Ingest::Ignored);
            }
            if assembly.count != envelope.count || assembly.kind != envelope.kind {
                return Err(KexError::InconsistentMetadata);
            }
            if assembly.parts[envelope.index].is_some() {
                // A retransmitted fragment is tolerated and changes nothing.
                return Ok(Ingest::Incomplete { index: envelope.index, count: envelope.count });
            }
            if assembly.total_len.saturating_add(decoded.len()) > MAX_OBJECT_SIZE {
                return Err(KexError::ObjectTooLarge);
            }

            assembly.total_len += decoded.len();
            assembly.parts[envelope.index] = Some(decoded);
            assembly.received += 1;
            assembly.last_seen = now;

            if assembly.received == assembly.count {
                let payload = assembly.assemble()?;
                assembly.complete = true;
                return Ok(Ingest::Complete { kind: assembly.kind, payload });
            }
            return Ok(Ingest::Incomplete { index: envelope.index, count: envelope.count });
        }

        if state.assemblies.len() >= MAX_ASSEMBLIES_PER_SOURCE {
            return Err(KexError::TooManyAssemblies);
        }
        if decoded.len() > MAX_OBJECT_SIZE {
            return Err(KexError::ObjectTooLarge);
        }

        let mut parts = vec![None; envelope.count];
        parts[envelope.index] = Some(decoded.clone());
        let assembly = Assembly {
            kind: envelope.kind,
            count: envelope.count,
            parts,
            received: 1,
            total_len: decoded.len(),
            last_seen: now,
            complete: false,
        };

        if assembly.count == 1 {
            let payload = assembly.assemble()?;
            let mut assembly = assembly;
            assembly.complete = true;
            state.assemblies.insert(envelope.object_id.to_string(), assembly);
            return Ok(Ingest::Complete { kind: envelope.kind, payload });
        }

        state.assemblies.insert(envelope.object_id.to_string(), assembly);
        Ok(Ingest::Incomplete { index: envelope.index, count: envelope.count })
    }

    /// Drop assemblies that have seen no progress for [`ASSEMBLY_EXPIRY`].
    pub fn prune(&mut self, now: Instant) {
        for state in self.sources.values_mut() {
            state.assemblies.retain(|_, assembly| {
                now.saturating_duration_since(assembly.last_seen) < ASSEMBLY_EXPIRY
            });
        }
        self.sources.retain(|_, state| !state.assemblies.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "alice@testnet";

    fn line(id: &str, index: usize, count: usize, kind: char, data: &str) -> String {
        encode_fragment(id, index, count, kind, data)
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn round_trip_1624_byte_payload() {
        let payload: Vec<u8> = (0..1624).map(|i| (i % 251) as u8).collect();
        let (object_id, lines) =
            fragment_object('K', &payload, DEFAULT_FRAGMENT_DATA_CHARS).unwrap();
        assert!(lines.len() > 1 && lines.len() <= MAX_FRAGMENTS);

        let mut r = Reassembler::new();
        let now = Instant::now();
        let mut last = Ingest::Ignored;
        for l in &lines {
            last = r.ingest(SRC, l, now).unwrap();
        }
        match last {
            Ingest::Complete { kind, payload: out } => {
                assert_eq!(kind, 'K');
                assert_eq!(out, payload);
            }
            other => panic!("expected complete, got {:?}", other),
        }

        // Every line round-trips through the parser with the same object id.
        for (i, l) in lines.iter().enumerate() {
            let env = parse_envelope(l).unwrap().unwrap();
            assert_eq!(env.object_id, object_id);
            assert_eq!(env.index, i);
            assert_eq!(env.count, lines.len());
            assert_eq!(env.kind, 'K');
        }
    }

    #[test]
    fn out_of_order_fragments() {
        let payload = b"the quick brown fox jumps over the lazy dog".repeat(20);
        let (_, lines) = fragment_object('K', &payload, 64).unwrap();

        let mut r = Reassembler::new();
        let now = Instant::now();
        let mut out = None;
        // Feed in reverse order: the last fragment arrives first.
        for l in lines.iter().rev() {
            if let Ingest::Complete { kind, payload } = r.ingest(SRC, l, now).unwrap() {
                out = Some((kind, payload));
            }
        }
        let (kind, out) = out.expect("must complete");
        assert_eq!(kind, 'K');
        assert_eq!(out, payload);
    }

    #[test]
    fn duplicate_fragment_is_tolerated() {
        let payload = b"duplicate tolerance payload".repeat(10);
        let (_, lines) = fragment_object('K', &payload, 64).unwrap();
        assert!(lines.len() >= 2);

        let mut r = Reassembler::new();
        let now = Instant::now();

        let first = r.ingest(SRC, &lines[0], now).unwrap();
        assert!(matches!(first, Ingest::Incomplete { .. }));
        // Same fragment again: still incomplete, no error.
        let again = r.ingest(SRC, &lines[0], now).unwrap();
        assert!(matches!(again, Ingest::Incomplete { .. }));

        let mut last = Ingest::Ignored;
        for l in &lines[1..] {
            last = r.ingest(SRC, l, now).unwrap();
        }
        match last {
            Ingest::Complete { kind, payload: out } => {
                assert_eq!(kind, 'K');
                assert_eq!(out, payload);
            }
            other => panic!("expected complete, got {:?}", other),
        }

        // A fragment for an already-complete object is ignored.
        assert_eq!(r.ingest(SRC, &lines[0], now).unwrap(), Ingest::Ignored);
    }

    #[test]
    fn inconsistent_count_or_kind_rejected() {
        let mut r = Reassembler::new();
        let now = Instant::now();

        assert!(matches!(
            r.ingest(SRC, &line("obj1", 0, 3, 'K', "AAAA"), now).unwrap(),
            Ingest::Incomplete { .. }
        ));
        assert!(matches!(
            r.ingest(SRC, &line("obj1", 1, 4, 'K', "AAAA"), now),
            Err(KexError::InconsistentMetadata)
        ));
        assert!(matches!(
            r.ingest(SRC, &line("obj1", 1, 3, 'P', "AAAA"), now),
            Err(KexError::InconsistentMetadata)
        ));
    }

    #[test]
    fn index_and_count_bounds_rejected() {
        // count == 0
        assert!(parse_envelope(&line("obj", 0, 0, 'K', "AA")).is_err());
        // count > 64
        assert!(parse_envelope(&line("obj", 0, 65, 'K', "AA")).is_err());
        // index == count
        assert!(parse_envelope(&line("obj", 2, 2, 'K', "AA")).is_err());
        // index > count
        assert!(parse_envelope(&line("obj", 5, 2, 'K', "AA")).is_err());
        // non-decimal fields
        assert!(parse_envelope("FiSH11-KEX1 F obj x/2 K AA").is_err());
        assert!(parse_envelope("FiSH11-KEX1 F obj 0/y K AA").is_err());
        // object id too long / bad characters
        let long_id = "a".repeat(65);
        assert!(parse_envelope(&line(&long_id, 0, 1, 'K', "AA")).is_err());
        assert!(parse_envelope(&line("bad.id", 0, 1, 'K', "AA")).is_err());
        // multiple-character kind
        assert!(parse_envelope(&line("obj", 0, 1, 'K', "AA").replace(" K ", " KK ")).is_err());
    }

    #[test]
    fn malformed_base64url_rejected() {
        let mut r = Reassembler::new();
        let now = Instant::now();
        // A single base64url character cannot decode to whole bytes.
        let bad = line("obj", 0, 2, 'K', "A");
        assert!(matches!(r.ingest(SRC, &bad, now), Err(KexError::Base64(_))));
    }

    #[test]
    fn non_fish_line_returns_none_and_is_ignored() {
        assert_eq!(parse_envelope("NOTICE: hello there").unwrap(), None);
        assert_eq!(parse_envelope("X25519_INIT:AAAA").unwrap(), None);
        assert_eq!(parse_envelope("").unwrap(), None);

        let mut r = Reassembler::new();
        assert_eq!(r.ingest(SRC, "PRIVMSG #chan :hi", Instant::now()).unwrap(), Ingest::Ignored);
    }

    #[test]
    fn assemblies_expire_after_120s() {
        let mut r = Reassembler::new();
        let t0 = Instant::now();

        assert!(matches!(
            r.ingest(SRC, &line("exp", 0, 2, 'K', "AAAA"), t0).unwrap(),
            Ingest::Incomplete { .. }
        ));

        // 121 s later the first fragment is gone: index 1 starts a new assembly.
        let t1 = t0 + Duration::from_secs(121);
        assert!(matches!(
            r.ingest(SRC, &line("exp", 1, 2, 'K', "AAAA"), t1).unwrap(),
            Ingest::Incomplete { .. }
        ));
        // Feeding index 0 now completes the fresh assembly.
        match r.ingest(SRC, &line("exp", 0, 2, 'K', "AAAA"), t1).unwrap() {
            Ingest::Complete { kind, payload } => {
                assert_eq!(kind, 'K');
                assert_eq!(payload, vec![0u8; 6]);
            }
            other => panic!("expected complete after restart, got {:?}", other),
        }
    }

    #[test]
    fn per_source_concurrency_limit() {
        let mut r = Reassembler::new();
        let now = Instant::now();

        for i in 0..MAX_ASSEMBLIES_PER_SOURCE {
            let id = format!("obj{}", i);
            assert!(matches!(
                r.ingest(SRC, &line(&id, 0, 2, 'K', "AAAA"), now).unwrap(),
                Ingest::Incomplete { .. }
            ));
        }
        assert!(matches!(
            r.ingest(SRC, &line("one-too-many", 0, 2, 'K', "AAAA"), now),
            Err(KexError::TooManyAssemblies)
        ));
        // Another source is unaffected.
        assert!(matches!(
            r.ingest("bob@testnet", &line("fresh", 0, 2, 'K', "AAAA"), now).unwrap(),
            Ingest::Incomplete { .. }
        ));
    }

    #[test]
    fn oversized_object_rejected() {
        let mut r = Reassembler::new();
        let now = Instant::now();

        // ~20 KB per fragment, 64 fragments: exceeds 1 MiB well before the end.
        let big = b64(&vec![0u8; 20_000]);
        let mut err = None;
        for index in 0..MAX_FRAGMENTS {
            match r.ingest(SRC, &line("big", index, MAX_FRAGMENTS, 'K', &big), now) {
                Ok(_) => {}
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert!(matches!(err, Some(KexError::ObjectTooLarge)));
    }

    #[test]
    fn empty_payload_round_trips_as_one_fragment() {
        let (_, lines) = fragment_object('U', &[], DEFAULT_FRAGMENT_DATA_CHARS).unwrap();
        assert_eq!(lines.len(), 1);

        let mut r = Reassembler::new();
        match r.ingest(SRC, &lines[0], Instant::now()).unwrap() {
            Ingest::Complete { kind, payload } => {
                assert_eq!(kind, 'U');
                assert!(payload.is_empty());
            }
            other => panic!("expected complete, got {:?}", other),
        }
    }
}
