//! Elligator2 stealth encoding for X25519 public keys.
//!
//! A raw X25519 public key is recognizable: it is a Montgomery u-coordinate,
//! so `u^3 + A*u^2 + u` is always a square. Elligator2 maps a representative
//! string to a curve point (and about half of the points back), which removes
//! that distinguisher.
//!
//! The representative goes on the wire; the Montgomery point goes into the
//! Diffie-Hellman computation and into the stored key.

use elligator2::{from_representative, to_representative};
use rand::RngCore;
use rand::rngs::OsRng;

/// Prefix used on the wire for an Elligator2-encoded public key.
pub const ELLIGATOR_PREFIX: &str = "X25519_ES:";

/// Encodes a Montgomery u-coordinate as a uniform-looking representative.
///
/// Returns `None` when the point has no preimage (about half of the points).
/// Callers should then fall back to the regular X25519 encoding.
pub fn encode_public_key(point: &[u8; 32]) -> Option<[u8; 32]> {
    let mut tweak = [0u8; 1];
    OsRng.fill_bytes(&mut tweak);
    to_representative(point, tweak[0])
}

/// Decodes a representative back to its Montgomery u-coordinate.
///
/// This is total: every 32-byte string maps to a curve point, so an observer
/// cannot filter on "decodes to nothing".
pub fn decode_representative(representative: &[u8; 32]) -> [u8; 32] {
    from_representative(representative)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elligator2::generate;

    #[test]
    fn generated_keys_roundtrip_through_representative() {
        for _ in 0..32 {
            let key = generate(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng))
                .expect("working RNG");
            let representative = to_representative(key.point(), 0x40).expect("dirty key encodes");
            assert_eq!(&decode_representative(&representative), key.point());
        }
    }

    #[test]
    fn decode_is_total_and_returns_curve_points() {
        for byte in [0u8, 1, 7, 42, 0x80, 0xff] {
            let representative = [byte; 32];
            let point = decode_representative(&representative);
            assert!(elligator2::is_montgomery_u(&point));
        }
    }

    #[test]
    fn encode_reports_representability() {
        // Encoding may fail for roughly half of the points; when it succeeds
        // the decoded value must be the original point.
        let key =
            generate(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng)).expect("working RNG");
        if let Some(representative) = encode_public_key(key.point()) {
            assert_eq!(&decode_representative(&representative), key.point());
        }
    }
}
