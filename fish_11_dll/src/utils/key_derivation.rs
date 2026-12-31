//! Key derivation utilities
//!
//! This module provides common functions for deriving cryptographic keys from various inputs
//! such as passwords or plain text strings.
//!
//! SECURITY NOTES:
//! - [`derive_key_from_password`] is a FAST KDF (a single HKDF-SHA256 pass with
//!   a fixed, public salt). It does not slow down brute force. It is acceptable
//!   for local, high-entropy manual channel keys but not for low-entropy
//!   passwords. `argon2` is not available in this crate, so no memory-hard KDF
//!   can be used here without adding a dependency (which this crate avoids).
//! - [`derive_shared_password_key`] is versioned: V1 reproduces the historical
//!   FiSH-compatible derivation exactly and remains the default; V2 is an
//!   explicit opt-in PBKDF2-HMAC-SHA256 hardening that is NOT interoperable
//!   with other FiSH clients unless both sides agree on it.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::unified_error::{DllError, DllResult};

/// Minimum accepted length for user-chosen passwords / shared keys.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Historical shared-password derivation (HKDF-SHA256, empty info).
///
/// This is what existing FiSH clients use; changing it breaks interoperability.
pub const SHARED_KDF_V1_LEGACY_HKDF: u8 = 1;

/// Hardened opt-in derivation (PBKDF2-HMAC-SHA256).
///
/// Both peers must agree to use it; there is no wire negotiation.
pub const SHARED_KDF_V2_PBKDF2: u8 = 2;

/// PBKDF2 iteration count used by [`SHARED_KDF_V2_PBKDF2`].
pub const SHARED_KDF_V2_ROUNDS: u32 = 100_000;

/// Derives a 32-byte cryptographic key from password/short key material using HKDF
///
/// SECURITY: fast KDF with a fixed, public salt; see the module docs. Enforces
/// a minimum length of [`MIN_PASSWORD_LEN`] but is not a substitute for a
/// memory-hard password hash.
pub fn derive_key_from_password(password: &str) -> DllResult<[u8; 32]> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(DllError::InvalidInput {
            param: "password".to_string(),
            reason: format!("password must be at least {} characters", MIN_PASSWORD_LEN),
        });
    }

    // Use a salt to prevent rainbow table attacks
    let salt = b"FiSH11-DerivedKey";

    // Use the password as IKM (input key material)
    let ikm = password.as_bytes();

    // Derive a 32-byte key using HKDF-SHA256
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut output = [0u8; 32];

    hkdf.expand(b"key-expansion", &mut output).map_err(|e| DllError::InvalidInput {
        param: "password".to_string(),
        reason: format!("HKDF key derivation failed: {}", e),
    })?;

    Ok(output)
}

/// Versioned derivation for interoperable shared passwords.
///
/// V1 (`SHARED_KDF_V1_LEGACY_HKDF`) is byte-for-byte the historical behavior:
/// `HKDF-SHA256(salt = context, ikm = password, info = "")`. It must stay the
/// default for compatibility with other FiSH clients.
///
/// V2 (`SHARED_KDF_V2_PBKDF2`) is an explicit opt-in hardening using
/// PBKDF2-HMAC-SHA256 with [`SHARED_KDF_V2_ROUNDS`] iterations. It is only
/// usable when both peers agree on it; there is no wire negotiation.
pub fn derive_shared_password_key(
    password: &str,
    context: &[u8],
    version: u8,
) -> DllResult<[u8; 32]> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(DllError::InvalidInput {
            param: "password".to_string(),
            reason: format!("password must be at least {} characters", MIN_PASSWORD_LEN),
        });
    }

    match version {
        SHARED_KDF_V1_LEGACY_HKDF => {
            let hkdf = Hkdf::<Sha256>::new(Some(context), password.as_bytes());
            let mut output = [0u8; 32];
            hkdf.expand(&[], &mut output).map_err(|_| DllError::KeyDerivationFailed)?;
            Ok(output)
        }
        SHARED_KDF_V2_PBKDF2 => {
            let mut output = [0u8; 32];
            pbkdf2_hmac_sha256(password.as_bytes(), context, SHARED_KDF_V2_ROUNDS, &mut output)?;
            Ok(output)
        }
        _ => Err(DllError::InvalidInput {
            param: "version".to_string(),
            reason: format!("unsupported key derivation version: {}", version),
        }),
    }
}

/// PBKDF2-HMAC-SHA256 (RFC 8018) producing a single 32-byte block.
fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8; 32],
) -> DllResult<()> {
    type HmacSha256 = Hmac<Sha256>;

    if rounds == 0 {
        return Err(DllError::InvalidInput {
            param: "rounds".to_string(),
            reason: "iteration count must be greater than zero".to_string(),
        });
    }

    let mut mac =
        HmacSha256::new_from_slice(password).map_err(|_| DllError::KeyDerivationFailed)?;
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut block = u.clone();

    for _ in 1..rounds {
        let mut mac =
            HmacSha256::new_from_slice(password).map_err(|_| DllError::KeyDerivationFailed)?;
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (acc, next) in block.iter_mut().zip(u.iter()) {
            *acc ^= next;
        }
    }

    output.copy_from_slice(&block);
    Ok(())
}

/// Converts plain text to a key suitable for legacy systems (4-56 bytes)
/// Uses SHA-256 hashing and truncates to a valid Blowfish key length
pub fn text_to_legacy_key(text: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let result = hasher.finalize();

    // Truncate to 32 bytes (256 bits) which is within the 4-56 byte range for Blowfish
    result[..32].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_key_from_password() {
        let key = derive_key_from_password("testpassword");
        assert!(key.is_ok());
        assert_eq!(key.unwrap().len(), 32);
    }

    #[test]
    fn test_derive_key_from_password_rejects_short_input() {
        assert!(derive_key_from_password("short").is_err());
    }

    #[test]
    fn test_text_to_legacy_key() {
        let key = text_to_legacy_key("testpassword");
        assert_eq!(key.len(), 32); // 32 bytes is within the 4-56 byte range for Blowfish
    }

    #[test]
    fn test_different_inputs_produce_different_keys() {
        let key1 = text_to_legacy_key("password1");
        let key2 = text_to_legacy_key("password2");
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_shared_kdf_v1_matches_legacy_hkdf() {
        let password = "shared-password";
        let context = b"network:#channel";

        // Reproduce the historical construction used by SetKeyFromPlaintext.
        let hkdf = Hkdf::<Sha256>::new(Some(context), password.as_bytes());
        let mut expected = [0u8; 32];
        hkdf.expand(&[], &mut expected).unwrap();

        let derived =
            derive_shared_password_key(password, context, SHARED_KDF_V1_LEGACY_HKDF).unwrap();
        assert_eq!(derived, expected);
    }

    #[test]
    fn test_shared_kdf_v2_is_deterministic_and_distinct() {
        let password = "shared-password";
        let context = b"network:#channel";

        let v1 = derive_shared_password_key(password, context, SHARED_KDF_V1_LEGACY_HKDF).unwrap();
        let v2a = derive_shared_password_key(password, context, SHARED_KDF_V2_PBKDF2).unwrap();
        let v2b = derive_shared_password_key(password, context, SHARED_KDF_V2_PBKDF2).unwrap();

        assert_eq!(v2a, v2b);
        assert_ne!(v1, v2a);
    }

    #[test]
    fn test_shared_kdf_rejects_short_password_and_unknown_version() {
        let context = b"network:#channel";
        assert!(derive_shared_password_key("short", context, SHARED_KDF_V1_LEGACY_HKDF).is_err());
        assert!(derive_shared_password_key("shared-password", context, 99).is_err());
    }

    #[test]
    fn test_pbkdf2_hmac_sha256_rfc_vector() {
        // Well-known PBKDF2-HMAC-SHA256 test vector: P="password", S="salt",
        // c=1, dkLen=32.
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            hex::encode(out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }
}
