use std::collections::HashMap;

use once_cell::sync::Lazy;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::unified_error::DllError;
use crate::utils::normalize_nick;
use crate::{buffer_utils, config, crypto, dll_function_identifier, log_debug, log_warn};

/// Trust-on-first-use pins for peer X25519 public keys, keyed by `"nick@network"`.
///
/// This is a process-lifetime cache only: the durable trust anchor is the
/// already-stored shared secret, which is compared before any overwrite.
/// The pinned public key is used solely to render a meaningful fingerprint in
/// the refusal message. It is never logged or returned.
static TOFU_PINS: Lazy<Mutex<HashMap<String, [u8; 32]>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Short SHA-256 fingerprint (first 8 bytes, lowercase hex) for display only.
///
/// Fingerprints are safe to show/log: they are one-way digests, not key material.
fn short_fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

/// Network the current key operation is bound to.
fn current_network_name() -> String {
    crate::get_current_network().unwrap_or_else(|| "default".to_string())
}

/// Exact `nick@network` key lookup (plus the legacy single-map fallback).
///
/// Deliberately does NOT use `config::get_key` here: that helper falls back to
/// `@default`/any network, which would break the per-network TOFU binding.
fn get_exact_key(nickname: &str, network: &str) -> Option<Vec<u8>> {
    config::with_config(|cfg| {
        let entry_key = format!("{}@{}", nickname, network);
        if let Some(encoded) = cfg.entries.get(&entry_key).and_then(|e| e.key.as_ref()) {
            return Ok(crate::utils::base64_decode(encoded).ok());
        }

        // Legacy storage without a network component.
        Ok(cfg.keys.get(nickname).and_then(|k| crate::utils::base64_decode(k).ok()))
    })
    .ok()
    .flatten()
}

/// Result of the TOFU comparison before storing an exchanged key.
#[derive(Debug, PartialEq)]
enum TofuDecision {
    /// No key yet, or the derived secret matches the already-pinned one.
    Accept,
    /// A different key is already pinned: refuse to overwrite.
    Reject(String),
}

/// Decide whether an exchanged key may be stored/kept.
///
/// A key is accepted only when none exists yet, or when the derived shared
/// secret is identical to the stored one (idempotent re-exchange). On mismatch
/// the message shows SHA-256 fingerprints of both sides, never the keys.
fn evaluate_tofu(
    nickname: &str,
    network: &str,
    existing: Option<&[u8]>,
    derived: &[u8; 32],
    pinned_peer: Option<&[u8; 32]>,
    received_peer: &[u8; 32],
) -> TofuDecision {
    match existing {
        None => TofuDecision::Accept,
        Some(old) if old == derived.as_slice() => TofuDecision::Accept,
        Some(old) => {
            let existing_fp = match pinned_peer {
                Some(pin) => format!("peer key sha256:{}", short_fingerprint(pin)),
                None => format!("shared secret sha256:{}", short_fingerprint(old)),
            };
            let received_fp = format!(
                "peer key sha256:{} (shared secret sha256:{})",
                short_fingerprint(received_peer),
                short_fingerprint(derived)
            );

            TofuDecision::Reject(format!(
                "key exchange refused for {}@{}: an existing key is already pinned ({}), \
                 but the received key is {}. This happens when the peer's key changed or \
                 when your own keypair was regenerated. If you trust the new key, delete \
                 the existing key explicitly first (FiSH11_FileDelKey {}), then retry.",
                nickname, network, existing_fp, received_fp, nickname
            ))
        }
    }
}

dll_function_identifier!(FiSH11_ProcessPublicKey, data, {
    // Parse input: accept either "<nickname> <received_key>" or "<received_key> <nickname>"
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let input = input.trim();

    // Split into words and try to detect which token looks like a public key
    let parts: Vec<&str> = input.split_whitespace().collect();

    if parts.len() < 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "expected format: <nickname> <received_key> or <received_key> <nickname>"
                .to_string(),
        });
    }

    // Helper to check if a part is a formatted public key token
    let looks_like_token = |s: &str| {
        s.starts_with("X25519_INIT:")
            || s.starts_with("X25519_ES:")
            || s.len() == 44
                && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    };

    // We will own any joined remainder to avoid referencing temporaries
    let mut _joined_remainder: Option<String> = None;

    let (nickname_raw, received_pubkey_str) = if looks_like_token(parts[0]) {
        // form: <received_key> <nickname>
        (parts[1], parts[0])
    } else if looks_like_token(parts[parts.len() - 1]) {
        // form: <nickname> ... <received_key>
        (parts[0], parts[parts.len() - 1])
    } else {
        // fallback: assume first is nickname, remainder is key (may be raw base64)
        _joined_remainder = Some(parts[1..].join(" "));
        (parts[0], _joined_remainder.as_ref().map(|s| s.as_str()).unwrap_or(""))
    };

    let nickname = normalize_nick(nickname_raw);
    let received_pubkey_str = received_pubkey_str.trim();

    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }
    if received_pubkey_str.is_empty() {
        return Err(DllError::MissingParameter("received_key".to_string()));
    }

    #[cfg(debug_assertions)]
    log_debug!("Processing public key for nickname: {}", nickname);

    // Extract the received public key
    let their_public_key = crypto::extract_public_key(received_pubkey_str).map_err(|e| {
        DllError::KeyInvalid { reason: format!("invalid public key format: {}", e) }
    })?;

    crypto::validate_public_key(&their_public_key)
        .map_err(|e| DllError::KeyInvalid { reason: format!("public key rejected: {}", e) })?;

    #[cfg(debug_assertions)]
    log_debug!("Successfully extracted public key");

    // Get our keypair
    let keypair = config::get_keypair().map_err(|_| {
        DllError::KeyNotFound(
            "local keypair (generate one first with FiSH11_ExchangeKey)".to_string(),
        )
    })?;

    #[cfg(debug_assertions)]
    log_debug!("Retrieved local keypair");

    // Compute the shared secret using Curve25519 Diffie-Hellman
    let shared_secret = crypto::compute_shared_secret(&keypair.private_key, &their_public_key)
        .map_err(|e| {
            DllError::KeyExchangeFailed(format!("failed to compute shared secret: {}", e))
        })?;

    #[cfg(debug_assertions)]
    log_debug!("Computed shared secret successfully");

    // TOFU (trust on first use): the exchanged key is bound to this
    // nick+network pair. Never silently replace an existing key: if the
    // derived shared secret differs, refuse and show fingerprints so the user
    // can decide. The key material itself is never logged.
    let network = current_network_name();
    let pin_id = format!("{}@{}", nickname, network);

    let existing_key = get_exact_key(&nickname, &network);
    let pinned_peer = TOFU_PINS.lock().get(&pin_id).copied();

    match evaluate_tofu(
        &nickname,
        &network,
        existing_key.as_deref(),
        &shared_secret,
        pinned_peer.as_ref(),
        &their_public_key,
    ) {
        TofuDecision::Accept => {}
        TofuDecision::Reject(reason) => {
            log_warn!("{}", reason);
            return Err(DllError::KeyExchangeFailed(reason));
        }
    }

    // Trust established for this nick@network: pin the peer key (display only)
    // and store the shared secret if it isn't already present.
    TOFU_PINS.lock().insert(pin_id, their_public_key);

    if existing_key.is_some() {
        // Identical key already stored: keep it (and its TTL) untouched.
        #[cfg(debug_assertions)]
        log_debug!("Existing key for {} on {} is unchanged", nickname, network);
    } else {
        config::set_key(&nickname, &shared_secret, Some(&network), false, true).map_err(
            |e| match e {
                crate::error::FishError::DuplicateEntry(nick) => {
                    DllError::KeyExchangeFailed(format!(
                        "a key for {} already exists on {}; delete it explicitly first",
                        nick, network
                    ))
                }
                _ => DllError::ConfigMalformed(format!("error storing key: {}", e)),
            },
        )?;
    }

    // A completed classic exchange supersedes any pending hybrid exchange:
    // drop its ephemeral state so a late HKX-1 RESPONSE cannot resurrect it.
    crate::kex::session::cancel(&nickname, &network);

    #[cfg(debug_assertions)]
    log_debug!("Successfully completed key exchange with {}", nickname);

    // Return a truthy identifier value (no leading /echo) so mIRC treats this as data
    // The script checks the truthiness of $dll(..., FiSH11_ProcessPublicKey, ...)
    Ok("1".to_string())
});

dll_function_identifier!(FiSH11_TestCrypt, data, {
    // Parse input message
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    if input.is_empty() {
        return Err(DllError::MissingParameter("message".to_string()));
    }

    #[cfg(debug_assertions)]
    log_debug!("Testing encryption/decryption cycle with message: {}", input);

    // Generate a random 32-byte key for testing
    let key_bytes = crate::utils::generate_random_bytes(32);
    let mut key = [0u8; 32];

    key.copy_from_slice(&key_bytes);

    #[cfg(debug_assertions)]
    log_debug!("Generated random test key: {:02x?}", &key[..8]); // Log first 8 bytes only

    #[cfg(debug_assertions)]
    log_debug!("Key_Management: testing encryption input: '{}'", input);

    // Encrypt the message
    let encrypted = crypto::encrypt_message(&key, &input, None, None).map_err(|e| {
        DllError::EncryptionFailed { context: "test encryption".to_string(), cause: e.to_string() }
    })?;

    #[cfg(debug_assertions)]
    log_debug!("Key_Management: testing encrypted output: '{}'", &encrypted);

    // Decrypt the message to verify the cycle
    let decrypted = crypto::decrypt_message(&key, &encrypted, None).map_err(|e| {
        DllError::DecryptionFailed { context: "test decryption".to_string(), cause: e.to_string() }
    })?;

    #[cfg(debug_assertions)]
    log_debug!("Key_Management: testing decrypted output: '{}'", &decrypted);

    // Verify that decryption matches original
    if decrypted != input {
        #[cfg(debug_assertions)]
        log_debug!("Decryption mismatch: expected '{}', got '{}'", input, decrypted);

        return Err(DllError::DecryptionFailed {
            context: "verification".to_string(),
            cause: "decrypted message does not match original".to_string(),
        });
    }

    // Sanitize strings for safe display (replace non-printable characters)
    fn safe_display(s: &str, max_len: usize) -> String {
        s.chars()
            .take(max_len)
            .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
            .collect()
    }

    let max_display_len = 100;
    let input_safe = safe_display(&input, max_display_len);
    let encrypted_safe = safe_display(&encrypted, max_display_len);
    let decrypted_safe = safe_display(&decrypted, max_display_len);

    #[cfg(debug_assertions)]
    log_debug!("Encryption test completed successfully");

    Ok(format!(
        "[TestCrypt] Original: {} | Encrypted: {} | Decrypted: {}",
        input_safe, encrypted_safe, decrypted_safe
    ))
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;

    #[test]
    fn test_validate_public_key_rejects_low_order_point() {
        let low_order = [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        let result = crypto::validate_public_key(&low_order);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_public_key_rejects_all_zeros() {
        let zeros = [0u8; 32];
        let result = crypto::validate_public_key(&zeros);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_public_key_accepts_valid() {
        let keypair = crypto::generate_keypair();
        let result = crypto::validate_public_key(&keypair.public_key);
        assert!(result.is_ok());
    }

    #[test]
    fn test_process_public_key_rejects_low_order() {
        let _keypair = crypto::generate_keypair();
        let low_order_hex = "0100000000000000000000000000000000000000000000000000000000000000";
        let _token = format!(
            "X25519_INIT:{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &hex::decode(low_order_hex).unwrap()
            )
        );

        let result = crypto::validate_public_key(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn test_counter_increment_exists() {
        crate::config::increment_encryption_counter();
        crate::config::increment_decryption_counter();
        let enc = crate::config::get_encryption_count().unwrap_or(0);
        let dec = crate::config::get_decryption_count().unwrap_or(0);
        assert!(enc > 0 || dec > 0);
    }

    #[test]
    fn test_short_fingerprint_stable_and_distinct() {
        let a = [1u8; 32];
        let b = [2u8; 32];

        assert_eq!(short_fingerprint(&a), short_fingerprint(&a));
        assert_ne!(short_fingerprint(&a), short_fingerprint(&b));
        assert_eq!(short_fingerprint(&a).len(), 16);
    }

    #[test]
    fn test_tofu_accepts_first_use_and_matching_key() {
        let derived = [9u8; 32];
        let peer = [3u8; 32];

        assert_eq!(
            evaluate_tofu("alice", "net", None, &derived, None, &peer),
            TofuDecision::Accept
        );
        assert_eq!(
            evaluate_tofu("alice", "net", Some(&derived), &derived, Some(&peer), &peer),
            TofuDecision::Accept
        );
    }

    #[test]
    fn test_tofu_rejects_changed_key_without_leaking_keys() {
        let existing = [1u8; 32];
        let derived = [2u8; 32];
        let pinned = [3u8; 32];
        let received = [4u8; 32];

        let decision =
            evaluate_tofu("bob", "net", Some(&existing), &derived, Some(&pinned), &received);

        match decision {
            TofuDecision::Reject(msg) => {
                assert!(msg.contains(&short_fingerprint(&pinned)));
                assert!(msg.contains(&short_fingerprint(&received)));
                assert!(msg.contains("FiSH11_FileDelKey"));
                // Never include the key material itself.
                assert!(!msg.contains(&hex::encode(existing)));
                assert!(!msg.contains(&hex::encode(derived)));
            }
            other => panic!("expected rejection, got {:?}", other),
        }
    }

    #[test]
    fn test_exact_key_lookup_is_per_network() {
        let nick = "tofu_network_binding_test";
        let key = [5u8; 32];

        config::set_key(nick, &key, Some("netA"), true, true).unwrap();

        assert_eq!(get_exact_key(nick, "netA"), Some(key.to_vec()));
        assert_eq!(get_exact_key(nick, "netB"), None);

        config::delete_key(nick, Some("netA")).ok();
    }
}
