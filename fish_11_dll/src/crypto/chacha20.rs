use std::any::Any;
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use base64::Engine as _;
use base64::engine::general_purpose;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use fish_11_core::globals::MAX_MESSAGE_SIZE;
use hkdf::Hkdf;
use lru_time_cache::LruCache;
use sha2::{Digest, Sha256};

use crate::crypto::MessageCipher;
use crate::error::{FishError, Result};
use crate::utils::{base64_decode, base64_encode, generate_random_bytes};

/// XChaCha20-Poly1305 nonce size: 192 bits (24 bytes)
/// This eliminates nonce collision risk entirely : no practical limit on messages per key.
const MAX_CIPHERTEXT_SIZE: usize = MAX_MESSAGE_SIZE + 16 + 24; // message + auth tag + nonce
pub const NONCE_SIZE_BYTES: usize = 24; // XChaCha20-Poly1305 nonce size (192 bits)

pub struct ChaCha20Poly1305Cipher;

impl MessageCipher for ChaCha20Poly1305Cipher {
    fn encrypt(
        &self,
        key: &[u8],
        message: &str,
        recipient: Option<&str>,
        associated_data: Option<&[u8]>,
    ) -> Result<String> {
        let key_array: [u8; 32] = key
            .try_into()
            .map_err(|_| FishError::InvalidInput("Key must be 32 bytes".to_string()))?;
        encrypt_message(&key_array, message, recipient, associated_data)
    }

    fn decrypt(
        &self,
        key: &[u8],
        encrypted_data: &str,
        associated_data: Option<&[u8]>,
    ) -> Result<String> {
        let key_array: [u8; 32] = key
            .try_into()
            .map_err(|_| FishError::InvalidInput("Key must be 32 bytes".to_string()))?;
        decrypt_message(&key_array, encrypted_data, associated_data)
    }

    fn generate_key(&self) -> Result<Vec<u8>> {
        let key = generate_symmetric_key()?;
        Ok(key.to_vec())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

// Global nonce cache for anti-replay protection (24-byte XChaCha20 nonces)
lazy_static::lazy_static! {
    static ref NONCE_CACHE: Mutex<LruCache<[u8; NONCE_SIZE_BYTES], ()>> = Mutex::new(
        LruCache::with_expiry_duration_and_capacity(
            chrono::Duration::hours(1)
                .to_std()
                .unwrap_or_else(|_| StdDuration::from_secs(3600)),
            1000
        )
    );
}

/// Checks if a nonce has been used before.
/// Returns Ok(true) if it is a replay (nonce exists in cache).
/// Returns Ok(false) if it is fresh.
pub fn is_nonce_replay(nonce: &[u8]) -> Result<bool> {
    if nonce.len() != NONCE_SIZE_BYTES {
        return Err(FishError::InvalidInput(format!("Nonce must be {} bytes", NONCE_SIZE_BYTES)));
    }
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(nonce);

    let cache_lock_result = NONCE_CACHE.lock();
    if cache_lock_result.is_err() {
        return Err(FishError::CryptoError("Failed to acquire nonce cache lock".to_string()));
    }
    let cache = cache_lock_result.unwrap();

    Ok(cache.contains_key(&nonce_array))
}

/// Marks a nonce as used in the cache.
pub fn mark_nonce_seen(nonce: &[u8]) -> Result<()> {
    if nonce.len() != NONCE_SIZE_BYTES {
        return Err(FishError::InvalidInput(format!("Nonce must be {} bytes", NONCE_SIZE_BYTES)));
    }
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(nonce);

    let cache_lock_result = NONCE_CACHE.lock();
    if cache_lock_result.is_err() {
        return Err(FishError::CryptoError("Failed to acquire nonce cache lock".to_string()));
    }
    let mut cache = cache_lock_result.unwrap();

    cache.insert(nonce_array, ());
    Ok(())
}

/// Generate a new 32-byte symmetric key for XChaCha20-Poly1305
pub fn generate_symmetric_key() -> Result<[u8; 32]> {
    generate_random_bytes(32)
        .try_into()
        .map_err(|_| FishError::CryptoError("Failed to convert Vec<u8> to [u8; 32]".to_string()))
}

pub fn encrypt_message(
    key: &[u8; 32],
    message: &str,
    recipient: Option<&str>,
    associated_data: Option<&[u8]>,
) -> Result<String> {
    // Input validation
    if message.is_empty() {
        return Err(FishError::InvalidInput("Empty message".to_string()));
    }

    if message.len() > MAX_MESSAGE_SIZE {
        return Err(FishError::InvalidInput(format!(
            "Message exceeds maximum size of {} bytes",
            MAX_MESSAGE_SIZE
        )));
    }

    // Generate a secure nonce using fully random bytes (24 bytes for XChaCha20)
    // XChaCha20 uses HChaCha20 to derive a sub-key from the 24-byte nonce,
    // eliminating nonce collision risk : no practical limit on messages per key.
    let nonce_bytes = generate_random_bytes(NONCE_SIZE_BYTES);
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(&nonce_bytes[..NONCE_SIZE_BYTES]);

    // Create the cipher
    let chacha_key = Key::from(*key);
    let cipher = XChaCha20Poly1305::new(&chacha_key);
    let nonce = XNonce::from(nonce_array);

    // Encrypt the message, including associated data if provided
    let ciphertext = match associated_data {
        Some(ad) => cipher.encrypt(&nonce, Payload { msg: message.as_bytes(), aad: ad }),
        None => cipher.encrypt(&nonce, Payload { msg: message.as_bytes(), aad: &[] }),
    }
    .map_err(|e| FishError::CryptoError(format!("Encryption failed: {}", e)))?;

    // Concatenate the nonce and ciphertext
    let mut result = Vec::with_capacity(NONCE_SIZE_BYTES + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    // Log encryption (audit trail) - never log the plaintext itself.
    if let Some(rec) = recipient {
        let mut hasher = Sha256::default();
        hasher.update(message.as_bytes());

        let msg_hash = base64_encode(&hasher.finalize()[0..8]);

        #[cfg(debug_assertions)]
        log_audit(&format!("Encrypt for {} - {} ({} bytes)", rec, msg_hash, message.len()));
    }

    // NOTE: metrics are intentionally NOT updated here. This function may be
    // called while the global CONFIG write lock is held (ratchet paths), and
    // re-entering CONFIG from here would self-deadlock. Callers update metrics.

    // Base64 encode the result
    Ok(base64_encode(&result))
}

pub fn decrypt_message(
    key: &[u8; 32],
    encrypted_data: &str,
    associated_data: Option<&[u8]>,
) -> Result<String> {
    // Decode base64 data
    let data = base64_decode(encrypted_data)
        .map_err(|e| FishError::CryptoError(format!("Invalid base64 data: {}", e)))?;

    // Fuzzing protection - early rejection
    if data.len() > MAX_CIPHERTEXT_SIZE {
        return Err(FishError::CryptoError(format!("Ciphertext too large: {} bytes", data.len())));
    }

    // Check if we have enough data for nonce (24 bytes) + at least some ciphertext
    if data.len() <= NONCE_SIZE_BYTES {
        return Err(FishError::CryptoError("Encrypted data too short".to_string()));
    }

    // Split into nonce and ciphertext : 24 bytes nonce for XChaCha20
    let nonce = &data[..NONCE_SIZE_BYTES];

    // The rest is ciphertext
    let ciphertext = &data[NONCE_SIZE_BYTES..];

    // Create cipher
    let chacha_key = Key::from(*key);
    let cipher = XChaCha20Poly1305::new(&chacha_key);
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(nonce);
    let nonce = XNonce::from(nonce_array);

    // Decrypt, including associated data if provided
    let plaintext = match associated_data {
        Some(ad) => cipher.decrypt(&nonce, Payload { msg: ciphertext, aad: ad }),
        None => cipher.decrypt(&nonce, Payload { msg: ciphertext, aad: &[] }),
    }
    .map_err(|e| FishError::CryptoError(format!("Decryption failed: {}", e)))?;

    // Log decryption (audit trail) - never log the decrypted content itself.
    let mut hasher = Sha256::default();

    hasher.update(&plaintext);
    let msg_hash = base64_encode(&hasher.finalize()[0..8]);

    log_audit(&format!("Decrypt - {} ({} bytes)", msg_hash, plaintext.len()));

    // NOTE: metrics are intentionally NOT updated here. This function may be
    // called while the global CONFIG write lock is held (ratchet paths), and
    // re-entering CONFIG from here would self-deadlock. Callers update metrics.

    // Convert to string
    String::from_utf8(plaintext)
        .map_err(|e| FishError::CryptoError(format!("UTF-8 conversion failed: {}", e)))
}

/// Advances a symmetric channel key using HKDF to provide Forward Secrecy.
pub fn advance_ratchet_key(
    current_key: &[u8; 32],
    nonce: &[u8; NONCE_SIZE_BYTES],
    channel_name: &str,
) -> Result<[u8; 32]> {
    use zeroize::Zeroize;

    let mut temp_current = *current_key;

    let hkdf = Hkdf::<Sha256>::new(Some(nonce), &temp_current);

    let mut next_key = [0u8; 32];

    let info = format!("FCEP-1-RATCHET{}", channel_name.to_lowercase());

    hkdf.expand(info.as_bytes(), &mut next_key).map_err(|e| {
        temp_current.zeroize();
        FishError::CryptoError(format!("HKDF expansion for ratchet failed: {}", e))
    })?;

    temp_current.zeroize();

    Ok(next_key)
}

// ===== Channel key wrapping =====
//
// v2 (context-bound) format: "v2:" + base64(nonce || XChaCha20-Poly1305 ciphertext)
// with the channel name and coordinator nickname as Associated Data. This binds a
// wrapped key to the channel/coordinator it was issued for, so a NOTICE captured
// from one channel cannot be replayed into another.
//
// The legacy (no AAD) format is still accepted on unwrap for compatibility.

/// Prefix identifying a context-bound (v2) wrapped channel key.
pub const KEY_WRAP_V2_PREFIX: &str = "v2:";

/// Domain separator for the v2 key-wrap Associated Data.
const KEY_WRAP_V2_AAD_DOMAIN: &[u8] = b"FiSH-CEP-KEY-v2|";

/// Builds the Associated Data binding a wrapped key to its channel and coordinator.
fn build_key_wrap_aad(channel: &str, coordinator: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(KEY_WRAP_V2_AAD_DOMAIN.len() + channel.len() + 1 + coordinator.len());
    aad.extend_from_slice(KEY_WRAP_V2_AAD_DOMAIN);
    aad.extend_from_slice(channel.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(coordinator.as_bytes());
    aad
}

/// Wraps a channel key using a pre-shared symmetric key (XChaCha20-Poly1305).
///
/// Deprecated: the wrapped key is not bound to a channel or coordinator, so it
/// can be replayed in another context. Use [`wrap_key_with_context`] instead.
#[deprecated(note = "use wrap_key_with_context to bind the wrapped key to its channel/coordinator")]
pub fn wrap_key(channel_key: &[u8; 32], shared_key_with_member: &[u8; 32]) -> Result<String> {
    let nonce_bytes = generate_random_bytes(NONCE_SIZE_BYTES);
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(&nonce_bytes[..NONCE_SIZE_BYTES]);

    let cipher = XChaCha20Poly1305::new(shared_key_with_member.into());
    let nonce = XNonce::from(nonce_array);

    let ciphertext = cipher
        .encrypt(&nonce, channel_key.as_ref())
        .map_err(|e| FishError::CryptoError(format!("Key wrapping failed: {}", e)))?;

    let mut result = Vec::with_capacity(NONCE_SIZE_BYTES + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(general_purpose::STANDARD.encode(&result))
}

/// Unwraps a channel key using a pre-shared symmetric key (XChaCha20-Poly1305).
///
/// Deprecated: use [`unwrap_key_with_context`], which also verifies the channel
/// and coordinator binding for v2 payloads (and falls back to this for legacy ones).
#[deprecated(note = "use unwrap_key_with_context so v2 channel/coordinator binding is verified")]
pub fn unwrap_key(
    wrapped_key_b64: &str,
    shared_key_with_coordinator: &[u8; 32],
) -> Result<[u8; 32]> {
    let wrapped_bytes = general_purpose::STANDARD
        .decode(wrapped_key_b64)
        .map_err(|e| FishError::CryptoError(format!("Invalid base64 in wrapped key: {}", e)))?;

    // Minimum size: 24 (nonce) + 16 (auth tag) + 32 (key) = 72 bytes
    if wrapped_bytes.len() < 72 {
        return Err(FishError::CryptoError(format!(
            "Wrapped key too short: expected at least 72 bytes, got {}",
            wrapped_bytes.len()
        )));
    }

    let (nonce_bytes, ciphertext) = wrapped_bytes.split_at(NONCE_SIZE_BYTES);
    let nonce_array: [u8; NONCE_SIZE_BYTES] = nonce_bytes
        .try_into()
        .map_err(|_| FishError::CryptoError("Invalid nonce length".to_string()))?;
    let nonce = XNonce::from(nonce_array);

    let cipher = XChaCha20Poly1305::new(shared_key_with_coordinator.into());

    let plaintext = cipher.decrypt(&nonce, ciphertext).map_err(|e| {
        FishError::CryptoError(format!(
            "Key unwrapping failed (invalid key or corrupted data): {}",
            e
        ))
    })?;

    let plaintext_len = plaintext.len();

    plaintext.try_into().map_err(|_| {
        FishError::CryptoError(format!(
            "Unwrapped key has invalid length: expected 32 bytes, got {}",
            plaintext_len
        ))
    })
}

/// Wraps a channel key with context binding (v2 format).
///
/// The channel name and coordinator nickname are authenticated as Associated
/// Data, so the wrapped key can only be unwrapped for the same channel and
/// coordinator. Returns `"v2:" + base64(nonce || ciphertext)`.
pub fn wrap_key_with_context(
    channel_key: &[u8; 32],
    shared_key_with_member: &[u8; 32],
    channel: &str,
    coordinator: &str,
) -> Result<String> {
    let nonce_bytes = generate_random_bytes(NONCE_SIZE_BYTES);
    let mut nonce_array = [0u8; NONCE_SIZE_BYTES];
    nonce_array.copy_from_slice(&nonce_bytes[..NONCE_SIZE_BYTES]);

    let cipher = XChaCha20Poly1305::new(shared_key_with_member.into());
    let nonce = XNonce::from(nonce_array);
    let aad = build_key_wrap_aad(channel, coordinator);

    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: channel_key.as_ref(), aad: &aad })
        .map_err(|e| FishError::CryptoError(format!("Key wrapping failed: {}", e)))?;

    let mut result = Vec::with_capacity(NONCE_SIZE_BYTES + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(format!("{}{}", KEY_WRAP_V2_PREFIX, general_purpose::STANDARD.encode(&result)))
}

/// Unwraps a channel key with context verification.
///
/// If the payload carries the `v2:` prefix, the channel/coordinator binding is
/// verified as Associated Data. Legacy payloads (no prefix) are unwrapped with
/// no AAD for backward compatibility.
pub fn unwrap_key_with_context(
    wrapped_key_b64: &str,
    shared_key_with_coordinator: &[u8; 32],
    channel: &str,
    coordinator: &str,
) -> Result<[u8; 32]> {
    let Some(v2_payload) = wrapped_key_b64.strip_prefix(KEY_WRAP_V2_PREFIX) else {
        // Legacy format: no context binding to verify.
        #[allow(deprecated)]
        return unwrap_key(wrapped_key_b64, shared_key_with_coordinator);
    };

    let wrapped_bytes = general_purpose::STANDARD
        .decode(v2_payload)
        .map_err(|e| FishError::CryptoError(format!("Invalid base64 in wrapped key: {}", e)))?;

    // Minimum size: 24 (nonce) + 16 (auth tag) + 32 (key) = 72 bytes
    if wrapped_bytes.len() < 72 {
        return Err(FishError::CryptoError(format!(
            "Wrapped key too short: expected at least 72 bytes, got {}",
            wrapped_bytes.len()
        )));
    }

    let (nonce_bytes, ciphertext) = wrapped_bytes.split_at(NONCE_SIZE_BYTES);
    let nonce_array: [u8; NONCE_SIZE_BYTES] = nonce_bytes
        .try_into()
        .map_err(|_| FishError::CryptoError("Invalid nonce length".to_string()))?;
    let nonce = XNonce::from(nonce_array);

    let cipher = XChaCha20Poly1305::new(shared_key_with_coordinator.into());
    let aad = build_key_wrap_aad(channel, coordinator);

    let plaintext =
        cipher.decrypt(&nonce, Payload { msg: ciphertext, aad: &aad }).map_err(|e| {
            FishError::CryptoError(format!(
                "Key unwrapping failed (invalid key, context mismatch or corrupted data): {}",
                e
            ))
        })?;

    let plaintext_len = plaintext.len();

    plaintext.try_into().map_err(|_| {
        FishError::CryptoError(format!(
            "Unwrapped key has invalid length: expected 32 bytes, got {}",
            plaintext_len
        ))
    })
}

/// Log a cryptographic audit event
fn log_audit(event: &str) {
    // Use the standard debug logging
    #[cfg(debug_assertions)]
    log::debug!("[AUDIT] {}", event);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key1 = generate_symmetric_key().unwrap();
        let message = "Secret message";
        let encrypted = encrypt_message(&key1, message, None, None).unwrap();
        let decrypted = decrypt_message(&key1, &encrypted, None).unwrap();
        assert_eq!(message, decrypted);
    }

    #[test]
    fn test_wrap_key_with_context_roundtrip() {
        let channel_key = [9u8; 32];
        let shared_key = [3u8; 32];

        let wrapped = wrap_key_with_context(&channel_key, &shared_key, "#chan", "Coord").unwrap();
        assert!(wrapped.starts_with(KEY_WRAP_V2_PREFIX), "v2 payload must carry the prefix");

        let unwrapped = unwrap_key_with_context(&wrapped, &shared_key, "#chan", "Coord").unwrap();
        assert_eq!(unwrapped, channel_key);
    }

    #[test]
    fn test_wrap_key_with_context_rejects_wrong_context() {
        let channel_key = [9u8; 32];
        let shared_key = [3u8; 32];

        let wrapped = wrap_key_with_context(&channel_key, &shared_key, "#chan", "Coord").unwrap();

        // Same key, different channel: must fail.
        assert!(unwrap_key_with_context(&wrapped, &shared_key, "#other", "Coord").is_err());
        // Same key, different coordinator: must fail.
        assert!(unwrap_key_with_context(&wrapped, &shared_key, "#chan", "Other").is_err());
        // Wrong shared key: must fail.
        assert!(unwrap_key_with_context(&wrapped, &[4u8; 32], "#chan", "Coord").is_err());
    }

    #[test]
    #[allow(deprecated)]
    fn test_unwrap_key_with_context_legacy_fallback() {
        let channel_key = [7u8; 32];
        let shared_key = [5u8; 32];

        let legacy_wrapped = wrap_key(&channel_key, &shared_key).unwrap();
        let unwrapped =
            unwrap_key_with_context(&legacy_wrapped, &shared_key, "#chan", "Coord").unwrap();
        assert_eq!(unwrapped, channel_key);
    }

}
