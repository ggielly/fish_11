//! Encryption module for master key system
//!
//! # Nonce Strategy
//!
//! Every encryption performed by [`encrypt_data`] uses a fresh random 96-bit nonce
//! generated from the operating system CSPRNG (`OsRng`). Random nonces are safe for
//! ChaCha20-Poly1305: with a 96-bit nonce the birthday bound is ~2^48 messages, far
//! beyond realistic usage for a single key.
//!
//! The historical counter-based [`NonceManager`] is retained **only** so that
//! legacy (version 1) blobs can still be understood. No new encryption uses a
//! counter-derived nonce.
//!
//! # Blob formats
//!
//! - **v2 (current)**: `[version=2][generation u32 BE][nonce 12][ciphertext+tag]`
//!   The version byte and generation are authenticated as AEAD associated data.
//! - **v1 (legacy, decrypt only)**: `[version=1][generation u32 BE][counter u64 BE][ciphertext]`
//!   The nonce is reconstructed from the counter as `[0u8; 4] || counter.to_be_bytes()`.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use once_cell::sync::Lazy;
use rand::RngCore;
use rand::rngs::OsRng;

/// Legacy blob version using counter-derived nonces (decrypt only).
pub const BLOB_VERSION_COUNTER: u8 = 1;
/// Current blob version using random nonces and authenticated metadata.
pub const BLOB_VERSION_RANDOM_NONCE: u8 = 2;

/// Nonce manager for counter-based nonce generation (legacy decryption support only).
static NONCE_MANAGER: Lazy<Mutex<NonceManager>> = Lazy::new(|| Mutex::new(NonceManager::new()));

/// Represents an encrypted blob with version, generation, nonce and ciphertext
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlob {
    /// Blob format version (1 = legacy counter nonce, 2 = random nonce)
    pub version: u8,
    /// Key generation the blob was produced with
    pub generation: u32,
    /// AEAD nonce. For v1 blobs this is reconstructed from the legacy counter.
    pub nonce: [u8; 12],
    /// ChaCha20-Poly1305 ciphertext including the authentication tag
    pub ciphertext: Vec<u8>,
}

impl EncryptedBlob {
    /// Create a new v2 blob from an already generated nonce.
    pub fn new(generation: u32, nonce: [u8; 12], ciphertext: Vec<u8>) -> Self {
        Self { version: BLOB_VERSION_RANDOM_NONCE, generation, nonce, ciphertext }
    }

    /// Legacy counter encoded in the nonce, if this is a v1 blob.
    pub fn legacy_counter(&self) -> Option<u64> {
        if self.version != BLOB_VERSION_COUNTER {
            return None;
        }
        let mut counter = [0u8; 8];
        counter.copy_from_slice(&self.nonce[4..]);
        Some(u64::from_be_bytes(counter))
    }

    /// Serialize the encrypted blob to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(1 + 4 + 12 + self.ciphertext.len());
        result.push(self.version);
        result.extend_from_slice(&self.generation.to_be_bytes());

        if self.version == BLOB_VERSION_COUNTER {
            result.extend_from_slice(&self.legacy_counter().unwrap_or(0).to_be_bytes());
        } else {
            result.extend_from_slice(&self.nonce);
        }

        result.extend_from_slice(&self.ciphertext);
        result
    }

    /// Deserialize an encrypted blob from bytes
    ///
    /// Accepts the legacy v1 layout and the current v2 layout. Unknown versions
    /// and malformed inputs are rejected.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let (&version, rest) = data.split_first()?;

        match version {
            BLOB_VERSION_COUNTER => {
                // [generation u32][counter u64][ciphertext]
                if rest.len() <= 12 {
                    return None;
                }

                let generation = u32::from_be_bytes(rest[..4].try_into().ok()?);
                let counter = u64::from_be_bytes(rest[4..12].try_into().ok()?);

                // Reconstruct the legacy counter nonce.
                let mut nonce = [0u8; 12];
                nonce[4..].copy_from_slice(&counter.to_be_bytes());

                Some(Self { version, generation, nonce, ciphertext: rest[12..].to_vec() })
            }
            BLOB_VERSION_RANDOM_NONCE => {
                // [generation u32][nonce 12][ciphertext+tag]
                if rest.len() < 4 + 12 + 16 {
                    return None;
                }

                let generation = u32::from_be_bytes(rest[..4].try_into().ok()?);

                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&rest[4..16]);

                Some(Self { version, generation, nonce, ciphertext: rest[16..].to_vec() })
            }
            // Reject unknown versions rather than guessing a layout.
            _ => None,
        }
    }
}

/// Nonce manager with counter tracking and anti-collision
///
/// Legacy only: retained for handling version 1 blobs and old persisted counter
/// state. New encryptions never use counter-derived nonces.
pub struct NonceManager {
    /// Counters for each key ID
    counters: HashMap<String, u64>,
    /// Used nonces for anti-collision (limited window)
    used_nonces: HashMap<String, HashSet<u64>>,
}

impl NonceManager {
    pub fn new() -> Self {
        Self { counters: HashMap::new(), used_nonces: HashMap::new() }
    }

    /// Get the next nonce for a given key ID (legacy counter nonces)
    ///
    /// # Arguments
    /// * `key_id` - The identifier for the key (e.g., "channel:#test:gen:0")
    ///
    /// # Returns
    /// * `Result<([u8; 12], u64), String>` - The nonce and its counter value
    pub fn get_next_nonce(&mut self, key_id: &str) -> Result<([u8; 12], u64), String> {
        let counter = self.counters.entry(key_id.to_string()).or_insert(0);
        *counter += 1;

        // Anti-collision check
        if self.used_nonces.entry(key_id.to_string()).or_insert_with(HashSet::new).contains(counter)
        {
            return Err(format!("Nonce collision detected for key {}", key_id));
        }

        // Add to used nonces (limit window to prevent memory growth)
        let used_set = self.used_nonces.get_mut(key_id).unwrap();
        used_set.insert(*counter);
        if used_set.len() > 10000 {
            // Keep only the most recent 10000 nonces
            let min_to_keep = *counter - 10000;
            used_set.retain(|&n| n > min_to_keep);
        }

        // Encode counter as big-endian in the nonce (last 8 bytes)
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());

        Ok((nonce, *counter))
    }

    /// Set the counter for a key ID (used when loading from persistent storage)
    pub fn set_counter(&mut self, key_id: &str, counter: u64) {
        self.counters.insert(key_id.to_string(), counter);
    }

    /// Get the current counter for a key ID
    pub fn get_counter(&self, key_id: &str) -> u64 {
        *self.counters.get(key_id).unwrap_or(&0)
    }
}

impl Default for NonceManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Associated data authenticated with v2 blobs: version byte and generation.
fn v2_associated_data(generation: u32) -> [u8; 5] {
    let mut aad = [0u8; 5];
    aad[0] = BLOB_VERSION_RANDOM_NONCE;
    aad[1..].copy_from_slice(&generation.to_be_bytes());
    aad
}

/// Encrypt data using ChaCha20-Poly1305 with a fresh random nonce
///
/// The produces a v2 blob. `key_id` is accepted for API compatibility with the
/// legacy counter-based implementation and is not used for nonce generation.
///
/// # Arguments
/// * `data` - The plaintext data to encrypt
/// * `key` - The encryption key (32 bytes)
/// * `key_id` - Legacy key identifier (ignored)
/// * `generation` - The key generation number (authenticated as associated data)
///
/// # Returns
/// * `Result<EncryptedBlob, String>` - The encrypted blob
pub fn encrypt_data(
    data: &[u8],
    key: &[u8; 32],
    _key_id: &str,
    generation: u32,
) -> Result<EncryptedBlob, String> {
    // Create cipher instance
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    // Always use a fresh OS-generated random nonce.
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let aad = v2_associated_data(generation);

    // Encrypt the data, authenticating version and generation.
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: data, aad: &aad })
        .map_err(|e| format!("Encryption failed: {}", e))?;

    Ok(EncryptedBlob::new(generation, nonce_bytes, ciphertext))
}

/// Decrypt data using ChaCha20-Poly1305
///
/// Supports v2 blobs (authenticated metadata) and legacy v1 blobs
/// (counter-derived nonce, no associated data).
///
/// # Arguments
/// * `blob` - The encrypted blob to decrypt
/// * `key` - The decryption key (32 bytes)
///
/// # Returns
/// * `Result<Vec<u8>, String>` - The decrypted plaintext
pub fn decrypt_data(blob: &EncryptedBlob, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    // Create cipher instance
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = Nonce::from_slice(&blob.nonce);

    let plaintext = match blob.version {
        // Legacy blobs used a counter nonce and no associated data.
        BLOB_VERSION_COUNTER => cipher.decrypt(nonce, blob.ciphertext.as_ref()),
        BLOB_VERSION_RANDOM_NONCE => {
            let aad = v2_associated_data(blob.generation);
            cipher.decrypt(nonce, Payload { msg: &blob.ciphertext, aad: &aad })
        }
        version => return Err(format!("Unsupported encrypted blob version: {}", version)),
    };

    plaintext.map_err(|e| format!("Decryption failed: {}", e))
}

/// Get the current nonce counter for a key ID (legacy support)
pub fn get_nonce_counter(key_id: &str) -> u64 {
    NONCE_MANAGER.lock().map(|manager| manager.get_counter(key_id)).unwrap_or(0)
}

/// Set the nonce counter for a key ID (legacy support)
pub fn set_nonce_counter(key_id: &str, counter: u64) {
    if let Ok(mut manager) = NONCE_MANAGER.lock() {
        manager.set_counter(key_id, counter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_encrypt(data: &[u8], key: &[u8; 32], counter: u64) -> Vec<u8> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&counter.to_be_bytes());
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let ciphertext =
            cipher.encrypt(Nonce::from_slice(&nonce_bytes), data).expect("legacy encryption");
        ciphertext
    }

    #[test]
    fn test_v2_roundtrip() {
        let data = b"Hello, World!";
        let key = [1u8; 32];

        let encrypted = encrypt_data(data, &key, "test_key_1", 0).expect("Encryption failed");
        assert_eq!(encrypted.version, BLOB_VERSION_RANDOM_NONCE);

        let decrypted = decrypt_data(&encrypted, &key).expect("Decryption failed");
        assert_eq!(data, decrypted.as_slice());
    }

    #[test]
    fn test_v2_serialization_roundtrip() {
        let key = [3u8; 32];
        let original = encrypt_data(b"serialize me", &key, "ctx", 7).expect("Encryption failed");

        let bytes = original.to_bytes();
        let restored = EncryptedBlob::from_bytes(&bytes).expect("Deserialization failed");

        assert_eq!(original, restored);
        assert_eq!(decrypt_data(&restored, &key).expect("Decryption failed"), b"serialize me");
    }

    #[test]
    fn test_v1_backward_compat_decrypt() {
        let key = [9u8; 32];
        let generation = 4u32;
        let counter = 99u64;
        let plaintext = b"legacy blob";

        let ciphertext = legacy_encrypt(plaintext, &key, counter);

        // Old on-disk layout: [version=1][generation][counter][ciphertext]
        let mut bytes = Vec::new();
        bytes.push(BLOB_VERSION_COUNTER);
        bytes.extend_from_slice(&generation.to_be_bytes());
        bytes.extend_from_slice(&counter.to_be_bytes());
        bytes.extend_from_slice(&ciphertext);

        let blob = EncryptedBlob::from_bytes(&bytes).expect("v1 parse failed");
        assert_eq!(blob.version, BLOB_VERSION_COUNTER);
        assert_eq!(blob.generation, generation);
        assert_eq!(blob.legacy_counter(), Some(counter));

        let decrypted = decrypt_data(&blob, &key).expect("v1 decryption failed");
        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[test]
    fn test_tampered_generation_rejected() {
        let key = [5u8; 32];
        let blob =
            encrypt_data(b"authenticated metadata", &key, "ctx", 1).expect("Encryption failed");

        let mut bytes = blob.to_bytes();
        // Flip a generation byte (offset 1..5)
        bytes[4] ^= 0x01;

        let tampered = EncryptedBlob::from_bytes(&bytes).expect("Parse should succeed");
        assert_eq!(tampered.generation, blob.generation ^ 0x01);
        assert!(decrypt_data(&tampered, &key).is_err(), "tampered generation must be rejected");
    }

    #[test]
    fn test_tampered_version_rejected() {
        let key = [6u8; 32];
        let blob =
            encrypt_data(b"version authenticated", &key, "ctx", 2).expect("Encryption failed");

        // Unknown version on the wire is rejected at parse time.
        let mut bytes = blob.to_bytes();
        bytes[0] = 0x7f;
        assert!(EncryptedBlob::from_bytes(&bytes).is_none());

        // And decrypt refuses an unknown version even if constructed manually.
        let bogus = EncryptedBlob { version: 0x7f, ..blob };
        assert!(decrypt_data(&bogus, &key).is_err());
    }

    #[test]
    fn test_v2_nonces_are_unique() {
        let key = [2u8; 32];
        let a = encrypt_data(b"same plaintext", &key, "ctx", 0).expect("Encryption failed");
        let b = encrypt_data(b"same plaintext", &key, "ctx", 0).expect("Encryption failed");

        assert_ne!(a.nonce, b.nonce, "each encryption must use a fresh nonce");
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn test_nonce_increments() {
        let key_id = "test_key_2";
        let mut manager = NonceManager::new();

        let (nonce1, counter1) = manager.get_next_nonce(key_id).unwrap();
        let (nonce2, counter2) = manager.get_next_nonce(key_id).unwrap();

        assert_ne!(nonce1, nonce2);
        assert_eq!(counter1 + 1, counter2);
    }

    #[test]
    fn test_anti_collision() {
        let key_id = "test_key_3";
        let mut manager = NonceManager::new();

        // Get first nonce
        let (_nonce1, counter1) = manager.get_next_nonce(key_id).unwrap();

        // Try to manually set counter to a used value (should be prevented)
        manager.set_counter(key_id, counter1);

        // Get next nonce - should increment from set value
        let (_nonce2, counter2) = manager.get_next_nonce(key_id).unwrap();
        assert_eq!(counter2, counter1 + 1);
    }
}
