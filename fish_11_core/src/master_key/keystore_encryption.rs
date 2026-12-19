//! Keystore file encryption helpers
//!
//! The keystore file format is defined in [`crate::master_key::keystore`]: a v2
//! container encrypted with a password-derived Argon2id key. This module exposes
//! thin helpers around that format plus low-level AEAD helpers for callers that
//! already hold a key.
//!
//! The previous hostname/username/cwd-derived "system key" has been removed: it
//! was not secret and provided no real protection.

use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::master_key::keystore::Keystore;

/// Encrypt arbitrary keystore bytes with an explicit 32-byte key.
///
/// Output layout: `[nonce 12][ciphertext+tag]`.
pub fn encrypt_keystore_data(
    data: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    let ciphertext =
        cipher.encrypt(nonce, data).map_err(|e| format!("Encryption failed: {}", e))?;

    let mut result = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypt bytes produced by [`encrypt_keystore_data`].
pub fn decrypt_keystore_data(
    encrypted_data: &[u8],
    key: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if encrypted_data.len() < 12 {
        return Err("Encrypted data too short".into());
    }

    let nonce_bytes: [u8; 12] = encrypted_data[..12].try_into().unwrap();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = &encrypted_data[12..];

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    let plaintext =
        cipher.decrypt(nonce, ciphertext).map_err(|e| format!("Decryption failed: {}", e))?;

    Ok(plaintext)
}

/// Encrypt and save a keystore to `path` using a password.
pub fn save_encrypted_keystore_to_path(
    keystore: &Keystore,
    path: &Path,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    keystore.save_to_path_with_password(path, password)
}

/// Load and decrypt a keystore from `path` using a password.
pub fn load_encrypted_keystore_from_path(
    path: &Path,
    password: &str,
) -> Result<Keystore, Box<dyn std::error::Error>> {
    Keystore::load_from_file_with_password(path, password)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let data = b"test keystore data";
        let key = [1u8; 32];

        let encrypted = encrypt_keystore_data(data, &key).expect("Encryption failed");
        let decrypted = decrypt_keystore_data(&encrypted, &key).expect("Decryption failed");

        assert_eq!(data.to_vec(), decrypted);
    }

    #[test]
    fn test_save_load_encrypted_keystore() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");
        let password = "a strong keystore password";

        let mut keystore = Keystore::new();
        keystore.set_master_salt("test_salt");
        keystore.set_password_verifier("test_verifier");
        keystore.increment_key_usage("test_key");

        save_encrypted_keystore_to_path(&keystore, &path, password)
            .expect("Failed to save keystore");

        let loaded_keystore =
            load_encrypted_keystore_from_path(&path, password).expect("Failed to load keystore");

        assert_eq!(keystore.master_key_salt, loaded_keystore.master_key_salt);
        assert_eq!(keystore.password_verifier, loaded_keystore.password_verifier);
        assert_eq!(keystore.key_metadata.len(), loaded_keystore.key_metadata.len());
    }

    #[test]
    fn test_wrong_password_rejected() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");

        let keystore = Keystore::new();
        save_encrypted_keystore_to_path(&keystore, &path, "right password")
            .expect("Failed to save keystore");

        assert!(load_encrypted_keystore_from_path(&path, "wrong password").is_err());
    }
}
