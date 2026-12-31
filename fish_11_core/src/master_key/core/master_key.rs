// Master Key Core - Primary key that protects all other keys

use std::fmt;
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroize;

/// Primary Master Key - protects all other keys in the system
///
/// Key material is zeroized on drop and when [`MasterKey::lock`] is called.
/// Clones are independent copies that each zeroize themselves on drop.
#[derive(Clone)]
pub struct MasterKey {
    key_material: [u8; 32],
    salt: Vec<u8>,
    is_unlocked: bool,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("key_material", &"<redacted>")
            .field("salt", &"<redacted>")
            .field("is_unlocked", &self.is_unlocked)
            .finish()
    }
}

impl MasterKey {
    /// Create a MasterKey from already derived 32-byte key material.
    ///
    /// Callers are responsible for deriving the material with a slow KDF
    /// (Argon2id) when it comes from a password.
    pub fn from_key_material(key_material: [u8; 32]) -> Self {
        Self { key_material, salt: Vec::new(), is_unlocked: true }
    }

    /// Create a MasterKey from key material and the salt it was derived with.
    pub fn from_key_material_with_salt(key_material: [u8; 32], salt: &[u8]) -> Self {
        Self { key_material, salt: salt.to_vec(), is_unlocked: true }
    }

    /// Derive a subkey for specific purpose (config, logs, etc.)
    pub fn derive_subkey(&self, purpose: &str) -> [u8; 32] {
        crate::master_key::derivation::derive_subkey(&self.key_material, purpose)
    }

    /// Encrypt data using this master key
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        use chacha20poly1305::Nonce;
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key_material));
        let nonce = self.generate_nonce();
        let nonce = Nonce::from(nonce);

        cipher.encrypt(&nonce, data).map_err(|e| format!("Encryption failed: {}", e)).map(
            |ciphertext| {
                let mut result = Vec::with_capacity(nonce.len() + ciphertext.len());
                result.extend_from_slice(&nonce);
                result.extend_from_slice(&ciphertext);
                result
            },
        )
    }

    /// Decrypt data using this master key
    pub fn decrypt(&self, encrypted_data: &[u8]) -> Result<Vec<u8>, String> {
        use chacha20poly1305::Nonce;
        if encrypted_data.len() < 12 {
            return Err("Encrypted data too short".to_string());
        }

        let nonce_bytes = &encrypted_data[..12];
        let nonce = Nonce::try_from(nonce_bytes).expect("12-byte nonce");
        let ciphertext = &encrypted_data[12..];
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key_material));

        cipher.decrypt(&nonce, ciphertext).map_err(|e| format!("Decryption failed: {}", e))
    }

    /// Generate a random nonce for encryption using the OS CSPRNG
    fn generate_nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        nonce
    }

    /// Lock the master key (clear from memory)
    pub fn lock(&mut self) {
        self.key_material.zeroize();
        self.salt.zeroize();
        self.is_unlocked = false;
    }

    /// Check if master key is unlocked
    pub fn is_unlocked(&self) -> bool {
        self.is_unlocked
    }

    /// Get the salt used for this key
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.key_material.zeroize();
        self.salt.zeroize();
    }
}

/// Thread-safe wrapper for MasterKey
#[derive(Clone)]
pub struct MasterKeyGuard {
    pub inner: Arc<Mutex<MasterKey>>,
}

impl MasterKeyGuard {
    pub fn from_key_material(key_material: [u8; 32]) -> Self {
        Self { inner: Arc::new(Mutex::new(MasterKey::from_key_material(key_material))) }
    }

    pub fn lock(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.lock();
        }
    }

    pub fn is_unlocked(&self) -> bool {
        if let Ok(guard) = self.inner.lock() { guard.is_unlocked() } else { false }
    }

    pub fn derive_subkey(&self, purpose: &str) -> Result<[u8; 32], String> {
        if let Ok(guard) = self.inner.lock() {
            Ok(guard.derive_subkey(purpose))
        } else {
            Err("Failed to access master key".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_redacts_key_material() {
        let key = MasterKey::from_key_material([0xAB; 32]);
        let debug = format!("{:?}", key);

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("171"), "Debug must not print key bytes: {}", debug);
    }

    #[test]
    fn test_lock_zeroizes_key_material() {
        let mut key = MasterKey::from_key_material([0xAB; 32]);
        key.lock();

        assert!(!key.is_unlocked());
        assert_eq!(key.key_material, [0u8; 32]);
        assert!(key.salt.is_empty());
    }
}
