// Configuration Key - Specialized key for encrypting/decrypting configuration

use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroize;

use super::master_key::MasterKey;

/// Configuration Key - derived from MasterKey for config encryption
///
/// Key material is zeroized on drop and when [`ConfigKey::lock`] is called.
#[derive(Clone)]
pub struct ConfigKey {
    key_material: [u8; 32],
    version: u32,
}

impl fmt::Debug for ConfigKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigKey")
            .field("key_material", &"<redacted>")
            .field("version", &self.version)
            .finish()
    }
}

impl ConfigKey {
    /// Create a new ConfigKey from master key
    pub fn new_from_master(master_key: &MasterKey) -> Self {
        let key_material = master_key.derive_subkey("config_encryption");
        Self { key_material, version: 1 }
    }

    /// Encrypt configuration data
    pub fn encrypt_config(&self, config_data: &str) -> Result<String, String> {
        use chacha20poly1305::Nonce;

        let cipher = ChaCha20Poly1305::new(&Key::from(self.key_material));
        let nonce = self.generate_nonce();
        let nonce = Nonce::from(nonce);

        cipher
            .encrypt(&nonce, config_data.as_bytes())
            .map_err(|e| format!("Config encryption failed: {}", e))
            .map(|ciphertext| {
                let mut result = Vec::with_capacity(nonce.len() + ciphertext.len());
                result.extend_from_slice(&nonce);
                result.extend_from_slice(&ciphertext);
                base64::engine::general_purpose::STANDARD.encode(&result)
            })
    }

    /// Decrypt configuration data
    pub fn decrypt_config(&self, encrypted_config: &str) -> Result<String, String> {
        use base64::Engine;
        use chacha20poly1305::Nonce;
        let encrypted_bytes = base64::engine::general_purpose::STANDARD
            .decode(encrypted_config)
            .map_err(|e| format!("Base64 decode failed: {}", e))?;

        if encrypted_bytes.len() < 12 {
            return Err("Encrypted config data too short".to_string());
        }

        let nonce_bytes = &encrypted_bytes[..12];
        let nonce = Nonce::try_from(nonce_bytes).expect("12-byte nonce");
        let ciphertext = &encrypted_bytes[12..];
        let cipher = ChaCha20Poly1305::new(&Key::from(self.key_material));

        cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|e| format!("Config decryption failed: {}", e))
            .map(|plaintext| String::from_utf8_lossy(&plaintext).into_owned())
    }

    /// Generate a random nonce for encryption using the OS CSPRNG
    fn generate_nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        nonce
    }

    /// Get current key version
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Rotate to a new key version
    pub fn rotate(&mut self, master_key: &MasterKey) {
        self.key_material =
            master_key.derive_subkey(&format!("config_encryption_v{}", self.version + 1));
        self.version += 1;
    }

    /// Lock the config key (clear key material from memory)
    pub fn lock(&mut self) {
        self.key_material.zeroize();
    }
}

impl Drop for ConfigKey {
    fn drop(&mut self) {
        self.key_material.zeroize();
    }
}

/// Thread-safe wrapper for ConfigKey
#[derive(Clone)]
pub struct ConfigKeyGuard {
    inner: Arc<Mutex<ConfigKey>>,
}

impl ConfigKeyGuard {
    pub fn new_from_master(master_key: &MasterKey) -> Self {
        Self { inner: Arc::new(Mutex::new(ConfigKey::new_from_master(master_key))) }
    }

    pub fn encrypt_config(&self, config_data: &str) -> Result<String, String> {
        if let Ok(guard) = self.inner.lock() {
            guard.encrypt_config(config_data)
        } else {
            Err("Failed to access config key".to_string())
        }
    }

    pub fn decrypt_config(&self, encrypted_config: &str) -> Result<String, String> {
        if let Ok(guard) = self.inner.lock() {
            guard.decrypt_config(encrypted_config)
        } else {
            Err("Failed to access config key".to_string())
        }
    }

    pub fn rotate(&self, master_key: &MasterKey) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.rotate(master_key);
        }
    }

    pub fn lock(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.lock();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_debug_redacts_key_material() {
        let master = MasterKey::from_key_material([0xCD; 32]);
        let config = ConfigKey::new_from_master(&master);
        let debug = format!("{:?}", config);

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("205"), "Debug must not print key bytes: {}", debug);
    }

    #[test]
    fn test_lock_zeroizes_key_material() {
        let master = MasterKey::from_key_material([0xCD; 32]);
        let mut config = ConfigKey::new_from_master(&master);
        config.lock();

        assert_eq!(config.key_material, [0u8; 32]);
    }
}
