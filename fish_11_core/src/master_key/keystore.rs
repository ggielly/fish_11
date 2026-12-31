//! Secure keystore for master key system
//!
//! Handles persistent storage of sensitive data like salts, password verifiers and
//! key metadata.
//!
//! # File format (v2)
//!
//! ```text
//! [magic "FISH11KS2" 9 bytes][salt 16 bytes][nonce 12 bytes][ChaCha20-Poly1305 ciphertext+tag]
//! ```
//!
//! The encryption key is derived from a caller-supplied password with Argon2id
//! (m = 64 MiB, t = 3, p = 4). Loading fails closed: files without the magic, or
//! that cannot be decrypted or parsed, are rejected. Plaintext keystores are never
//! accepted.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ini::Ini;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Magic bytes identifying a password-encrypted keystore file.
const KEYSTORE_MAGIC: &[u8] = b"FISH11KS2";
/// Random Argon2 salt length stored in the file header.
const KEYSTORE_SALT_LEN: usize = 16;
/// ChaCha20-Poly1305 nonce length stored in the file header.
const KEYSTORE_NONCE_LEN: usize = 12;
/// Poly1305 authentication tag length.
const KEYSTORE_TAG_LEN: usize = 16;

/// Argon2id memory cost for the keystore key (64 MiB).
const KEYSTORE_ARGON2_M_COST: u32 = 64 * 1024;
/// Argon2id time cost for the keystore key.
const KEYSTORE_ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism for the keystore key.
const KEYSTORE_ARGON2_P_COST: u32 = 4;

/// Metadata associated with keys
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub created_at: u64,      // Unix timestamp
    pub last_used: u64,       // Unix timestamp
    pub usage_count: u64,     // Number of times used
    pub message_count: u64,   // Number of messages processed with this key (kept for compatibility)
    pub data_size_bytes: u64, // Total data size (bytes) processed with this key
    pub description: String,  // Description of the key's purpose
    pub is_revoked: bool,     // Whether the key has been revoked
}

impl Default for KeyMetadata {
    fn default() -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("Time went backwards").as_secs();

        Self {
            created_at: now,
            last_used: now,
            usage_count: 0,
            message_count: 0,
            data_size_bytes: 0,
            description: "New key".to_string(),
            is_revoked: false,
        }
    }
}

impl KeyMetadata {
    /// Create a new KeyMetadata with an initial message count (compat shim)
    pub fn new(initial_message_count: u64) -> Self {
        let mut km = Self::default();
        km.message_count = initial_message_count;
        km
    }
}

/// A secure keystore that manages sensitive data
pub struct Keystore {
    /// Salt used for deriving the master key
    pub master_key_salt: String,

    /// Password verifier (hash of the derived master key) for password verification
    pub password_verifier: Option<String>,

    /// Nonce counters for different contexts (legacy compatibility)
    pub nonce_counters: HashMap<String, u64>,

    /// Metadata for various keys
    pub key_metadata: HashMap<String, KeyMetadata>,

    /// File path where this keystore is persisted
    pub file_path: Option<PathBuf>,
}

impl Keystore {
    /// Create a new keystore with a random salt
    pub fn new() -> Self {
        let mut salt_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut salt_bytes);
        let salt = general_purpose::STANDARD.encode(&salt_bytes);

        Self {
            master_key_salt: salt,
            password_verifier: None,
            nonce_counters: HashMap::new(),
            key_metadata: HashMap::new(),
            file_path: None,
        }
    }

    /// Create a keystore with a specific salt
    pub fn with_salt(salt: &str) -> Self {
        Self {
            master_key_salt: salt.to_string(),
            password_verifier: None,
            nonce_counters: HashMap::new(),
            key_metadata: HashMap::new(),
            file_path: None,
        }
    }

    /// Get or create a nonce counter for a specific context
    pub fn get_nonce(&mut self, context: &str) -> u64 {
        let counter = self.nonce_counters.entry(context.to_string()).or_insert(0);
        *counter += 1;
        *counter - 1 // Return the previous value as the nonce
    }

    /// Increment the usage count for a key
    pub fn increment_key_usage(&mut self, key_id: &str) {
        let metadata =
            self.key_metadata.entry(key_id.to_string()).or_insert_with(KeyMetadata::default);
        metadata.usage_count += 1;

        use std::time::{SystemTime, UNIX_EPOCH};
        metadata.last_used =
            SystemTime::now().duration_since(UNIX_EPOCH).expect("Time went backwards").as_secs();
    }

    /// Mark a key as revoked
    pub fn revoke_key(&mut self, key_id: &str) {
        let metadata =
            self.key_metadata.entry(key_id.to_string()).or_insert_with(KeyMetadata::default);
        metadata.is_revoked = true;
    }

    /// Check if a key is revoked
    pub fn is_key_revoked(&self, key_id: &str) -> bool {
        self.key_metadata.get(key_id).map(|metadata| metadata.is_revoked).unwrap_or(false)
    }

    /// Get the master key salt
    pub fn get_master_salt(&self) -> Option<&str> {
        Some(&self.master_key_salt)
    }

    /// Set the master key salt
    pub fn set_master_salt(&mut self, salt: &str) {
        self.master_key_salt = salt.to_string();
    }

    /// Set the password verifier (hash of the derived master key)
    pub fn set_password_verifier(&mut self, verifier: &str) {
        self.password_verifier = Some(verifier.to_string());
    }

    /// Get the password verifier
    pub fn get_password_verifier(&self) -> Option<&str> {
        self.password_verifier.as_deref()
    }

    /// Clear the password verifier
    pub fn clear_password_verifier(&mut self) {
        self.password_verifier = None;
    }

    /// Load the keystore from the default path, decrypting it with `password`
    pub fn load_with_password(password: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = Self::default_path()?;
        Self::load_from_file_with_password(&path, password)
    }

    /// Save the keystore to its path (or the default path), encrypting it with `password`
    pub fn save_with_password(&self, password: &str) -> Result<(), Box<dyn std::error::Error>> {
        match &self.file_path {
            Some(path) => self.save_to_path_with_password(path, password),
            None => {
                let path = Self::default_path()?;
                self.save_to_path_with_password(&path, password)
            }
        }
    }

    /// Load and decrypt a keystore from a specific file
    ///
    /// Fails closed: a file without the v2 magic, or that cannot be decrypted or
    /// parsed, is rejected. Plaintext content is never accepted as a fallback.
    pub fn load_from_file_with_password(
        path: &Path,
        password: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let file_content = std::fs::read(path)?;

        let header_len = KEYSTORE_MAGIC.len() + KEYSTORE_SALT_LEN + KEYSTORE_NONCE_LEN;
        if file_content.len() < header_len + KEYSTORE_TAG_LEN {
            return Err("Keystore file is truncated or not a FiSH_11 keystore".into());
        }

        if &file_content[..KEYSTORE_MAGIC.len()] != KEYSTORE_MAGIC {
            return Err(
                "Not a FiSH_11 keystore file (missing FISH11KS2 magic); refusing to parse it"
                    .into(),
            );
        }

        let salt_start = KEYSTORE_MAGIC.len();
        let nonce_start = salt_start + KEYSTORE_SALT_LEN;
        let ciphertext_start = nonce_start + KEYSTORE_NONCE_LEN;

        let salt = &file_content[salt_start..nonce_start];
        let nonce = &file_content[nonce_start..ciphertext_start];
        let ciphertext = &file_content[ciphertext_start..];

        let mut key = Self::derive_keystore_key(password, salt)?;
        let cipher = ChaCha20Poly1305::new(&Key::from(key));
        let decrypted = cipher.decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), ciphertext);
        key.zeroize();

        let plaintext = decrypted.map_err(
            |_| "Keystore decryption failed (wrong password or corrupted keystore file)",
        )?;

        let ini_string = String::from_utf8(plaintext)
            .map_err(|e| format!("Invalid UTF-8 in decrypted keystore: {}", e))?;

        let mut keystore = Self::from_ini_string(&ini_string)?;
        keystore.file_path = Some(path.to_path_buf());
        Ok(keystore)
    }

    /// Encrypt and save the keystore to a specific file
    pub fn save_to_path_with_password(
        &self,
        path: &Path,
        password: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ini_string = self.to_ini_string()?;

        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let mut nonce_bytes = [0u8; KEYSTORE_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut key = Self::derive_keystore_key(password, &salt)?;
        let cipher = ChaCha20Poly1305::new(&Key::from(key));
        let encrypted = cipher.encrypt(&Nonce::from(nonce_bytes), ini_string.as_bytes());
        key.zeroize();

        let ciphertext = encrypted.map_err(|e| format!("Keystore encryption failed: {}", e))?;

        let mut output = Vec::with_capacity(
            KEYSTORE_MAGIC.len() + KEYSTORE_SALT_LEN + KEYSTORE_NONCE_LEN + ciphertext.len(),
        );
        output.extend_from_slice(KEYSTORE_MAGIC);
        output.extend_from_slice(&salt);
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);

        // Atomic write with owner-only permissions: the keystore holds the
        // master salt and password verifier. Never leave a world-readable
        // temp file behind.
        let tmp_path = path.with_extension(format!("tmp-{}", std::process::id()));
        let write_result = (|| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp_path)?;
            use std::io::Write;
            file.write_all(&output)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(Box::new(e));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }

        Ok(())
    }

    /// Derive the keystore encryption key with Argon2id
    fn derive_keystore_key(
        password: &str,
        salt: &[u8],
    ) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        let params = Params::new(
            KEYSTORE_ARGON2_M_COST,
            KEYSTORE_ARGON2_T_COST,
            KEYSTORE_ARGON2_P_COST,
            Some(32),
        )
        .map_err(|e| format!("Invalid Argon2 parameters: {}", e))?;

        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut key = [0u8; 32];
        argon2
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| format!("Argon2 key derivation failed: {}", e))?;

        Ok(key)
    }

    /// Serialize the keystore to an INI string
    pub fn to_ini_string(&self) -> Result<String, Box<dyn std::error::Error>> {
        let mut ini = Ini::new();

        ini.with_section(Some("MasterKey")).set("salt", self.master_key_salt.as_str());

        if let Some(verifier) = &self.password_verifier {
            ini.with_section(Some("MasterKey")).set("verifier", verifier.as_str());
        }

        for (context, counter) in &self.nonce_counters {
            ini.with_section(Some("NonceCounters"))
                .set(context.as_str(), counter.to_string().as_str());
        }

        for (key_id, metadata) in &self.key_metadata {
            let metadata_str = serde_json::to_string(metadata)
                .map_err(|e| format!("Failed to serialize key metadata: {}", e))?;
            ini.with_section(Some("KeyMetadata")).set(key_id.as_str(), metadata_str.as_str());
        }

        let mut buffer = std::io::Cursor::new(Vec::new());
        ini.write_to(&mut buffer).map_err(|e| format!("Failed to write INI: {}", e))?;
        let ini_string = String::from_utf8(buffer.into_inner())
            .map_err(|e| format!("Failed to convert INI to UTF-8: {}", e))?;

        Ok(ini_string)
    }

    /// Deserialize a keystore from an INI string
    pub fn from_ini_string(ini_string: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let ini = Ini::load_from_str(ini_string)
            .map_err(|e| format!("Failed to parse keystore INI: {}", e))?;

        let master_key_salt =
            ini.get_from(Some("MasterKey"), "salt").unwrap_or_default().to_string();
        let password_verifier = ini.get_from(Some("MasterKey"), "verifier").map(|s| s.to_string());

        let mut nonce_counters = HashMap::new();
        if let Some(section) = ini.section(Some("NonceCounters")) {
            for (key, value) in section.iter() {
                if let Ok(value) = value.parse::<u64>() {
                    nonce_counters.insert(key.to_string(), value);
                }
            }
        }

        let mut key_metadata = HashMap::new();
        if let Some(section) = ini.section(Some("KeyMetadata")) {
            for (key_id, metadata_str) in section.iter() {
                if let Ok(metadata) = serde_json::from_str::<KeyMetadata>(metadata_str) {
                    key_metadata.insert(key_id.to_string(), metadata);
                } else if let Some(metadata) = Self::parse_legacy_metadata(metadata_str) {
                    key_metadata.insert(key_id.to_string(), metadata);
                }
            }
        }

        Ok(Keystore {
            master_key_salt,
            password_verifier,
            nonce_counters,
            key_metadata,
            file_path: None,
        })
    }

    fn parse_legacy_metadata(s: &str) -> Option<KeyMetadata> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() < 7 {
            return None;
        }
        let created_at = parts[0].parse::<u64>().ok()?;
        let last_used = parts[1].parse::<u64>().ok()?;
        let usage_count = parts[2].parse::<u64>().ok()?;
        let message_count = parts[3].parse::<u64>().ok()?;
        let data_size_bytes = parts[4].parse::<u64>().ok()?;
        let is_revoked = parts[6].parse::<bool>().ok()?;
        let description = parts[5..].join(":");
        Some(KeyMetadata {
            created_at,
            last_used,
            usage_count,
            message_count,
            data_size_bytes,
            description,
            is_revoked,
        })
    }

    /// Get the default keystore path
    pub fn default_path() -> Result<PathBuf, Box<dyn std::error::Error>> {
        // Use the same directory as the config file
        use std::env;

        match env::var("MIRCDIR") {
            Ok(mirc_path) => {
                let mut path = PathBuf::from(mirc_path);
                path.push("fish_11_keystore.ini");
                Ok(path)
            }
            Err(_) => {
                // Fallback to current directory
                let mut path = env::current_dir()?;
                path.push("fish_11_keystore.ini");
                Ok(path)
            }
        }
    }
}

impl Default for Keystore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    const TEST_PASSWORD: &str = "correct horse battery staple";

    fn sample_keystore() -> Keystore {
        let mut keystore = Keystore::with_salt("test_salt");
        keystore.set_password_verifier("test_verifier");
        keystore.increment_key_usage("test_key");
        keystore
    }

    #[test]
    fn test_keystore_creation() {
        let keystore = Keystore::new();
        assert!(!keystore.master_key_salt.is_empty());
        assert!(keystore.nonce_counters.is_empty());
        assert!(keystore.key_metadata.is_empty());
    }

    #[test]
    fn test_nonce_counter() {
        let mut keystore = Keystore::new();

        let nonce1 = keystore.get_nonce("test_context");
        assert_eq!(nonce1, 0);

        let nonce2 = keystore.get_nonce("test_context");
        assert_eq!(nonce2, 1);

        // Different context should have its own counter
        let nonce3 = keystore.get_nonce("another_context");
        assert_eq!(nonce3, 0);
    }

    #[test]
    fn test_key_metadata() {
        let mut keystore = Keystore::new();

        keystore.increment_key_usage("test_key");
        assert_eq!(keystore.key_metadata.get("test_key").unwrap().usage_count, 1);

        keystore.increment_key_usage("test_key");
        assert_eq!(keystore.key_metadata.get("test_key").unwrap().usage_count, 2);

        keystore.revoke_key("test_key");
        assert!(keystore.is_key_revoked("test_key"));
    }

    #[test]
    fn test_password_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");

        let keystore = sample_keystore();
        keystore.save_to_path_with_password(&path, TEST_PASSWORD).expect("save keystore");

        let loaded =
            Keystore::load_from_file_with_password(&path, TEST_PASSWORD).expect("load keystore");

        assert_eq!(keystore.master_key_salt, loaded.master_key_salt);
        assert_eq!(keystore.password_verifier, loaded.password_verifier);
        assert_eq!(keystore.key_metadata.len(), loaded.key_metadata.len());
        assert_eq!(loaded.file_path.as_deref(), Some(path.as_path()));
    }

    #[test]
    fn test_wrong_password_fails() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");

        sample_keystore().save_to_path_with_password(&path, TEST_PASSWORD).expect("save keystore");

        let result = Keystore::load_from_file_with_password(&path, "not the password");
        assert!(result.is_err(), "wrong password must be rejected");
    }

    #[test]
    fn test_plaintext_file_rejected() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");

        std::fs::write(&path, b"[MasterKey]\nsalt=abc\nverifier=def\n").expect("write plaintext");

        let result = Keystore::load_from_file_with_password(&path, TEST_PASSWORD);
        assert!(result.is_err(), "plaintext keystores must never be accepted");
    }

    #[test]
    fn test_tampered_ciphertext_rejected() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("keystore.bin");

        sample_keystore().save_to_path_with_password(&path, TEST_PASSWORD).expect("save keystore");

        let mut content = std::fs::read(&path).expect("read keystore");
        let last = content.len() - 1;
        content[last] ^= 0x80;
        std::fs::write(&path, content).expect("write tampered keystore");

        let result = Keystore::load_from_file_with_password(&path, TEST_PASSWORD);
        assert!(result.is_err(), "tampered ciphertext must be rejected");
    }
}
