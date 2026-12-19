// Core key management module
// Provides MasterKey and ConfigKey functionality

pub mod config_key;
pub mod master_key;
use std::sync::Mutex;

use once_cell::sync::Lazy;
use zeroize::Zeroize;

/// Global key system state
struct KeySystemState {
    master_key: Option<MasterKey>,
    config_key: Option<ConfigKey>,
}

static KEY_SYSTEM: Lazy<Mutex<KeySystemState>> =
    Lazy::new(|| Mutex::new(KeySystemState { master_key: None, config_key: None }));

/// Initialize the key system from a master password and Argon2 salt string
///
/// `salt_b64` must be a base64-encoded Argon2 salt string (as stored in the
/// keystore's `MasterKey` section). The master key is derived with Argon2id;
/// no fast hash is used.
pub fn initialize_key_system(password: &str, salt_b64: &str) -> Result<(), String> {
    use crate::master_key::derivation::derive_master_key_with_salt;

    let (mut key_material, _salt) = derive_master_key_with_salt(password, Some(salt_b64))?;

    let mut state = KEY_SYSTEM.lock().map_err(|_| "Key system lock poisoned".to_string())?;

    // Drop any previous keys (their Drop implementations zeroize them).
    state.master_key = None;
    state.config_key = None;

    let master_key = MasterKey::from_key_material(key_material);
    key_material.zeroize();

    state.config_key = Some(ConfigKey::new_from_master(&master_key));
    state.master_key = Some(master_key);

    Ok(())
}

/// Lock the entire key system, zeroizing the master and config keys
pub fn lock_key_system() {
    let mut state = match KEY_SYSTEM.lock() {
        Ok(state) => state,
        Err(poisoned) => poisoned.into_inner(),
    };

    if let Some(mut master_key) = state.master_key.take() {
        master_key.lock();
    }
    if let Some(mut config_key) = state.config_key.take() {
        config_key.lock();
    }
}

/// Check if key system is unlocked
pub fn is_key_system_unlocked() -> bool {
    let state = match KEY_SYSTEM.lock() {
        Ok(state) => state,
        Err(poisoned) => poisoned.into_inner(),
    };
    state.master_key.as_ref().map_or(false, |k| k.is_unlocked())
}

/// Get a config key derived from the master key
pub fn get_config_key() -> Option<ConfigKey> {
    let state = match KEY_SYSTEM.lock() {
        Ok(state) => state,
        Err(poisoned) => poisoned.into_inner(),
    };
    state.config_key.clone()
}

/// Rotate all keys in the system
pub fn rotate_all_keys() {
    let mut state = match KEY_SYSTEM.lock() {
        Ok(state) => state,
        Err(poisoned) => poisoned.into_inner(),
    };

    if let Some(master_key) = state.master_key.as_ref() {
        state.config_key = Some(ConfigKey::new_from_master(master_key));
    }
}

// Public exports for the core key system
pub use config_key::{ConfigKey, ConfigKeyGuard};
pub use master_key::{MasterKey, MasterKeyGuard};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initialize_and_lock_key_system() {
        let password = "MyC0mpl3x#P@ss!";
        let (_, salt) =
            crate::master_key::derivation::derive_master_key(password).expect("derive salt");

        initialize_key_system(password, &salt).expect("initialize key system");
        assert!(is_key_system_unlocked());
        assert!(get_config_key().is_some());

        lock_key_system();
        assert!(!is_key_system_unlocked());
        assert!(get_config_key().is_none());
    }

    #[test]
    fn test_initialize_with_invalid_salt_fails() {
        assert!(initialize_key_system("password", "not a valid argon2 salt!").is_err());
    }
}
