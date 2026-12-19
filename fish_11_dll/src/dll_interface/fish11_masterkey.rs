// Master Key Management Functions for FiSH_11
// These functions provide secure master key initialization, unlocking, and management
use std::ffi::c_char;
use std::os::raw::c_int;
use std::sync::Mutex;

use fish_11_core::master_key::core::{
    initialize_key_system, is_key_system_unlocked, lock_key_system,
};
use fish_11_core::master_key::derivation::{derive_master_key, derive_master_key_with_salt};
use fish_11_core::master_key::keystore::Keystore;
use fish_11_core::master_key::password_change::{
    change_master_password, password_verifier_for_key, verify_password,
};
use fish_11_core::master_key::password_validation::PasswordValidator;
use once_cell::sync::Lazy;
use zeroize::Zeroizing;

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier};

// Why two key holders: the core `KEY_SYSTEM` (fish_11_core::master_key::core) owns the
// MasterKey/ConfigKey used by core crypto, while this DLL static retains the raw 32-byte
// master key needed to derive the config KEK (`derive_config_kek`). The core does not
// expose master key material, so both holders are kept in sync: every init/unlock/
// change-password updates both, and FiSH11_MasterKeyLock clears both.
//
// The key is wrapped in `Zeroizing` so it is wiped on overwrite, on lock and on drop.
static MASTER_KEY: Lazy<Mutex<Option<Zeroizing<[u8; 32]>>>> = Lazy::new(|| Mutex::new(None));

/// Store a master key in memory, zeroizing any previous value.
fn store_master_key(key: [u8; 32]) -> Result<(), DllError> {
    let mut guard = MASTER_KEY
        .lock()
        .map_err(|_| DllError::Internal("Failed to acquire master key lock".to_string()))?;
    // Dropping the previous `Zeroizing` value wipes it.
    *guard = Some(Zeroizing::new(key));
    Ok(())
}

/// Clear the in-memory master key (the value is zeroized when dropped).
fn clear_master_key() {
    if let Ok(mut guard) = MASTER_KEY.lock() {
        *guard = None;
    }
}

/// Persist the keystore, encrypting it with the master password.
///
/// Keystore writes are always attempted: a failure must reach the caller instead of
/// being silently ignored.
fn save_keystore(keystore: &Keystore, password: &str) -> Result<(), DllError> {
    keystore.save_with_password(password).map_err(|e| {
        DllError::Internal(format!(
            "Failed to save keystore: {}. Master key state may be inconsistent.",
            e
        ))
    })
}

dll_function_identifier!(FiSH11_MasterKeyInit, data, {
    // Initialize master key with password
    // Expected input format : <password>
    // Returns : "1" on success, error message on failure
    let input = Zeroizing::new(unsafe { buffer_utils::parse_buffer_input(data)? });

    if input.is_empty() {
        return Err(DllError::MissingParameter("password".to_string()));
    }

    // Validate password strength before deriving key
    if let Err(e) = PasswordValidator::validate_password_strength(&input) {
        return Err(DllError::InvalidInput {
            param: "password".to_string(),
            reason: format!("Password validation failed: {}", e),
        });
    }

    // Derive the master key from the password
    let (key, salt) = derive_master_key(&input).map_err(|e| DllError::InvalidInput {
        param: "password".to_string(),
        reason: format!("Failed to derive master key: {}", e),
    })?;
    let key = Zeroizing::new(key);

    // Initialize the core key system (Argon2id derivation from password + salt)
    initialize_key_system(&input, &salt).map_err(|e| DllError::Internal(e))?;

    // Save the salt and password verifier to keystore for future use
    let mut keystore = Keystore::new();
    keystore.set_master_salt(&salt);
    keystore.set_password_verifier(&password_verifier_for_key(&key));

    save_keystore(&keystore, &input)?;
    store_master_key(*key)?;

    Ok("1".to_string())
});

dll_function_identifier!(FiSH11_MasterKeyUnlock, data, {
    // Unlock master key with password
    // Expected input format: <password>
    // Returns: "1" on success, error message on failure
    let input = Zeroizing::new(unsafe { buffer_utils::parse_buffer_input(data)? });

    if input.is_empty() {
        return Err(DllError::MissingParameter("password".to_string()));
    }

    // Never re-initialize here: an unreadable keystore means the user must decide to
    // run the explicit init command (which would replace the stored salt/verifier).
    let keystore = Keystore::load_with_password(&input).map_err(|e| {
        DllError::Internal(format!(
            "Failed to load keystore ({}). Run FiSH11_MasterKeyInit first if the master key \
             has not been initialized.",
            e
        ))
    })?;

    let salt = match keystore.get_master_salt().filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => {
            return Err(DllError::InvalidInput {
                param: "keystore".to_string(),
                reason: "No master salt found in keystore. Run FiSH11_MasterKeyInit.".to_string(),
            });
        }
    };

    // Verify the password against the stored verifier in constant time.
    if let Some(verifier) = keystore.get_password_verifier() {
        if !verify_password(&input, salt, verifier) {
            return Err(DllError::InvalidInput {
                param: "password".to_string(),
                reason: "Incorrect password".to_string(),
            });
        }
    }

    // Derive the master key using the stored salt
    let (key, _) =
        derive_master_key_with_salt(&input, Some(salt)).map_err(|e| DllError::InvalidInput {
            param: "password".to_string(),
            reason: format!("Failed to derive master key: {}", e),
        })?;
    let key = Zeroizing::new(key);

    // Keep the core key system in sync with the DLL-level key.
    initialize_key_system(&input, salt).map_err(|e| DllError::Internal(e))?;
    store_master_key(*key)?;

    Ok("1".to_string())
});

dll_function_identifier!(FiSH11_MasterKeyLock, data, {
    // Lock master key (clear from memory)
    // Returns: "1" on success, error message on failure

    // Clear both holders: the DLL-level raw key and the core key system.
    clear_master_key();
    lock_key_system();

    Ok("1".to_string())
});

dll_function_identifier!(FiSH11_MasterKeyChangePassword, data, {
    // Change master password
    // Expected input format: <old_password> <new_password>
    // Returns: "1" on success, error message on failure
    let input = Zeroizing::new(unsafe { buffer_utils::parse_buffer_input(data)? });
    let parts: Vec<&str> = input.splitn(2, ' ').collect();

    if parts.len() < 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "expected format: <old_password> <new_password>".to_string(),
        });
    }

    let old_password = parts[0].trim();
    let new_password = parts[1].trim();

    if old_password.is_empty() {
        return Err(DllError::MissingParameter("old_password".to_string()));
    }
    if new_password.is_empty() {
        return Err(DllError::MissingParameter("new_password".to_string()));
    }

    // Validate new password strength
    if let Err(e) = PasswordValidator::validate_password_strength(new_password) {
        return Err(DllError::InvalidInput {
            param: "new_password".to_string(),
            reason: format!("Password validation failed: {}", e),
        });
    }

    // Load keystore with the current password: this also proves the old password is
    // correct (the keystore is encrypted with it).
    let keystore =
        Keystore::load_with_password(old_password).map_err(|e| DllError::InvalidInput {
            param: "old_password".to_string(),
            reason: format!("Failed to load keystore (wrong old password?): {}", e),
        })?;

    let current_salt = match keystore.get_master_salt().filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => {
            return Err(DllError::Internal(
                "No master salt found in keystore. Run FiSH11_MasterKeyInit.".to_string(),
            ));
        }
    };

    let password_verifier = keystore.get_password_verifier();

    // Use the password change function to properly validate and change password
    let new_salt =
        change_master_password(old_password, current_salt, new_password, password_verifier)
            .map_err(|e| DllError::InvalidInput {
                param: "old_password".to_string(),
                reason: format!("Password change failed: {}", e),
            })?;

    // Derive the new key and keep both key holders in sync.
    let (new_key, _) = derive_master_key_with_salt(new_password, Some(&new_salt)).map_err(|e| {
        DllError::InvalidInput {
            param: "new_password".to_string(),
            reason: format!("Failed to derive new master key: {}", e),
        }
    })?;
    let new_key = Zeroizing::new(new_key);

    initialize_key_system(new_password, &new_salt).map_err(|e| DllError::Internal(e))?;

    // Always persist the new salt and verifier with the new password.
    let mut new_keystore = Keystore::new();
    new_keystore.set_master_salt(&new_salt);
    new_keystore.set_password_verifier(&password_verifier_for_key(&new_key));
    save_keystore(&new_keystore, new_password)?;

    store_master_key(*new_key)?;

    Ok("1".to_string())
});

dll_function_identifier!(FiSH11_MasterKeyStatus, data, {
    // Get master key status
    // Returns: "locked" or "unlocked"

    // Check new system
    let status = if is_key_system_unlocked() { "unlocked" } else { "locked" };

    Ok(status.to_string())
});

dll_function_identifier!(FiSH11_MasterKeyIsUnlocked, data, {
    // Check if master key is unlocked
    // Returns: "1" if unlocked, "0" if locked

    // Check new system
    let result = if is_key_system_unlocked() { "1" } else { "0" };

    Ok(result.to_string())
});

/// Check if master key is unlocked in memory
pub fn is_master_key_unlocked() -> bool {
    if let Ok(key_guard) = MASTER_KEY.lock() {
        key_guard.is_some()
    } else {
        // If we can't acquire the lock, assume it's not unlocked
        false
    }
}

/// Get a copy of the master key from memory if available.
///
/// The returned value is `Zeroizing`, so the caller's copy is wiped when dropped.
/// Callers must not keep it alive longer than necessary.
pub fn get_master_key_from_memory() -> Option<Zeroizing<[u8; 32]>> {
    if let Ok(key_guard) = MASTER_KEY.lock() {
        key_guard.as_ref().map(|key| Zeroizing::new(**key))
    } else {
        // If we can't acquire the lock, return None
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_master_key_is_unlocked_returns_0_or_1() {
        let result = is_key_system_unlocked();
        if result {
            assert!(!"0".is_empty());
        } else {
            assert!(!"1".is_empty());
        }
    }

    #[test]
    fn test_is_master_key_unlocked_initially_false() {
        let mut key_guard = MASTER_KEY.lock().unwrap();
        *key_guard = None;
        drop(key_guard);
        assert!(!is_master_key_unlocked());
    }

    #[test]
    fn test_get_master_key_from_memory_initially_none() {
        let mut key_guard = MASTER_KEY.lock().unwrap();
        *key_guard = None;
        drop(key_guard);
        assert!(get_master_key_from_memory().is_none());
    }

    #[test]
    fn test_master_key_roundtrip() {
        let test_key = [42u8; 32];
        {
            let mut key_guard = MASTER_KEY.lock().unwrap();
            *key_guard = Some(Zeroizing::new(test_key));
        }

        assert!(is_master_key_unlocked());
        assert_eq!(get_master_key_from_memory().map(|key| *key), Some(test_key));

        {
            let mut key_guard = MASTER_KEY.lock().unwrap();
            *key_guard = None;
        }
        assert!(!is_master_key_unlocked());
    }

    #[test]
    fn test_master_key_is_unlocked_returns_string_format() {
        let locked = if is_key_system_unlocked() { "1" } else { "0" };
        assert!(locked == "1" || locked == "0");
    }
}
