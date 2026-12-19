//! FiSH 10 key inspection functions.
//!
//! - `FiSH10_HasKey` reports whether a legacy key exists for a target.
//! - `FiSH10_GetKeyInfo` reports the key length only.
//! - `FiSH10_GetKey` returns the legacy Blowfish key hex-encoded.
//!
//! # Trust model / security boundary
//!
//! `FiSH10_GetKey` deliberately exports raw legacy key material to any mIRC
//! script that asks for it. Scripts run with the user's privileges and can
//! already read the configuration file, so this does not cross a security
//! boundary by itself - but it means any loaded script can exfiltrate keys.
//! Only load scripts you trust, and never feed untrusted IRC input into these
//! functions. No configuration flag currently gates legacy key export, so the
//! behaviour is preserved for existing scripts; a future gating flag should be
//! checked here before returning the key.

use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier, legacy, log_debug};

// Check if a target has a legacy FiSH 10 key
// Input: <target>
// Returns: "1" if key exists, "0" if not
dll_function_identifier!(FiSH10_HasKey, data, {
    let input_str = unsafe { buffer_utils::parse_buffer_input(data)? };
    let target = crate::utils::normalize_target_lowercase(&input_str);

    if target.is_empty() {
        return Err(DllError::MissingParameter("target".to_string()));
    }

    // Check if this target has a legacy key
    let has_key = legacy::is_legacy_target(&target);

    #[cfg(debug_assertions)]
    log_debug!("FiSH10_HasKey: target '{}' has legacy key: {}", target, has_key);

    Ok(if has_key { "1".to_string() } else { "0".to_string() })
});

// Get legacy key info for a target
// Input: <target>
// Returns: key info string or error
dll_function_identifier!(FiSH10_GetKeyInfo, data, {
    let input_str = unsafe { buffer_utils::parse_buffer_input(data)? };
    let target = crate::utils::normalize_target_lowercase(&input_str);

    if target.is_empty() {
        return Err(DllError::MissingParameter("target".to_string()));
    }

    // Get the legacy key for this target
    if let Some(key) = legacy::get_legacy_key(&target) {
        #[cfg(debug_assertions)]
        log_debug!("FiSH10_GetKeyInfo: found legacy key for '{}' ({} bytes)", target, key.len());

        Ok(format!("Legacy Blowfish key: {} bytes", key.len()))
    } else {
        Err(DllError::KeyNotFound(target.to_string()))
    }
});

// Get the actual hex-encoded legacy key for a target
// Input: <target>
// Returns: hex-encoded key or error
dll_function_identifier!(FiSH10_GetKey, data, {
    let input_str = unsafe { buffer_utils::parse_buffer_input(data)? };
    let target = crate::utils::normalize_target_lowercase(&input_str);

    if target.is_empty() {
        return Err(DllError::MissingParameter("target".to_string()));
    }

    // Get the legacy key for this target
    if let Some(key) = legacy::get_legacy_key(&target) {
        #[cfg(debug_assertions)]
        log_debug!("FiSH10_GetKey: retrieved legacy key for '{}'", target);

        Ok(hex::encode(key))
    } else {
        Err(DllError::KeyNotFound(target.to_string()))
    }
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::test_utils::{clear_test_legacy_keys, setup_test_legacy_key};

    #[test]
    fn test_fish10_haskey_exists() {
        clear_test_legacy_keys();
        setup_test_legacy_key("testuser", b"testkey12345678");

        let config = legacy::LEGACY_CONFIG.read();
        let keys = config.legacy_keys.read();
        assert!(keys.contains_key("testuser"));
    }

    #[test]
    fn test_fish10_haskey_not_exists() {
        clear_test_legacy_keys();

        let config = legacy::LEGACY_CONFIG.read();
        let keys = config.legacy_keys.read();
        assert!(!keys.contains_key("nonexistent"));
    }
}
