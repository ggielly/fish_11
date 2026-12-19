// fish_11_dll/src/dll_interface/fish11_setkeyfromplaintext.rs

use std::ffi::c_char;
use std::os::raw::c_int;

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::utils::key_derivation::{
    MIN_PASSWORD_LEN, SHARED_KDF_V1_LEGACY_HKDF, derive_shared_password_key,
};
use crate::utils::normalize_nick;
use crate::{buffer_utils, config, dll_function_identifier, log_debug};

dll_function_identifier!(FiSH11_SetKeyFromPlaintext, data, {
    // Accept input in two formats:
    // 1. <network> <target> <plaintext_key>
    // 2. <target> <plaintext_key> (network is determined automatically)
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(3, ' ').collect();

    let (network, target_raw, plaintext_key) = match parts.len() {
        3 => (Some(parts[0]), parts[1], parts[2]),
        2 => (None, parts[0], parts[1]),
        _ => {
            return Err(DllError::InvalidInput {
                param: "input".to_string(),
                reason: "expected format: [<network>] <target> <plaintext_key>".to_string(),
            });
        }
    };

    let normalized_target = crate::utils::normalize_target(target_raw);
    let nickname = normalize_nick(normalized_target);

    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }
    if plaintext_key.is_empty() {
        return Err(DllError::MissingParameter("plaintext_key".to_string()));
    }

    // Validate minimum key length for security. The derivation is a fast KDF
    // (see utils::key_derivation), so short shared passwords are cheap to
    // brute force.
    if plaintext_key.len() < MIN_PASSWORD_LEN {
        return Err(DllError::InvalidInput {
            param: "plaintext_key".to_string(),
            reason: format!("plaintext key must be at least {} characters", MIN_PASSWORD_LEN),
        });
    }

    #[cfg(debug_assertions)]
    log_debug!(
        "Setting key from plaintext for nickname/channel: {} on network: {} (key length: {})",
        nickname,
        network.unwrap_or("auto"),
        plaintext_key.len()
    );

    // Derive a 32-byte key from the plaintext password.
    // Use network:target as context/salt to ensure unique keys for different
    // contexts.
    //
    // COMPATIBILITY: V1 (HKDF-SHA256) is byte-for-byte the historical
    // derivation and must remain the default so that other FiSH clients can
    // interoperate. The hardened V2 (PBKDF2) helper in utils::key_derivation
    // can only be enabled explicitly when both peers agree on it.
    let salt = format!("{}:{}", network.unwrap_or("default"), nickname);
    let derived_key =
        derive_shared_password_key(plaintext_key, salt.as_bytes(), SHARED_KDF_V1_LEGACY_HKDF)?;

    #[cfg(debug_assertions)]
    log_debug!("Key derived successfully, storing...");

    // Then store the key, allowing overwrite.
    config::set_key(&nickname, &derived_key, network, true, false)?;

    #[cfg(debug_assertions)]
    log_debug!(
        "Successfully set key from plaintext for {} on network {}",
        nickname,
        network.unwrap_or("auto")
    );

    Ok("1".to_string())
});
