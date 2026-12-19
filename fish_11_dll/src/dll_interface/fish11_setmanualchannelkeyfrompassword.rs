use std::ffi::c_char;
use std::os::raw::c_int;

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::{DllError, DllResult};
use crate::{buffer_utils, config, dll_function_identifier, log_debug};

// Sets a manual channel key from a password or short key.
// This function expands keys of at least MIN_PASSWORD_LEN characters to 32
// bytes using a key derivation function (HKDF with SHA-256).
//
// SECURITY: HKDF is a fast KDF with a fixed salt, so it does not resist
// offline brute force of low-entropy passwords. Argon2id is not available in
// this crate (it lives in fish_11_core and is not re-exported); if it becomes
// available here, this local-only path should switch to it. A minimum length
// of 12 is enforced in the meantime.
//
// Input format: <#channel> <key>
//
// Returns: Success message or error

dll_function_identifier!(FiSH11_SetManualChannelKeyFromPassword, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();

    if parts.len() < 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "Usage: <#channel> <key_of_any_length>".to_string(),
        });
    }

    let channel_name = parts[0];
    let key_material = parts[1];

    // SECURITY: fast KDF -> require a minimum length. Never log the key.
    if key_material.len() < crate::utils::key_derivation::MIN_PASSWORD_LEN {
        return Err(DllError::InvalidInput {
            param: "key".to_string(),
            reason: format!(
                "key must be at least {} characters",
                crate::utils::key_derivation::MIN_PASSWORD_LEN
            ),
        });
    }

    // Validate channel name format
    if !channel_name.starts_with('#') && !channel_name.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "Channel name must start with # or &".to_string(),
        });
    }

    // Derive a 32-byte key from the input material using HKDF
    let derived_key = derive_key_from_password(key_material)?;

    // Set the manual channel key (this will encrypt it and store it in the config file)
    config::set_manual_channel_key(channel_name, &derived_key, true)?;

    #[cfg(debug_assertions)]
    log_debug!("Successfully set manual channel key for {} from password", channel_name);

    Ok(format!("Manual channel key set for {}", channel_name))
});

/// Derives a 32-byte cryptographic key from password/short key material using HKDF
fn derive_key_from_password(password: &str) -> DllResult<[u8; 32]> {
    crate::utils::key_derivation::derive_key_from_password(password)
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_COMMAND;

    fn call_set_manual_channel_key_from_password(
        input: &str,
        buffer_size: usize,
    ) -> (c_int, String) {
        let mut buffer = vec![0i8; buffer_size];

        // Copy the input into the data buffer (mIRC style: data is input/output)
        if !input.is_empty() {
            let bytes = input.as_bytes();
            let copy_len = std::cmp::min(bytes.len(), buffer.len());

            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    buffer.as_mut_ptr() as *mut u8,
                    copy_len,
                );
            }
        }

        // Override buffer size for this test to prevent heap corruption
        let prev_size = crate::dll_interface::override_buffer_size_for_test(buffer_size);

        let result = FiSH11_SetManualChannelKeyFromPassword(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );

        // Restore previous buffer size
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        (result, c_str.to_string_lossy().to_string())
    }

    #[test]
    fn test_set_manual_channel_key_from_password_valid() {
        let input = "#test mypassword12";
        let (code, msg) = call_set_manual_channel_key_from_password(&input, 256);

        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);
        assert!(msg.to_lowercase().contains("manual channel key set"));
    }

    #[test]
    fn test_set_manual_channel_key_from_password_rejects_short_key() {
        let input = "#test short";
        let (code, msg) = call_set_manual_channel_key_from_password(&input, 256);

        assert_eq!(code, MIRC_COMMAND);
        assert!(msg.to_lowercase().contains("at least"));
    }

    #[test]
    fn test_set_manual_channel_key_from_password_long() {
        let long_password = "This is a very long password that is definitely longer than 32 bytes";
        let input = format!("#test {}", long_password);
        let (code, msg) = call_set_manual_channel_key_from_password(&input, 256);

        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);
        assert!(msg.to_lowercase().contains("manual channel key set"));
    }

    #[test]
    fn test_set_manual_channel_key_from_password_invalid_channel() {
        let input = "invalid mypassword12";
        let (code, msg) = call_set_manual_channel_key_from_password(&input, 256);

        assert_eq!(code, MIRC_COMMAND);
        assert!(msg.to_lowercase().contains("channel name must start with"));
    }
}
