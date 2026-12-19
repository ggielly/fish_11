//! `FiSH11_FileGetKey` - return the raw key for a nick/channel as base64.
//!
//! # Trust model / security boundary
//!
//! This export hands the raw encryption key to whichever mIRC script calls it.
//! mIRC scripts already run with the user's privileges and can read the config
//! file directly, so this function does not cross a security boundary on its
//! own - but it does make key material trivially available to any loaded
//! script. Treat every script you load as trusted, and never route untrusted
//! input (e.g. text received from IRC) into this function.
//!
//! No configuration flag currently gates key export, so the behaviour is kept
//! unchanged for backward compatibility with existing scripts. If such a flag
//! is added to `Fish11Section`, the check belongs here before the key is read.

use crate::unified_error::DllError;
use crate::utils::{base64_encode, normalize_nick};
use crate::{buffer_utils, config, dll_function_identifier, log_debug};

dll_function_identifier!(FiSH11_FileGetKey, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    let input_trimmed = input.trim();

    // Normalize target to strip STATUSMSG prefixes (@#chan, +#chan, etc.)
    let normalized_input = crate::utils::normalize_target(input_trimmed);

    // Then lowercase for case-insensitive lookup
    let target = normalize_nick(normalized_input);

    if target.is_empty() {
        return Err(DllError::MissingParameter("target".to_string()));
    }

    #[cfg(debug_assertions)]
    log_debug!(
        "Retrieving key for nickname/channel: {} (original input: {})",
        target,
        input_trimmed
    );

    // Check if this is a channel (starts with # or &)
    if target.starts_with('#') || target.starts_with('&') {
        // For channels, use the channel key retrieval function
        let key = config::get_channel_key_with_fallback(&target)?;

        #[cfg(debug_assertions)]
        log_debug!("Channel key found, encoding as base64");

        let base64_key = base64_encode(&key);
        Ok(base64_key)
    } else {
        // For users, resolve through the nick -> network mapping instead of
        // forcing the "default" network.
        let key = config::get_key(&target, None)?;

        #[cfg(debug_assertions)]
        log_debug!("User key found, encoding as base64");

        let base64_key = base64_encode(&key);
        Ok(base64_key)
    }
});

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::os::raw::c_int;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_IDENTIFIER;

    fn call_getkey(input: &str, buffer_size: usize) -> (c_int, String) {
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

        let result = FiSH11_FileGetKey(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            ptr::null_mut(),
            0,
            0,
        );

        // Restore previous buffer size
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        (result, c_str.to_string_lossy().to_string())
    }

    #[test]
    fn test_getkey_normal() {
        use base64::Engine as _;
        use base64::engine::general_purpose;
        // Create a test key for "alice"
        let test_key = [1u8; 32];
        config::set_key_default("alice", &test_key, true).unwrap();

        let (code, msg) = call_getkey("alice", 256);

        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);

        // Structured check: message should be a base64 encoded key
        assert!(msg.len() > 0);

        // Should be valid base64
        assert!(general_purpose::STANDARD.decode(&msg).is_ok());
    }

    #[test]
    fn test_getkey_nickname_empty() {
        let (code, msg) = call_getkey("   ", 256);

        assert_eq!(code, MIRC_IDENTIFIER);

        // Structured check: message should mention empty input or missing parameter
        assert!(msg.to_lowercase().contains("empty") || msg.to_lowercase().contains("missing"));
    }

    #[test]
    fn test_getkey_key_not_found() {
        let (code, msg) = call_getkey("unknown_nick", 256);

        assert_eq!(code, MIRC_IDENTIFIER);

        // Structured check: message should mention no encryption key
        assert!(msg.to_lowercase().contains("no encryption key"));
    }

    #[test]
    fn test_getkey_buffer_too_small() {
        // Create a test key for a short-name user
        let test_key = [1u8; 32];
        config::set_key_default("alice", &test_key, true).unwrap();

        let (code, msg) = call_getkey("alice", 8);

        // Should still return MIRC_IDENTIFIER, but message will be truncated
        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);

        // Structured check: message is truncated
        assert!(msg.len() < 20);
    }

    #[test]
    fn test_getkey_malformed_input() {
        // Test with a buffer containing null byte in the middle
        let mut buffer = vec![0i8; 256];

        // Write "a\0b" to the buffer
        buffer[0] = b'a' as i8;
        buffer[1] = 0;
        buffer[2] = b'b' as i8;

        // Override buffer size for this test to prevent heap corruption
        let prev_size = crate::dll_interface::override_buffer_size_for_test(buffer.len());

        let result = FiSH11_FileGetKey(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            ptr::null_mut(),
            0,
            0,
        );

        // Restore previous buffer size
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };

        assert_eq!(result, MIRC_IDENTIFIER);

        // The function will read "a" and try to get the key for "a"
        // It should return an error message (key not found or similar)
        assert!(c_str.to_string_lossy().len() > 0);
    }
}
