use std::ffi::c_char;
use std::os::raw::c_int;

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, config, dll_function_identifier};

// Checks if a manual channel key exists for a channel.
//
// Input format: <#channel>
//
// Returns: "1" if key exists, "0" if not exists, or error message

dll_function_identifier!(FiSH11_HasManualChannelKey, data, {
    let channel_name = unsafe { buffer_utils::parse_buffer_input(data)? };

    // Validate channel name format
    if !channel_name.starts_with('#') && !channel_name.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "Channel name must start with # or &".to_string(),
        });
    }

    // Check if manual key exists
    let result = config::get_manual_channel_key(&channel_name).is_ok();

    Ok(if result { "1" } else { "0" }.to_string())
});

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_IDENTIFIER;

    fn call_has_manual_channel_key(input: &str, buffer_size: usize) -> (c_int, String) {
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

        let result = FiSH11_HasManualChannelKey(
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
    fn test_has_manual_channel_key_exists() {
        // First set a key
        let key = [42u8; 32];
        let key_b64 = crate::utils::base64_encode(&key);
        let set_input = format!("#test {}", key_b64);

        // Call SetManualChannelKey first using the test helper
        let (set_code, _set_msg) =
            crate::dll_interface::fish11_setmanualchannelkey::call_set_manual_channel_key(
                &set_input, 256,
            );
        assert_eq!(set_code, crate::dll_interface::MIRC_IDENTIFIER);

        // Now test if it exists
        let (code, msg) = call_has_manual_channel_key("#test", 256);
        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);
        assert_eq!(msg.trim_end_matches(char::from(0)), "1");
    }

    #[test]
    fn test_has_manual_channel_key_not_exists() {
        let (code, msg) = call_has_manual_channel_key("#nonexistent", 256);
        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);
        assert_eq!(msg.trim_end_matches(char::from(0)), "0");
    }

    #[test]
    fn test_has_manual_channel_key_invalid_channel() {
        let (code, msg) = call_has_manual_channel_key("invalid", 256);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.to_lowercase().contains("channel name must start with"));
    }
}
