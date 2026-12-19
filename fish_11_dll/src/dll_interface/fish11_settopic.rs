//! DLL interface for setting plaintext topics
//!
//! This module provides the DLL interface for setting plaintext topics in the configuration.
//! It allows users to save topics in plaintext format via the mIRC script.
//!
//! All exports use the standard 6-argument mIRC DLL ABI through
//! [`dll_function_identifier!`](crate::dll_function_identifier): mIRC passes the
//! script-supplied input in `parms` and the output buffer in `data`.

use std::ffi::c_char;

use crate::unified_error::{DllError, DllResult};
use crate::{buffer_utils, config, dll_function_identifier};

/// Set a plaintext topic for a channel.
///
/// Expected input format: `"<channel> <topic>"`
/// Example: `"#mychannel This is my channel topic"`
fn set_topic_impl(data: *mut c_char) -> DllResult<String> {
    // Parse the input from the buffer
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    // Split the input into channel and topic parts
    let parts: Vec<&str> = input.splitn(2, ' ').collect();

    if parts.len() != 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "expected format: <channel> <topic>".to_string(),
        });
    }

    let channel = parts[0].trim();
    let topic = parts[1].trim();

    // Validate channel name format (should start with # or &)
    if !channel.starts_with('#') && !channel.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "channel name must start with # or &".to_string(),
        });
    }

    // Set the topic in the configuration
    config::with_config_mut(|config| config::topics::set_topic(config, channel, topic))
        .map_err(DllError::from)?;

    Ok(format!("Plaintext topic set for channel: {}", channel))
}

/// Get a plaintext topic for a channel.
///
/// Expected input format: `"<channel>"`
fn get_topic_impl(data: *mut c_char) -> DllResult<String> {
    // Parse the input from the buffer
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    // Validate the input (should be a channel name)
    let channel = input.trim();

    // Validate channel name format (should start with # or &)
    if !channel.starts_with('#') && !channel.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "channel name must start with # or &".to_string(),
        });
    }

    // Get the topic from the configuration
    let topic_option = config::with_config(|config| config::topics::get_topic(config, channel))
        .map_err(DllError::from)?;

    match topic_option {
        Some(topic) => Ok(topic),
        None => Ok("No topic found for this channel".to_string()),
    }
}

/// Remove a plaintext topic for a channel.
///
/// Expected input format: `"<channel>"`
fn remove_topic_impl(data: *mut c_char) -> DllResult<String> {
    // Parse the input from the buffer
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    // Validate the input (should be a channel name)
    let channel = input.trim();

    // Validate channel name format (should start with # or &)
    if !channel.starts_with('#') && !channel.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "channel name must start with # or &".to_string(),
        });
    }

    // Remove the topic from the configuration
    let removed = config::with_config_mut(|config| config::topics::remove_topic(config, channel))
        .map_err(DllError::from)?;

    if removed {
        Ok(format!("Topic removed for channel: {}", channel))
    } else {
        Ok(format!("No topic was found for channel: {}", channel))
    }
}

dll_function_identifier!(FiSH11_SetTopic, data, { set_topic_impl(data) });

dll_function_identifier!(FiSH11_GetTopic, data, { get_topic_impl(data) });

dll_function_identifier!(FiSH11_RemoveTopic, data, { remove_topic_impl(data) });

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_IDENTIFIER;
    use crate::platform_types::{BOOL, HWND};

    type TopicFn =
        extern "system" fn(HWND, HWND, *mut c_char, *mut c_char, BOOL, BOOL) -> std::os::raw::c_int;

    /// Calls an mIRC export the way mIRC does: input in `parms`, output in `data`.
    fn call_topic_fn(f: TopicFn, input: &str, buffer_size: usize) -> (i32, String) {
        let parms = CString::new(input).unwrap();
        let mut out = vec![0i8; buffer_size];

        // Pin the DLL's notion of the buffer size to the real allocation.
        let prev = crate::dll_interface::override_buffer_size_for_test(buffer_size);

        let code = f(
            ptr::null_mut(),
            ptr::null_mut(),
            out.as_mut_ptr(),
            parms.as_ptr() as *mut c_char,
            0,
            0,
        );

        crate::dll_interface::restore_buffer_size_for_test(prev);

        let msg = unsafe { CStr::from_ptr(out.as_ptr()) }.to_string_lossy().into_owned();
        (code, msg)
    }

    #[test]
    fn test_topic_roundtrip_via_exports() {
        let channel = "#ffi_roundtrip";
        let topic = "Hello roundtrip world!";

        let (code, msg) = call_topic_fn(FiSH11_SetTopic, &format!("{} {}", channel, topic), 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "set failed: {}", msg);

        let (code, msg) = call_topic_fn(FiSH11_GetTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "get failed: {}", msg);
        assert_eq!(msg, topic);

        let (code, msg) = call_topic_fn(FiSH11_RemoveTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "remove failed: {}", msg);

        let (code, msg) = call_topic_fn(FiSH11_GetTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.contains("No topic"));
    }

    #[test]
    fn test_topic_exports_handle_null_input() {
        let mut out = vec![0i8; 64];
        let prev = crate::dll_interface::override_buffer_size_for_test(out.len());

        let code = FiSH11_GetTopic(
            ptr::null_mut(),
            ptr::null_mut(),
            out.as_mut_ptr(),
            ptr::null_mut(),
            0,
            0,
        );

        crate::dll_interface::restore_buffer_size_for_test(prev);

        // Empty input is reported as an error response, never a crash.
        assert_eq!(code, crate::dll_interface::MIRC_IDENTIFIER);
    }

    #[test]
    fn test_topic_export_truncates_to_small_buffer() {
        let channel = "#ffi_smallbuf";
        call_topic_fn(FiSH11_SetTopic, &format!("{} {}", channel, "x".repeat(100)), 1024);

        let (code, msg) = call_topic_fn(FiSH11_GetTopic, channel, 8);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.len() < 20, "expected truncated topic, got {:?}", msg);

        call_topic_fn(FiSH11_RemoveTopic, channel, 1024);
    }

    #[test]
    fn test_topic_roundtrip_set_get_remove() {
        let channel = "#roundtrip_test";
        let topic = "Hello roundtrip world!";

        config::with_config_mut(|config| config::topics::set_topic(config, channel, topic))
            .unwrap();

        let result =
            config::with_config(|config| config::topics::get_topic(config, channel)).unwrap();
        assert_eq!(result, Some(topic.to_string()));

        let removed =
            config::with_config_mut(|config| config::topics::remove_topic(config, channel))
                .unwrap();
        assert!(removed);

        let result =
            config::with_config(|config| config::topics::get_topic(config, channel)).unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_get_topic_nonexistent_returns_none() {
        let result =
            config::with_config(|config| config::topics::get_topic(config, "#nonexistent_channel"))
                .unwrap();
        assert_eq!(result, None);
    }

    #[test]
    fn test_remove_topic_nonexistent_returns_false() {
        let removed = config::with_config_mut(|config| {
            config::topics::remove_topic(config, "#nonexistent_channel")
        })
        .unwrap();
        assert!(!removed);
    }
}
