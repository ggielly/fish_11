//! DLL interface for setting legacy plaintext topics
//!
//! This module provides the DLL interface for setting plaintext topics in the legacy fish10
//! configuration. It allows users to save topics in plaintext format via the mIRC script.
//!
//! All exports use the standard 6-argument mIRC DLL ABI through
//! [`dll_function_identifier!`](crate::dll_function_identifier): mIRC passes the
//! script-supplied input in `parms` and the output buffer in `data`.

use std::ffi::c_char;

use crate::unified_error::{DllError, DllResult};
use crate::{buffer_utils, dll_function_identifier, legacy};

/// Set a plaintext topic for a channel in the legacy fish10 section.
///
/// Expected input format: `"<channel> <topic>"`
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

    // Set the topic in the legacy configuration
    legacy::set_legacy_topic(channel, topic)?;

    Ok(format!("Legacy plaintext topic set for channel: {}", channel))
}

/// Get a plaintext topic for a channel from the legacy fish10 section.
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

    // Get the topic from the legacy configuration
    let topic_option = legacy::get_legacy_topic(channel)?;

    match topic_option {
        Some(topic) => Ok(topic),
        None => Ok("No legacy topic found for this channel".to_string()),
    }
}

/// Remove a plaintext topic for a channel from the legacy fish10 section.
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

    // Remove the topic from the legacy configuration
    let removed = legacy::remove_legacy_topic(channel)?;

    if removed {
        Ok(format!("Legacy topic removed for channel: {}", channel))
    } else {
        Ok(format!("No legacy topic was found for channel: {}", channel))
    }
}

dll_function_identifier!(FiSH10_SetTopic, data, { set_topic_impl(data) });

dll_function_identifier!(FiSH10_GetTopic, data, { get_topic_impl(data) });

dll_function_identifier!(FiSH10_RemoveTopic, data, { remove_topic_impl(data) });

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
    fn test_legacy_topic_roundtrip_via_exports() {
        let channel = "#legacy_ffi_roundtrip";
        let topic = "legacy roundtrip topic";

        let (code, msg) = call_topic_fn(FiSH10_SetTopic, &format!("{} {}", channel, topic), 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "set failed: {}", msg);

        let (code, msg) = call_topic_fn(FiSH10_GetTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "get failed: {}", msg);
        assert_eq!(msg, topic);

        let (code, msg) = call_topic_fn(FiSH10_RemoveTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER, "remove failed: {}", msg);

        let (code, msg) = call_topic_fn(FiSH10_GetTopic, channel, 1024);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.contains("No legacy topic"));
    }

    #[test]
    fn test_legacy_topic_export_uses_runtime_buffer_size() {
        let channel = "#legacy_smallbuf";
        call_topic_fn(FiSH10_SetTopic, &format!("{} {}", channel, "y".repeat(100)), 1024);

        let (code, msg) = call_topic_fn(FiSH10_GetTopic, channel, 8);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.len() < 20, "expected truncated topic, got {:?}", msg);

        call_topic_fn(FiSH10_RemoveTopic, channel, 1024);
    }
}
