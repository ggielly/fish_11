
use crate::{bnc, buffer_utils, config, dll_function_identifier};

// BNC helpers. These are called by the mIRC script to detect a bouncer and to
// normalize replayed scrollback before decryption.

// Input: <server_name>
// Returns: znc | psybnc | bnc | none
dll_function_identifier!(FiSH11_BncDetect, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let kind = bnc::detect_bouncer(input.trim());
    Ok(kind.as_str().to_string())
});

// Input: <replayed line>
// Returns: <nick>|<payload> or "none"
// <nick> is empty when the replay wrapper does not carry the real sender.
dll_function_identifier!(FiSH11_BncNormalize, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    let prefix = config::get_fish11_config()
        .map(|cfg| cfg.encryption_prefix)
        .unwrap_or_else(|_| "+FiSH".to_string());

    match bnc::normalize_playback(&input, &prefix) {
        Some(parsed) => Ok(format!("{}|{}", parsed.nick.unwrap_or_default(), parsed.payload)),
        None => Ok("none".to_string()),
    }
});

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use super::*;
    use std::ffi::c_char;
    use std::os::raw::c_int;
    use crate::platform_types::BOOL;
    use crate::dll_interface::MIRC_IDENTIFIER;

    fn call(
        f: unsafe extern "system" fn(
            crate::platform_types::HWND,
            crate::platform_types::HWND,
            *mut c_char,
            *mut c_char,
            BOOL,
            BOOL,
        ) -> c_int,
        input: &str,
        buffer_size: usize,
    ) -> (c_int, String) {
        let mut buffer = vec![0i8; buffer_size];
        if !input.is_empty() {
            let bytes = input.as_bytes();
            let copy_len = std::cmp::min(bytes.len(), buffer.len() - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    buffer.as_mut_ptr() as *mut u8,
                    copy_len,
                );
            }
        }

        let prev_size = crate::dll_interface::override_buffer_size_for_test(buffer_size);
        let result = unsafe {
            f(ptr::null_mut(), ptr::null_mut(), buffer.as_mut_ptr(), ptr::null_mut(), 0, 0)
        };
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        (result, c_str.to_string_lossy().to_string())
    }

    #[test]
    fn detect_returns_known_bouncer() {
        let (code, msg) = call(FiSH11_BncDetect, "znc.example.org", 256);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert_eq!(msg, "znc");
    }

    #[test]
    fn normalize_returns_nick_and_payload() {
        let (code, msg) =
            call(FiSH11_BncNormalize, "Thu Dec 27 20:52:38 :(TestB!ident@host) +OK abcdef", 1024);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert_eq!(msg, "TestB|+OK abcdef");
    }

    #[test]
    fn normalize_returns_none_for_plain_lines() {
        let (code, msg) = call(FiSH11_BncNormalize, "[12:34] <bob> hello", 256);
        assert_eq!(code, MIRC_IDENTIFIER);
        assert_eq!(msg, "none");
    }
}
