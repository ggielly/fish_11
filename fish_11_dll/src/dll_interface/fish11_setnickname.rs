use std::ffi::c_char;
use std::os::raw::c_int;

use crate::config::{get_fish11_config, update_fish11_config};
use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier};

dll_function_identifier!(FiSH11_SetNickname, data, {
    // Parse input: <nickname>
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let nickname = input.trim();

    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }

    // Store the nickname in the FiSH11 configuration so channel key
    // initialization knows who the coordinator is.
    let mut config = get_fish11_config()?;
    config.nickname = nickname.to_string();
    update_fish11_config(config)?;

    Ok(format!("Nickname set to: {}", nickname))
});
