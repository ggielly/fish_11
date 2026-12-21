use std::path::PathBuf;

use crate::legacy::fish10_config;
use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier};

// Migrates the keys of an old FiSH 10 blow.ini into the FiSH 11 legacy store.
//
// Input: <source_blow.ini>|<destination_blowfish.ini>
// The destination is optional (blowfish.ini in the mIRC directory by default).
// The '|' separator is used because Windows paths may contain spaces.
dll_function_identifier!(FiSH10_MigrateConfig, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    let (source, destination) = match input.split_once('|') {
        Some((src, dst)) => (src.trim().to_string(), dst.trim().to_string()),
        None => (input.trim().to_string(), String::new()),
    };

    if source.is_empty() {
        return Err(DllError::MissingParameter("source".to_string()));
    }

    let source_path = PathBuf::from(&source);
    if !source_path.is_file() {
        return Err(DllError::InvalidInput {
            param: "source".to_string(),
            reason: format!("file not found: {}", source),
        });
    }

    let destination_path = if destination.is_empty() {
        fish10_config::default_blowfish_ini_path()?
    } else {
        PathBuf::from(&destination)
    };

    let count = fish10_config::migrate_keys_from_ini(&source_path, &destination_path)?;

    Ok(format!("Migrated {} legacy key(s) to {}", count, destination_path.display()))
});

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_IDENTIFIER;
    use std::os::raw::c_int;

    fn call(input: &str, buffer_size: usize) -> (c_int, String) {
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
        let result = FiSH10_MigrateConfig(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            ptr::null_mut(),
            0,
            0,
        );
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        (result, c_str.to_string_lossy().to_string())
    }

    #[test]
    fn migrates_keys_and_skips_settings() {
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("blow.ini");
        let destination = dir.path().join("blowfish.ini");

        std::fs::write(
            &source,
            "[FiSH]\nmark_encrypted= 12$chr(183)\nno_legacy=1\n\
             alice=0011223344556677\n[#secret]\nkey=0102030405060708\n",
        )
        .unwrap();

        let input = format!("{}|{}", source.display(), destination.display());
        let (code, msg) = call(&input, 2048);

        assert_eq!(code, MIRC_IDENTIFIER, "{}", msg);
        assert!(msg.contains("Migrated 2 legacy key(s)"), "{}", msg);

        let written = std::fs::read_to_string(&destination).unwrap();
        assert!(written.contains("alice=0011223344556677"), "{}", written);
        assert!(written.contains("0102030405060708"), "{}", written);
        assert!(!written.contains("mark_encrypted"), "{}", written);
        assert!(!written.contains("no_legacy"), "{}", written);
    }

    #[test]
    fn rejects_missing_source() {
        let dir = tempfile::tempdir().expect("temp dir");
        let destination = dir.path().join("blowfish.ini");
        let input =
            format!("{}|{}", dir.path().join("missing.ini").display(), destination.display());

        let (code, msg) = call(&input, 512);

        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.to_lowercase().contains("file not found"), "{}", msg);
    }
}
