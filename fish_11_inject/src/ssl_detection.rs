use std::ffi::CString;

use log::{debug, error};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{GetModuleFileNameA, GetProcAddress};
use windows::core::PCSTR;

use crate::pointer_validation::unsafe_transmute_validated;

#[derive(Debug, Clone)]
pub struct OpenSslInfo {
    pub dll_name: String,
    pub version: String,
}

/// List of possible OpenSSL DLL names to check
const OPENSSL_DLL_NAMES: &[&str] = &[
    // OpenSSL 3.x
    "libssl-3.dll",
    "libssl-3-x64.dll",
    "ssleay32.dll",
    "libssl-1_1.dll",
    "libssl-1_1-x64.dll",
    "libeay32.dll",
    "ssleay32.dll",
    "ssl.dll",
    "openssl.dll",
    "libssl.dll",
    "openssl32.dll",
    "openssl64.dll",
];

/// Get OpenSSL version string from loaded module
///
/// # Safety
/// `module` must be a valid handle to a loaded OpenSSL module.
unsafe fn get_openssl_version(module: HMODULE) -> Option<String> {
    // Try different version function names
    let version_functions = [
        "OpenSSL_version",      // OpenSSL 1.1.0+
        "SSLeay_version",       // OpenSSL 1.0.x
        "OPENSSL_VERSION_TEXT", // Fallback
    ];

    for func_name in &version_functions {
        let func_name_cstr = CString::new(*func_name).ok()?;
        let version_fn =
            GetProcAddress(module, PCSTR::from_raw(func_name_cstr.as_ptr() as *const u8));

        if let Some(version_fn) = version_fn {
            if func_name == &"OPENSSL_VERSION_TEXT" {
                // This is a string constant, not a function. GetProcAddress
                // may resolve data exports too.
                let version_ptr = version_fn as usize as *const i8;

                if !version_ptr.is_null() {
                    let version_cstr = std::ffi::CStr::from_ptr(version_ptr);
                    if let Ok(version_str) = version_cstr.to_str() {
                        return Some(version_str.to_string());
                    }
                }
            } else {
                // This is a function
                type VersionFn = unsafe extern "C" fn(i32) -> *const i8;

                // Validate and transmute safely
                if let Ok(version_fn_validated) =
                    unsafe_transmute_validated::<VersionFn>(Some(version_fn), Some(module))
                {
                    let version_ptr = version_fn_validated(0); // OPENSSL_VERSION

                    if !version_ptr.is_null() {
                        let version_cstr = std::ffi::CStr::from_ptr(version_ptr);
                        if let Ok(version_str) = version_cstr.to_str() {
                            return Some(version_str.to_string());
                        }
                    }
                } else {
                    error!("Failed to validate OpenSSL version function pointer");
                }
            }
        }
    }

    None
}

/// Find SSL functions in the given module
///
/// # Safety
/// `module` must be a valid handle to a loaded SSL module.
unsafe fn find_ssl_functions(module: HMODULE) -> Option<(*const u8, *const u8)> {
    let ssl_read_name = CString::new("SSL_read").expect("static string has no NUL");
    let ssl_write_name = CString::new("SSL_write").expect("static string has no NUL");

    let ssl_read = GetProcAddress(module, PCSTR::from_raw(ssl_read_name.as_ptr() as *const u8));
    let ssl_write = GetProcAddress(module, PCSTR::from_raw(ssl_write_name.as_ptr() as *const u8));

    let (Some(ssl_read), Some(ssl_write)) = (ssl_read, ssl_write) else {
        #[cfg(debug_assertions)]
        debug!("SSL functions not found in module {:?}", module);

        return None;
    };

    // These are not called through these pointers: actual calls go through
    // the generic_detour trampoline installed elsewhere.
    let read_ptr = ssl_read as usize as *const u8;
    let write_ptr = ssl_write as usize as *const u8;

    Some((read_ptr, write_ptr))
}

/// Get module file name
unsafe fn get_module_filename(module: HMODULE) -> Option<String> {
    let mut filename = vec![0u8; 260]; // MAX_PATH
    // GetModuleFileNameExA signature in windows crate typically takes &mut [u8]
    // returns u32 length
    let len = GetModuleFileNameA(Some(module), &mut filename);

    if len > 0 {
        filename.truncate(len as usize);

        // GetModuleFileNameA returns bytes in the ANSI code page, not UTF-8.
        let name = String::from_utf8_lossy(&filename);

        // Extract just the filename
        if let Some(filename_only) = name.rsplit('\\').next() {
            return Some(filename_only.to_string());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openssl_info_struct() {
        // Just verify that our OpenSslInfo struct has the expected fields
        let info = OpenSslInfo {
            dll_name: "test.dll".to_string(),
            version: "1.0.0".to_string(),
        };

        assert_eq!(info.dll_name, "test.dll");
        assert_eq!(info.version, "1.0.0");
    }

    #[test]
    fn test_openssl_dll_names_array() {
        assert!(!OPENSSL_DLL_NAMES.is_empty());
        assert!(OPENSSL_DLL_NAMES.contains(&"libssl-3.dll"));
    }
}
