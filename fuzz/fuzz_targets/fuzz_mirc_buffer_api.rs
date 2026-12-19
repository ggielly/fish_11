#![no_main]

//! Fuzzes the exported mIRC buffer API: mIRC hands DLL functions mutable,
//! NUL-terminated buffers and the DLL parses/writes them in place.
//!
//! We drive two exported functions with the same buffer:
//! - FiSH11_MasterKeyIsUnlocked: cheap status path that only writes the buffer
//! - FiSH10_DH1080_GenerateKeyPair: parses arbitrary input, does DH1080 crypto
//!   and stores the private key in the in-memory legacy config
//!
//! No new dependency is needed: libc and fish_11 are already in this crate.

use std::os::raw::c_char;
use std::ptr;

use fish_11::dll_interface::{FiSH10_DH1080_GenerateKeyPair, FiSH11_MasterKeyIsUnlocked};
use libfuzzer_sys::fuzz_target;

const BUFFER_SIZE: usize = 4096;

fuzz_target!(|data: &[u8]| {
    // mIRC buffers are NUL-terminated C strings: truncate and terminate.
    let mut bytes = data.to_vec();
    if bytes.len() >= BUFFER_SIZE {
        bytes.truncate(BUFFER_SIZE - 1);
    }
    bytes.push(0);

    let buffer = unsafe { libc::malloc(BUFFER_SIZE) as *mut c_char };
    if buffer.is_null() {
        return;
    }

    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buffer, bytes.len());

        let mut show: i32 = 0;
        let mut nopause: i32 = 0;

        // Both functions take (m_wnd, a_wnd, data, parms, show, nopause).
        // `parms` is null: the DLL falls back to the `data` buffer.
        let _ = FiSH11_MasterKeyIsUnlocked(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer,
            ptr::null_mut(),
            &mut show,
            &mut nopause,
        );
        let _ = FiSH10_DH1080_GenerateKeyPair(
            ptr::null_mut(),
            ptr::null_mut(),
            buffer,
            ptr::null_mut(),
            &mut show,
            &mut nopause,
        );

        libc::free(buffer as *mut libc::c_void);
    }
});
