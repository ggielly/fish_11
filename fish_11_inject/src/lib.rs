/*
===============================================================================
  FiSH_11 Inject DLL - lib.rs
===============================================================================
  Main entry point for the FiSH_11 injection DLL for Windows (mIRC).

  Author: GuY
  License: GNU GPL-v3
  Date: 2025-2026

1. Windows calls DllMain() when the DLL is loaded
2. mIRC calls LoadDll() in dll_interface.rs
===============================================================================
*/
#![cfg(windows)]
// Some hooks and helpers are selected at runtime (OpenSSL vs Schannel, TLS vs
// plain sockets), so the compiler cannot see every use in a given build.
#![allow(dead_code)]
mod buffer_pool;
mod dll_interface;
mod engines;
mod error;
mod helpers_inject;
mod hook_socket;
mod hook_ssl;
pub mod lock_utils;
mod pointer_validation;
pub mod socket;
mod ssl_detection;
pub mod ssl_mapping;
mod zeroize_utils;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use buffer_pool::BufferPool;
use dashmap::DashMap;
use engines::InjectEngines;
use fish_11_core::globals::{MIRC_HALT, MIRC_IDENTIFIER};
use once_cell::sync::Lazy;
use socket::info::SocketInfo;
use windows::Win32::Foundation::HMODULE;

/// Global buffer pool for efficient memory management
pub static BUFFER_POOL: Lazy<Arc<BufferPool>> = Lazy::new(BufferPool::new);

/// Thread-safe socket tracking using DashMap for better concurrency
pub static ACTIVE_SOCKETS: Lazy<DashMap<u32, Arc<SocketInfo>>> = Lazy::new(DashMap::new);

pub(crate) static DISCARDED_SOCKETS: Lazy<Mutex<Vec<u32>>> = Lazy::new(|| Mutex::new(Vec::new()));
pub(crate) static ENGINES: Lazy<Mutex<Option<Arc<InjectEngines>>>> = Lazy::new(|| Mutex::new(None));
pub(crate) static DLL_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
pub(crate) static MAX_MIRC_RETURN_BYTES: Lazy<Mutex<usize>> = Lazy::new(|| Mutex::new(4096));
pub(crate) static ACTIVE_HOOK_CALLBACKS: AtomicUsize = AtomicUsize::new(0);
pub(crate) static HOOKS_STOPPING: AtomicBool = AtomicBool::new(true);
// Keep callback code mapped because a thread can be routed into a detour just before it is disabled.
pub(crate) static MODULE_REFERENCE_HELD: Mutex<bool> = Mutex::new(false);
pub(crate) static RETAINED_MODULE_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

pub(crate) struct HookCallbackGuard {
    stopping: bool,
}

impl HookCallbackGuard {
    pub(crate) fn enter() -> Self {
        ACTIVE_HOOK_CALLBACKS.fetch_add(1, Ordering::SeqCst);
        Self { stopping: HOOKS_STOPPING.load(Ordering::SeqCst) }
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping
    }
}

impl Drop for HookCallbackGuard {
    fn drop(&mut self) {
        ACTIVE_HOOK_CALLBACKS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Global flags
pub(crate) static LOADED: AtomicBool = AtomicBool::new(false);
static VERSION_SHOWN: AtomicBool = AtomicBool::new(false);

/// Opt-in flag for logging plaintext / decrypted IRC content.
///
/// Off by default: message content is sensitive (it may contain decrypted
/// private messages). Set the `FISH11_LOG_SENSITIVE` environment variable to
/// enable it for local debugging.
pub(crate) static LOG_SENSITIVE_CONTENT: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn sensitive_logging_enabled() -> bool {
    LOG_SENSITIVE_CONTENT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Log a message only when sensitive-content logging is explicitly enabled.
macro_rules! log_sensitive {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(debug_assertions)]
        {
            if $crate::sensitive_logging_enabled() {
                log::$level!($($arg)*);
            }
        }
        #[cfg(not(debug_assertions))]
        {
            let _ = format_args!($($arg)*);
        }
    };
}
pub(crate) use log_sensitive;

/// Version constants
pub const FISH_INJECT_VERSION: u32 = 11;

/*
===============================================================================
  DllMain - Windows DLL Entry Point
===============================================================================
  This is the main entry point for the FiSH_11 Inject DLL on Windows systems.

  - Called automatically by the OS when the DLL is loaded or unloaded.
  - Handles initialization (logging, state, hooks) on process attach.
  - Handles cleanup on process detach.
  - Stores the DLL module handle for later use.

  Parameters:
    h_module             - Handle to the DLL module instance.
    ul_reason_for_call   - Reason code for calling this function (attach/detach/etc).
    _                    - Reserved, unused pointer.

  Returns:
    TRUE (1) on success, always (no error handling here).

  Notes:
    - This is where the DLL lifecycle begins and ends.
    - Logging and hook setup/teardown are managed here.
    - See MSDN documentation for DllMain for more details.
===============================================================================
*/
/// Entry point for Windows DLL.
/// WE START HERE !
///
/// # Safety
/// This is called by the Windows loader with the module handle it chose.
/// It must not be called directly by other code.
#[no_mangle]
pub unsafe extern "system" fn DllMain(
    h_module: HMODULE,
    ul_reason_for_call: u32,
    _: *mut c_void,
) -> i32 {
    // Values from the Windows loader (winnt.h).
    const DLL_PROCESS_DETACH: u32 = 0;
    const DLL_PROCESS_ATTACH: u32 = 1;

    match ul_reason_for_call {
        DLL_PROCESS_ATTACH => {
            DLL_HANDLE.store(h_module.0, std::sync::atomic::Ordering::Release);
            1
        }
        DLL_PROCESS_DETACH => {
            DLL_HANDLE.store(null_mut(), std::sync::atomic::Ordering::Release);
            LOADED.store(false, std::sync::atomic::Ordering::Release);
            1
        }
        _ => 1,
    }
}
