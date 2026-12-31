use std::ffi::{CString, c_int};
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(debug_assertions)]
use log::{debug, info};
use log::{error, trace, warn};
use once_cell::sync::Lazy;
use retour::{Function, GenericDetour};
use windows::Win32::Foundation::FARPROC;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::core::PCSTR;

use crate::error::{HookError, HookResult};
use crate::hook_socket::get_or_create_socket;
use crate::lock_utils::{InFlightGuard, try_lock_timeout, wait_for_in_flight};
use crate::pointer_validation::validate_function_pointer;
use crate::socket::state::SocketState;
use crate::ssl_mapping::SslSocketMapping;
use crate::zeroize_utils::zeroize_vec;

/// Number of threads currently executing inside an SSL detour.
/// Unload waits (bounded) for this to drain before dropping a detour.
static SSL_HOOKS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

// OpenSSL opaque types.
// Kept uppercase to match the OpenSSL C type name.
#[allow(clippy::upper_case_acronyms)]
#[repr(C)]
pub struct SSL {
    _private: [u8; 0],
}

pub type SslReadFn = unsafe extern "C" fn(*mut SSL, *mut u8, c_int) -> c_int;
pub type SslWriteFn = unsafe extern "C" fn(*mut SSL, *const u8, c_int) -> c_int;
pub type SslGetFdFn = unsafe extern "C" fn(*mut SSL) -> c_int;
pub type SslSetFdFn = unsafe extern "C" fn(*mut SSL, c_int) -> c_int;
pub type SslFreeFn = unsafe extern "C" fn(*mut SSL);
pub type SslIsInitFinishedProc = unsafe extern "C" fn(*mut SSL) -> i32;

pub static SSL_READ_HOOK: Lazy<StdMutex<Option<GenericDetour<SslReadFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_WRITE_HOOK: Lazy<StdMutex<Option<GenericDetour<SslWriteFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_SET_FD_HOOK: Lazy<StdMutex<Option<GenericDetour<SslSetFdFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_FREE_HOOK: Lazy<StdMutex<Option<GenericDetour<SslFreeFn>>>> =
    Lazy::new(|| StdMutex::new(None));

static SSL_IS_INIT_FINISHED: Lazy<StdMutex<Option<SslIsInitFinishedProc>>> =
    Lazy::new(|| StdMutex::new(None));
static SSL_GET_FD: Lazy<StdMutex<Option<SslGetFdFn>>> = Lazy::new(|| StdMutex::new(None));
static SSL_HOOKS_INSTALLED: Lazy<StdMutex<bool>> = Lazy::new(|| StdMutex::new(false));

#[inline]
unsafe fn ssl_read_detour_original(hook: &GenericDetour<SslReadFn>) -> SslReadFn {
    std::mem::transmute(hook.trampoline())
}
#[inline]
unsafe fn ssl_write_detour_original(hook: &GenericDetour<SslWriteFn>) -> SslWriteFn {
    std::mem::transmute(hook.trampoline())
}
#[inline]
unsafe fn ssl_set_fd_detour_original(hook: &GenericDetour<SslSetFdFn>) -> SslSetFdFn {
    std::mem::transmute(hook.trampoline())
}
#[inline]
unsafe fn ssl_free_detour_original(hook: &GenericDetour<SslFreeFn>) -> SslFreeFn {
    std::mem::transmute(hook.trampoline())
}

unsafe fn ssl_read_trampoline() -> HookResult<SslReadFn> {
    let guard = try_lock_timeout(&SSL_READ_HOOK, crate::lock_utils::DEFAULT_LOCK_TIMEOUT)
        .map_err(|e| HookError::Message(format!("SSL_read hook lock unavailable: {e}")))?;
    guard
        .as_ref()
        .map(|h| ssl_read_detour_original(h))
        .ok_or(HookError::Missing("Original SSL_read() function is not available"))
}

unsafe fn ssl_write_trampoline() -> HookResult<SslWriteFn> {
    let guard = try_lock_timeout(&SSL_WRITE_HOOK, crate::lock_utils::DEFAULT_LOCK_TIMEOUT)
        .map_err(|e| HookError::Message(format!("SSL_write hook lock unavailable: {e}")))?;
    guard
        .as_ref()
        .map(|h| ssl_write_detour_original(h))
        .ok_or(HookError::Missing("Original SSL_write() function is not available"))
}

unsafe fn ssl_set_fd_trampoline() -> HookResult<SslSetFdFn> {
    let guard = try_lock_timeout(&SSL_SET_FD_HOOK, crate::lock_utils::DEFAULT_LOCK_TIMEOUT)
        .map_err(|e| HookError::Message(format!("SSL_set_fd hook lock unavailable: {e}")))?;
    guard
        .as_ref()
        .map(|h| ssl_set_fd_detour_original(h))
        .ok_or(HookError::Missing("Original SSL_set_fd() function is not available"))
}

unsafe fn ssl_free_trampoline() -> HookResult<SslFreeFn> {
    let guard = try_lock_timeout(&SSL_FREE_HOOK, crate::lock_utils::DEFAULT_LOCK_TIMEOUT)
        .map_err(|e| HookError::Message(format!("SSL_free hook lock unavailable: {e}")))?;
    guard
        .as_ref()
        .map(|h| ssl_free_detour_original(h))
        .ok_or(HookError::Missing("Original SSL_free() function is not available"))
}

unsafe extern "C" fn hooked_ssl_set_fd(ssl: *mut SSL, fd: c_int) -> c_int {
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    trace!("SSL_set_fd() called with ssl: {:p}, fd: {}", ssl, fd);

    let original_fn = match ssl_set_fd_trampoline() {
        Ok(f) => f,
        Err(e) => {
            error!("hooked_ssl_set_fd: {}", e);
            return -1;
        }
    };

    let result = original_fn(ssl, fd);
    if result > 0 && !ssl.is_null() && fd >= 0 {
        SslSocketMapping::associate(ssl, fd as u32);
        let socket_info = get_or_create_socket(fd as u32);
        socket_info.set_ssl(true);
        #[cfg(debug_assertions)]
        trace!("Socket {} marked as using SSL", fd);
    }
    result
}

unsafe extern "C" fn hooked_ssl_free(ssl: *mut SSL) {
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    if ssl.is_null() {
        error!("hooked_ssl_free: ssl pointer is NULL");
        return;
    }

    // Drop the association before OpenSSL releases the SSL object so a reused
    // pointer can never match a stale socket mapping.
    SslSocketMapping::remove_ssl(ssl);

    let original_fn = match ssl_free_trampoline() {
        Ok(f) => f,
        Err(e) => {
            error!("hooked_ssl_free: {}", e);
            return;
        }
    };
    original_fn(ssl);
}

pub fn find_ssl_function(function_name: &str) -> FARPROC {
    let ssl_lib_names = [
        "libssl-3.dll\0",
        "libssl-1_1.dll\0",
        "libssl-1_1-x64.dll\0",
        "ssleay32.dll\0",
        "libssl.dll\0",
        "crypt32.dll\0",
        "schannel.dll\0",
    ];

    let function_variants = [
        function_name.to_string(),
        format!("{}@4", function_name),
        format!("{}@8", function_name),
        format!("{}@12", function_name),
        format!("_{}@4", function_name),
        format!("_{}@8", function_name),
        format!("_{}@12", function_name),
        format!("_{}", function_name),
    ];
    let func_name_cstr = |name: &str| -> CString {
        CString::new(name).unwrap_or_else(|_| {
            CString::new("invalid").expect("Failed to create fallback function name")
        })
    };

    for lib_name in &ssl_lib_names {
        unsafe {
            if let Ok(handle) = GetModuleHandleA(PCSTR::from_raw(lib_name.as_ptr())) {
                if !handle.is_invalid() {
                    for variant in &function_variants {
                        let name_c = func_name_cstr(variant);
                        let func_ptr =
                            GetProcAddress(handle, PCSTR::from_raw(name_c.as_ptr() as *const u8));
                        if func_ptr.is_some() {
                            if let Err(e) = validate_function_pointer(func_ptr, Some(handle)) {
                                warn!("validation failed for found ssl function: {}", e);
                                continue;
                            }
                            #[cfg(debug_assertions)]
                            info!(
                                "Found {} ({}) in {}",
                                function_name,
                                variant,
                                String::from_utf8_lossy(lib_name.trim_end_matches('\0').as_bytes())
                            );
                            return func_ptr;
                        }
                    }
                }
            }
        }
    }

    // Deliberately no LoadLibraryA(): loading a bare DLL name from the default
    // search path is a DLL-hijacking vector. Only modules already loaded in the
    // process are hooked. If OpenSSL is not loaded yet, the SSL hooks are
    // simply not installed (TLS traffic then passes through unprocessed).
    warn!("Could not find function {} in any loaded SSL library", function_name);
    None
}

unsafe fn update_ssl_handshake_state(ssl: *mut SSL, socket_id: u32) {
    let ssl_init_fn =
        match try_lock_timeout(&SSL_IS_INIT_FINISHED, crate::lock_utils::DEFAULT_LOCK_TIMEOUT) {
            Ok(guard) => *guard,
            Err(e) => {
                warn!("Failed to acquire SSL_IS_INIT_FINISHED lock: {}", e);
                None
            }
        };
    if let Some(ssl_init_fn) = ssl_init_fn {
        if ssl_init_fn(ssl) != 0 {
            let socket_info = get_or_create_socket(socket_id);
            if socket_info.get_state() == SocketState::TlsHandshake {
                #[cfg(debug_assertions)]
                debug!(
                    "[HANDSHAKE] Socket {}: state changing TlsHandshake -> Connected",
                    socket_id
                );
                socket_info.set_state(SocketState::Connected);
            }
        }
    }
}

pub unsafe extern "C" fn hooked_ssl_read(ssl: *mut SSL, buf: *mut u8, num: c_int) -> c_int {
    // Must be the first thing in the hook: unload waits on this counter.
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    if ssl.is_null() {
        error!("hooked_ssl_read: ssl pointer is NULL");
        return -1;
    }
    if buf.is_null() {
        error!("hooked_ssl_read: buf pointer is NULL");
        return -1;
    }
    if num <= 0 {
        return match ssl_read_trampoline() {
            Ok(original_fn) => original_fn(ssl, buf, num),
            Err(e) => {
                error!("hooked_ssl_read: {}", e);
                -1
            }
        };
    }

    trace!("[h00k] hooked_ssl_read() called: ssl={:p}, buf={:p}, num={}", ssl, buf, num);

    let original_fn = match ssl_read_trampoline() {
        Ok(f) => f,
        Err(e) => {
            error!("hooked_ssl_read: {}", e);
            return -1;
        }
    };

    let socket_id = match SslSocketMapping::get_socket(ssl) {
        Some(id) => id,
        None => {
            error!("SSL_read called on unknown SSL context {:p}", ssl);
            return original_fn(ssl, buf, num);
        }
    };

    let socket_info = get_or_create_socket(socket_id);
    let max_len = num as usize;

    // Deliver plaintext already decrypted by a previous call before reading
    // the socket again (the caller's buffer was too small for the full line).
    let pending = socket_info.take_processed_bytes(max_len);
    if !pending.is_empty() {
        std::ptr::copy_nonoverlapping(pending.as_ptr(), buf, pending.len());
        return pending.len() as c_int;
    }

    let scratch_len = std::cmp::min(max_len, 64 * 1024).max(1);
    let mut scratch = vec![0u8; scratch_len];

    loop {
        let bytes_read = original_fn(ssl, scratch.as_mut_ptr(), scratch_len as c_int);
        update_ssl_handshake_state(ssl, socket_id);

        if bytes_read <= 0 {
            return bytes_read;
        }

        let data_slice = &scratch[..bytes_read as usize];

        // Only IRC-classified sockets are processed; DCC/HTTP/binary payloads
        // must be returned untouched.
        if !socket_info.classify_irc_traffic(data_slice) {
            std::ptr::copy_nonoverlapping(data_slice.as_ptr(), buf, data_slice.len());
            return bytes_read;
        }

        socket_info.write_received_data(data_slice);
        if let Err(e) = socket_info.process_received_lines() {
            error!("Error processing received SSL lines: {:?}", e);
        }

        let processed = socket_info.take_processed_bytes(max_len);
        if !processed.is_empty() {
            std::ptr::copy_nonoverlapping(processed.as_ptr(), buf, processed.len());
            #[cfg(debug_assertions)]
            debug!(
                "[SSL_read] socket {}: returning {} processed bytes to app",
                socket_id,
                processed.len()
            );
            return processed.len() as c_int;
        }

        // No complete line yet: hand the partial bytes back unchanged
        // instead of looping (and possibly blocking) until the line
        // completes. They are drained, so they can never be processed twice.
        let raw = socket_info.take_received_raw_bytes(max_len);
        if !raw.is_empty() {
            std::ptr::copy_nonoverlapping(raw.as_ptr(), buf, raw.len());
            return raw.len() as c_int;
        }
    }
}

unsafe extern "C" fn hooked_ssl_write(ssl: *mut SSL, buf: *const u8, num: c_int) -> c_int {
    // Must be the first thing in the hook: unload waits on this counter.
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    if ssl.is_null() {
        error!("hooked_ssl_write: ssl pointer is NULL");
        return -1;
    }
    if buf.is_null() && num > 0 {
        error!("hooked_ssl_write: buf pointer is NULL with positive num={}", num);
        return -1;
    }

    #[cfg(debug_assertions)]
    trace!("[h00k] hooked_ssl_write() called: ssl={:p}, buf={:p}, num={}", ssl, buf, num);

    // Always go through the detour trampoline: calling the raw original
    // address while the detour is enabled would jump back into this hook.
    let original_fn = match ssl_write_trampoline() {
        Ok(f) => f,
        Err(e) => {
            error!("hooked_ssl_write: {}", e);
            return -1;
        }
    };

    let socket_id = match SslSocketMapping::get_socket(ssl) {
        Some(id) => id,
        None => {
            #[cfg(debug_assertions)]
            trace!("SSL_write(): no socket ID found for SSL {:p}", ssl);
            return original_fn(ssl, buf, num);
        }
    };

    #[cfg(debug_assertions)]
    trace!("SSL_write: socket {}, {} bytes", socket_id, num);

    let had_data = num > 0 && !buf.is_null();
    let mut outgoing: Vec<u8> = if had_data {
        let data_slice = std::slice::from_raw_parts(buf, num as usize);
        get_or_create_socket(socket_id).on_sending(data_slice)
    } else {
        Vec::new()
    };

    if had_data && outgoing.is_empty() {
        // The whole chunk was an incomplete line and is buffered internally.
        // Report it as consumed instead of writing plaintext.
        return num;
    }

    let transformed = had_data && {
        let data_slice = std::slice::from_raw_parts(buf, num as usize);
        outgoing.as_slice() != data_slice
    };

    if !transformed {
        let result = original_fn(ssl, buf, num);
        update_ssl_handshake_state(ssl, socket_id);
        zeroize_vec(&mut outgoing);
        return result;
    }

    // Write from our own buffer (never mutate the caller's const buffer) in a
    // loop: a short SSL_write must not silently drop the remainder.
    let mut sent = 0usize;
    while sent < outgoing.len() {
        let result =
            original_fn(ssl, outgoing.as_ptr().add(sent), (outgoing.len() - sent) as c_int);
        if result <= 0 {
            zeroize_vec(&mut outgoing);
            if sent == 0 {
                return result;
            }
            warn!(
                "SSL_write: partial write ({} of {} transformed bytes); reporting plaintext consumed",
                sent,
                outgoing.len()
            );
            update_ssl_handshake_state(ssl, socket_id);
            return num;
        }
        sent += result as usize;
    }

    zeroize_vec(&mut outgoing);
    update_ssl_handshake_state(ssl, socket_id);
    num
}

fn lock_slot<'a, T: Function>(
    mutex: &'a StdMutex<Option<GenericDetour<T>>>,
    label: &str,
) -> HookResult<std::sync::MutexGuard<'a, Option<GenericDetour<T>>>> {
    mutex.lock().map_err(|_| HookError::Poisoned(format!("{label} hook")))
}

fn lock_value<'a, T>(
    mutex: &'a StdMutex<T>,
    label: &str,
) -> HookResult<std::sync::MutexGuard<'a, T>> {
    mutex.lock().map_err(|_| HookError::Poisoned(label.to_string()))
}

unsafe fn enable_hook<T: Copy + Function>(
    slot: &mut Option<GenericDetour<T>>,
    label: &str,
) -> HookResult<()> {
    match slot.as_mut() {
        Some(hook) => hook
            .enable()
            .map_err(|e| HookError::Detour(format!("failed to enable {label} hook: {e:?}"))),
        None => Err(HookError::Missing("hook before enable")),
    }
}

unsafe fn disable_hook<T: Copy + Function>(slot: &mut Option<GenericDetour<T>>, label: &str) {
    if let Some(hook) = slot.as_mut() {
        if let Err(e) = hook.disable() {
            error!("Failed to roll back {} hook: {:?}", label, e);
        }
    }
}

pub unsafe fn install_ssl_hooks(
    ssl_read: SslReadFn,
    ssl_write: SslWriteFn,
    ssl_get_fd: SslGetFdFn,
    ssl_set_fd: SslSetFdFn,
    ssl_free: SslFreeFn,
    ssl_is_init_finished: SslIsInitFinishedProc,
) -> HookResult<()> {
    {
        let installed = lock_value(&SSL_HOOKS_INSTALLED, "SSL_HOOKS_INSTALLED")?;
        if *installed {
            return Err(HookError::Message("SSL hooks are already installed".to_string()));
        }
    }

    let mut ssl_read_hook = lock_slot(&SSL_READ_HOOK, "SSL_READ_HOOK")?;
    let mut ssl_write_hook = lock_slot(&SSL_WRITE_HOOK, "SSL_WRITE_HOOK")?;
    let mut ssl_set_fd_hook = lock_slot(&SSL_SET_FD_HOOK, "SSL_SET_FD_HOOK")?;
    let mut ssl_free_hook = lock_slot(&SSL_FREE_HOOK, "SSL_FREE_HOOK")?;
    let mut get_fd_slot = lock_value(&SSL_GET_FD, "SSL_GET_FD")?;
    let mut is_init_slot = lock_value(&SSL_IS_INIT_FINISHED, "SSL_IS_INIT_FINISHED")?;

    *ssl_read_hook = Some(
        GenericDetour::new(ssl_read, hooked_ssl_read)
            .map_err(|e| HookError::Detour(format!("failed to create SSL_read hook: {e:?}")))?,
    );
    *ssl_write_hook = Some(
        GenericDetour::new(ssl_write, hooked_ssl_write)
            .map_err(|e| HookError::Detour(format!("failed to create SSL_write hook: {e:?}")))?,
    );
    *ssl_set_fd_hook = Some(
        GenericDetour::new(ssl_set_fd, hooked_ssl_set_fd)
            .map_err(|e| HookError::Detour(format!("failed to create SSL_set_fd hook: {e:?}")))?,
    );
    *ssl_free_hook = Some(
        GenericDetour::new(ssl_free, hooked_ssl_free)
            .map_err(|e| HookError::Detour(format!("failed to create SSL_free hook: {e:?}")))?,
    );

    *get_fd_slot = Some(ssl_get_fd);
    *is_init_slot = Some(ssl_is_init_finished);

    let enable_result = (|| -> HookResult<()> {
        enable_hook(&mut ssl_read_hook, "SSL_read")?;
        enable_hook(&mut ssl_write_hook, "SSL_write")?;
        enable_hook(&mut ssl_set_fd_hook, "SSL_set_fd")?;
        enable_hook(&mut ssl_free_hook, "SSL_free")?;
        Ok(())
    })();

    if let Err(e) = enable_result {
        disable_hook(&mut ssl_free_hook, "SSL_free");
        disable_hook(&mut ssl_set_fd_hook, "SSL_set_fd");
        disable_hook(&mut ssl_write_hook, "SSL_write");
        disable_hook(&mut ssl_read_hook, "SSL_read");
        ssl_free_hook.take();
        ssl_set_fd_hook.take();
        ssl_write_hook.take();
        ssl_read_hook.take();
        *get_fd_slot = None;
        *is_init_slot = None;
        return Err(e);
    }

    *lock_value(&SSL_HOOKS_INSTALLED, "SSL_HOOKS_INSTALLED")? = true;
    Ok(())
}

/// Same rationale as [`crate::hook_socket::uninstall_socket_hooks`]: avoid blocking forever on unload.
unsafe fn disable_one_ssl_detour<T: Copy + Function>(
    hook_label: &'static str,
    mutex: &StdMutex<Option<GenericDetour<T>>>,
) {
    let mut guard = match try_lock_timeout(mutex, crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT) {
        Ok(g) => g,
        Err(e) => {
            error!("uninstall_ssl_hooks: timed out acquiring {} mutex: {}", hook_label, e);
            return;
        }
    };

    if let Some(hook) = guard.as_mut() {
        if let Err(e) = hook.disable() {
            error!("Failed to disable {} hook: {:?}", hook_label, e);
        }
    }
}

/// Retire a disabled detour.
///
/// Always leaked intentionally: a thread may have entered the hook without
/// having incremented the in-flight counter yet, so even a drained counter
/// cannot make dropping safe. Only the trampoline allocation is retained.
unsafe fn drop_one_ssl_detour<T: Copy + Function>(
    hook_label: &'static str,
    mutex: &StdMutex<Option<GenericDetour<T>>>,
    drained: bool,
) {
    let mut guard = match try_lock_timeout(mutex, crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT) {
        Ok(g) => g,
        Err(e) => {
            error!("uninstall_ssl_hooks: timed out acquiring {} mutex: {}", hook_label, e);
            return;
        }
    };

    if let Some(hook) = guard.take() {
        std::mem::forget(hook);
        if !drained {
            warn!(
                "uninstall_ssl_hooks: {} hook retained after in-flight calls failed to drain",
                hook_label
            );
        }
    }
}

fn clear_ssl_slot<T>(label: &'static str, mutex: &StdMutex<T>, value: T) {
    match try_lock_timeout(mutex, crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT) {
        Ok(mut g) => *g = value,
        Err(e) => error!("uninstall_ssl_hooks: timed out clearing {}: {}", label, e),
    }
}

pub fn uninstall_ssl_hooks() {
    #[cfg(debug_assertions)]
    info!("Uninstalling SSL hooks...");

    unsafe {
        // Phase 1: disable every detour so no new call can enter.
        disable_one_ssl_detour("SSL_read", &SSL_READ_HOOK);
        disable_one_ssl_detour("SSL_write", &SSL_WRITE_HOOK);
        disable_one_ssl_detour("SSL_set_fd", &SSL_SET_FD_HOOK);
        disable_one_ssl_detour("SSL_free", &SSL_FREE_HOOK);

        // Phase 2: bounded wait for threads already inside a hook.
        let drained =
            wait_for_in_flight(&SSL_HOOKS_IN_FLIGHT, crate::lock_utils::IN_FLIGHT_DRAIN_TIMEOUT);
        if !drained {
            warn!(
                "uninstall_ssl_hooks: {} hook call(s) still in flight after timeout",
                SSL_HOOKS_IN_FLIGHT.load(Ordering::Acquire)
            );
        }

        // Phase 3: drop only when safe, otherwise leak.
        drop_one_ssl_detour("SSL_read", &SSL_READ_HOOK, drained);
        drop_one_ssl_detour("SSL_write", &SSL_WRITE_HOOK, drained);
        drop_one_ssl_detour("SSL_set_fd", &SSL_SET_FD_HOOK, drained);
        drop_one_ssl_detour("SSL_free", &SSL_FREE_HOOK, drained);
    }

    SslSocketMapping::clear();

    clear_ssl_slot("SSL_GET_FD", &SSL_GET_FD, None);
    clear_ssl_slot("SSL_IS_INIT_FINISHED", &SSL_IS_INIT_FINISHED, None);
    clear_ssl_slot("SSL_HOOKS_INSTALLED", &SSL_HOOKS_INSTALLED, false);
}
