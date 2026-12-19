use std::ffi::{CString, c_int, c_void};
use std::sync::atomic::AtomicUsize;
use std::sync::Mutex as StdMutex;

use log::{debug, error, info, trace, warn};
use once_cell::sync::Lazy;
use retour::{Function, GenericDetour};
use windows::Win32::Foundation::FARPROC;
use windows::Win32::Networking::WinSock::SOCKET;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows::core::PCSTR;

use crate::helpers_inject::handle_poison;
use crate::hook_socket::get_or_create_socket;
use crate::lock_utils::{InFlightGuard, wait_for_in_flight};
use crate::pointer_validation::validate_function_pointer;
use crate::socket::state::SocketState;
use crate::ssl_mapping::SslSocketMapping;
use crate::zeroize_utils::zeroize_vec;

/// Number of threads currently executing inside an SSL detour.
/// Unload waits (bounded) for this to drain before dropping a detour.
static SSL_HOOKS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

// SSL structure (opaque)
#[repr(C)]
pub struct SSL {
    _private: [u8; 0],
}

pub struct SSLWrapper {
    pub ssl: *mut SSL,
}

// SAFETY: SSLWrapper is used to track SSL connections across threads.
// The raw pointer is managed by OpenSSL which provides its own threading guarantees
// when properly initialized (SSL_library_init / OPENSSL_init_ssl).
// The pointer is only used for identity comparison and mapping, never dereferenced
// directly from Rust code - actual SSL operations go through the original SSL_read/SSL_write.
unsafe impl Send for SSLWrapper {}
unsafe impl Sync for SSLWrapper {}

// SAFETY: SSL is an opaque OpenSSL structure. We only hold raw pointers to it for
// socket-to-SSL mapping purposes. All actual SSL operations (read/write/free) are
// performed through the original OpenSSL function pointers, never through Rust.
// OpenSSL's threading model (when properly initialized) allows pointer storage across threads.
unsafe impl Send for SSL {}
unsafe impl Sync for SSL {}

pub type SslReadFn = unsafe extern "C" fn(*mut SSL, *mut u8, c_int) -> c_int;

/// Extract the original SSL_read function pointer from a detour.
///
/// # Safety
/// - The `hook` must be a valid, installed detour created by `retour::detour`
/// - The returned function pointer is valid only while the detour is installed
/// - The caller must not call the returned function while holding the hook mutex
#[inline]
unsafe fn ssl_read_detour_original(hook: &GenericDetour<SslReadFn>) -> SslReadFn {
    std::mem::transmute(hook.trampoline())
}
pub type SslWriteFn = unsafe extern "C" fn(*mut SSL, *const u8, c_int) -> c_int;
pub type SslConnectFn = unsafe extern "C" fn(*mut SSL) -> c_int;
pub type SslNewFn = unsafe extern "C" fn(*mut c_void) -> *mut SSL;
pub type SslFreeFn = unsafe extern "C" fn(*mut SSL);
pub type SslGetFdFn = unsafe extern "C" fn(*mut SSL) -> c_int;
pub type SslSetFdFn = unsafe extern "C" fn(*mut SSL, c_int) -> c_int;
pub type SslIsInitFinishedProc = unsafe extern "C" fn(*mut SSL) -> i32;

static SSL_IS_INIT_FINISHED: Lazy<StdMutex<Option<SslIsInitFinishedProc>>> =
    Lazy::new(|| StdMutex::new(None));

pub static SSL_READ_HOOK: Lazy<StdMutex<Option<GenericDetour<SslReadFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_WRITE_HOOK: Lazy<StdMutex<Option<GenericDetour<SslWriteFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_CONNECT_HOOK: Lazy<StdMutex<Option<GenericDetour<SslConnectFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_NEW_HOOK: Lazy<StdMutex<Option<GenericDetour<SslNewFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_GET_FD: Lazy<StdMutex<Option<SslGetFdFn>>> = Lazy::new(|| StdMutex::new(None));
pub static SSL_FREE_HOOK: Lazy<StdMutex<Option<GenericDetour<SslFreeFn>>>> =
    Lazy::new(|| StdMutex::new(None));
pub static SSL_HOOKS_INSTALLED: Lazy<StdMutex<bool>> = Lazy::new(|| StdMutex::new(false));
pub static ORIGINAL_SSL_READ: Lazy<StdMutex<Option<SslReadFn>>> = Lazy::new(|| StdMutex::new(None));
pub static ORIGINAL_SSL_WRITE: Lazy<StdMutex<Option<SslWriteFn>>> =
    Lazy::new(|| StdMutex::new(None));
pub static ORIGINAL_SSL_CONNECT: Lazy<StdMutex<Option<SslConnectFn>>> =
    Lazy::new(|| StdMutex::new(None));
pub static ORIGINAL_SSL_NEW: Lazy<StdMutex<Option<SslNewFn>>> = Lazy::new(|| StdMutex::new(None));
pub static ORIGINAL_SSL_FREE: Lazy<StdMutex<Option<SslFreeFn>>> = Lazy::new(|| StdMutex::new(None));

static SSL_SET_FD_HOOK: Lazy<StdMutex<Option<GenericDetour<SslSetFdFn>>>> =
    Lazy::new(|| StdMutex::new(None));

unsafe extern "C" fn hooked_ssl_set_fd(ssl: *mut SSL, fd: c_int) -> c_int {
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    static ORIGINAL_SSL_SET_FD: Lazy<StdMutex<Option<SslSetFdFn>>> =
        Lazy::new(|| StdMutex::new(None));
    trace!("SSL_set_fd() called with ssl: {:p}, fd: {}", ssl, fd);

    let original_fn = {
        let guard = match ORIGINAL_SSL_SET_FD.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                error!("ORIGINAL_SSL_SET_FD mutex poisoned in hooked_ssl_set_fd()");
                poisoned.into_inner()
            }
        };
        *guard
    };

    let result = if let Some(func) = original_fn {
        func(ssl, fd)
    } else {
        error!("Original SSL_set_fd is NULL!");
        return -1;
    };

    if result > 0 && !ssl.is_null() {
        SslSocketMapping::associate(ssl, fd as u32);

        let socket_info = get_or_create_socket(fd as u32, true);
        socket_info.set_ssl(true);

        #[cfg(debug_assertions)]
        trace!("Socket {} marked as using SSL", fd);
    }

    result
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
                                String::from_utf8_lossy(
                                    lib_name.trim_end_matches('\0').as_bytes()
                                )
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

pub unsafe fn store_ssl_mapping(ssl: *mut SSL, socket: SOCKET) {
    if let Some(fd_fn) = *SSL_GET_FD.lock().unwrap_or_else(handle_poison) {
        let fd = fd_fn(ssl);

        SslSocketMapping::associate(ssl, socket.0 as u32);

        #[cfg(debug_assertions)]
        debug!("Mapped SSL {:p} to socket {} (fd={})", ssl, socket.0, fd);
    }
}

pub unsafe extern "C" fn hooked_ssl_read(ssl: *mut SSL, buf: *mut u8, num: c_int) -> c_int {
    // Must be the first thing in the hook: unload waits on this counter.
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    // Validate input pointers before any operation
    if ssl.is_null() {
        error!("hooked_ssl_read: ssl pointer is NULL");
        return -1;
    }
    if buf.is_null() {
        error!("hooked_ssl_read: buf pointer is NULL");
        return -1;
    }

    trace!("[h00k] hooked_ssl_read() called: ssl={:p}, buf={:p}, num={}", ssl, buf, num);

    let ssl_read_guard = match crate::lock_utils::try_lock_timeout(
        &SSL_READ_HOOK,
        crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
    ) {
        Ok(guard) => guard,
        Err(e) => {
            error!("Failed to acquire SSL_READ_HOOK lock: {}", e);
            return -1;
        }
    };
    let original_fn: SslReadFn = match ssl_read_guard.as_ref() {
        Some(hook) => unsafe { ssl_read_detour_original(hook) },
        None => {
            error!("Original SSL_read() function not available!");
            return -1;
        }
    };
    // Drop the guard to release the lock
    drop(ssl_read_guard);

    let socket_id = match get_socket_from_ssl_context(ssl) {
        Some(id) => id,
        None => {
            error!("SSL_read called on unknown SSL context {:p}", ssl);
            return original_fn(ssl, buf, num);
        }
    };

    // Call the original SSL_read function
    let bytes_read = original_fn(ssl, buf, num);

    if bytes_read > 0 {
        // Metadata only: decrypted content is sensitive and never logged here.
        #[cfg(debug_assertions)]
        trace!(
            "[h00k] hooked_ssl_read(): socket {} decrypted {} bytes",
            socket_id,
            bytes_read
        );
    }

    let ssl_init_fn = match crate::lock_utils::try_lock_timeout(
        &SSL_IS_INIT_FINISHED,
        crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
    ) {
        Ok(guard) => *guard,
        Err(e) => {
            warn!("Failed to acquire SSL_IS_INIT_FINISHED lock: {}", e);
            None
        }
    };
    if let Some(ssl_init_fn) = ssl_init_fn {
        let handshake_status = ssl_init_fn(ssl);

        if handshake_status != 0 {
            let socket_info = get_or_create_socket(socket_id, true);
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

    if bytes_read <= 0 {
        return bytes_read;
    }

    if buf.is_null() {
        return bytes_read;
    }

    let socket_info = get_or_create_socket(socket_id, true);
    let data_slice = std::slice::from_raw_parts(buf, bytes_read as usize);

    // Only IRC-classified sockets are processed; DCC/HTTP/binary payloads
    // must be returned untouched.
    if !socket_info.classify_irc_traffic(data_slice) {
        return bytes_read;
    }

    socket_info.write_received_data(data_slice);

    if let Err(e) = socket_info.process_received_lines() {
        error!("Error processing received SSL lines: {:?}", e);
    }

    // Drain only complete lines. Incomplete data stays in the processed
    // buffer for the next call (it is never cleared wholesale).
    let safe_len = if num > 0 { num as usize } else { 0 };
    let processed = socket_info.take_complete_processed_lines(safe_len);

    if processed.is_empty() {
        // No complete line yet: the decrypted bytes are already in the
        // caller's buffer, so return them rather than a misleading 0.
        return bytes_read;
    }

    let bytes_to_copy = std::cmp::min(processed.len(), safe_len);
    std::ptr::copy_nonoverlapping(processed.as_ptr(), buf, bytes_to_copy);

    #[cfg(debug_assertions)]
    debug!(
        "[SSL_read] socket {}: returning {} processed bytes to app (raw had {} bytes)",
        socket_id, bytes_to_copy, bytes_read
    );

    bytes_to_copy as c_int
}

unsafe extern "C" fn hooked_ssl_write(ssl: *mut SSL, buf: *const u8, num: c_int) -> c_int {
    // Must be the first thing in the hook: unload waits on this counter.
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    // Validate input pointers before any operation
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

    let socket_id = match SslSocketMapping::get_socket(ssl) {
        Some(socket_id) => socket_id,
        None => {
            #[cfg(debug_assertions)]
            trace!("SSL_write(): no socket ID found for SSL {:p}", ssl);

            let original_fn: SslWriteFn = {
                let lock = match ORIGINAL_SSL_WRITE.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => {
                        error!("ORIGINAL_SSL_WRITE mutex poisoned in hooked_ssl_write()");
                        poisoned.into_inner()
                    }
                };
                match *lock {
                    Some(fn_ptr) => fn_ptr,
                    None => {
                        error!("Original SSL_write() function is not available");
                        return -1;
                    }
                }
            };
            return original_fn(ssl, buf, num);
        }
    };

    #[cfg(debug_assertions)]
    trace!("SSL_write: socket {}, {} bytes", socket_id, num);

    let had_data = num > 0 && !buf.is_null();

    // Run the IRC engines and keep the transformed bytes: never send the
    // original plaintext when an engine rewrote the line.
    let mut outgoing: Vec<u8> = if had_data {
        let data_slice = std::slice::from_raw_parts(buf, num as usize);
        get_or_create_socket(socket_id, true).on_sending(data_slice)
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

    let original_fn: SslWriteFn = {
        let lock = match ORIGINAL_SSL_WRITE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                error!("ORIGINAL_SSL_WRITE mutex poisoned in hooked_ssl_write()");
                poisoned.into_inner()
            }
        };
        match *lock {
            Some(fn_ptr) => fn_ptr,
            None => {
                error!("Original SSL_write() function is not available");
                return -1;
            }
        }
    };

    let result = if transformed && outgoing.len() <= num as usize {
        // Fits in the caller's buffer: write the transformed bytes back.
        std::ptr::copy_nonoverlapping(outgoing.as_ptr(), buf as *mut u8, outgoing.len());
        original_fn(ssl, buf, outgoing.len() as c_int)
    } else if transformed {
        // Too large for the caller's buffer: send from our own allocation.
        original_fn(ssl, outgoing.as_ptr(), outgoing.len() as c_int)
    } else {
        original_fn(ssl, buf, num)
    };

    zeroize_vec(&mut outgoing);

    {
        let ssl_is_init_finished_fn = match crate::lock_utils::try_lock_timeout(
            &SSL_IS_INIT_FINISHED,
            crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
        ) {
            Ok(guard) => *guard,
            Err(e) => {
                warn!("Failed to acquire SSL_IS_INIT_FINISHED lock: {}", e);
                None
            }
        };
        if let Some(ssl_is_init_finished_fn) = ssl_is_init_finished_fn {
            let handshake_status = ssl_is_init_finished_fn(ssl);

            if handshake_status != 0 {
                if let Some(handshake_sock_id) = get_socket_from_ssl_context(ssl) {
                    let handshake_info = get_or_create_socket(handshake_sock_id, true);
                    if handshake_info.get_state() == SocketState::TlsHandshake {
                        #[cfg(debug_assertions)]
                        debug!(
                            "[HANDSHAKE] Socket {}: state changing TlsHandshake -> Connected",
                            handshake_sock_id
                        );
                        handshake_info.set_state(SocketState::Connected);
                    }
                }
            }
        }
    }

    if transformed && result > 0 {
        // All of the caller's plaintext bytes were consumed.
        num
    } else {
        result
    }
}

// TODO : retaining hooked_ssl_connect and others. Maybea potential future features
// The current installation only actively uses read/write/get_fd
unsafe extern "C" fn hooked_ssl_connect(ssl: *mut SSL) -> c_int {
    let _in_flight = InFlightGuard::enter(&SSL_HOOKS_IN_FLIGHT);

    #[cfg(debug_assertions)]
    debug!("SSL_connect() called for SSL {:p}", ssl);

    let original_fn: SslConnectFn = {
        if let Some(func) = *ORIGINAL_SSL_CONNECT.lock().unwrap_or_else(handle_poison) {
            func
        } else {
            return -1;
        }
    };
    original_fn(ssl)
}

pub unsafe fn install_ssl_hooks(
    ssl_read: SslReadFn,
    ssl_write: SslWriteFn,
    ssl_get_fd: SslGetFdFn,
    ssl_is_init_finished: SslIsInitFinishedProc,
) -> Result<(), String> {
    let mut hooks_installed = SSL_HOOKS_INSTALLED.lock().unwrap_or_else(handle_poison);

    if *hooks_installed {
        return Err("SSL hooks are already installed".to_string());
    }

    let mut ssl_read_hook = SSL_READ_HOOK.lock().unwrap_or_else(handle_poison);
    let mut ssl_write_hook = SSL_WRITE_HOOK.lock().unwrap_or_else(handle_poison);
    let mut original_ssl_read = ORIGINAL_SSL_READ.lock().unwrap_or_else(handle_poison);
    let mut original_ssl_write = ORIGINAL_SSL_WRITE.lock().unwrap_or_else(handle_poison);
    let mut ssl_get_fd_slot = SSL_GET_FD.lock().unwrap_or_else(handle_poison);
    let mut ssl_is_init_finished_slot = SSL_IS_INIT_FINISHED.lock().unwrap_or_else(handle_poison);

    *original_ssl_read = Some(ssl_read);
    *original_ssl_write = Some(ssl_write);
    *ssl_get_fd_slot = Some(ssl_get_fd);
    *ssl_is_init_finished_slot = Some(ssl_is_init_finished);

    *ssl_read_hook = match GenericDetour::new(ssl_read, hooked_ssl_read) {
        Ok(hook) => Some(hook),
        Err(e) => {
            *original_ssl_read = None;
            *original_ssl_write = None;
            *ssl_get_fd_slot = None;
            *ssl_is_init_finished_slot = None;
            return Err(format!("Failed to create SSL_read hook: {}", e));
        }
    };

    *ssl_write_hook = match GenericDetour::new(ssl_write, hooked_ssl_write) {
        Ok(hook) => Some(hook),
        Err(e) => {
            *ssl_read_hook = None;
            *original_ssl_read = None;
            *original_ssl_write = None;
            *ssl_get_fd_slot = None;
            *ssl_is_init_finished_slot = None;
            return Err(format!("Failed to create SSL_write hook: {}", e));
        }
    };

    let enable_read = match ssl_read_hook.as_mut() {
        Some(hook) => {
            hook.enable().map_err(|e| format!("Failed to enable SSL_read hook: {}", e))
        }
        None => Err("SSL_read hook vanished before enable".to_string()),
    };
    if let Err(e) = enable_read {
        *ssl_read_hook = None;
        *ssl_write_hook = None;
        *original_ssl_read = None;
        *original_ssl_write = None;
        *ssl_get_fd_slot = None;
        *ssl_is_init_finished_slot = None;
        return Err(e);
    }

    let enable_write = match ssl_write_hook.as_mut() {
        Some(hook) => {
            hook.enable().map_err(|e| format!("Failed to enable SSL_write hook: {}", e))
        }
        None => Err("SSL_write hook vanished before enable".to_string()),
    };
    if let Err(e) = enable_write {
        if let Some(hook) = ssl_read_hook.as_mut() {
            if let Err(disable_err) = hook.disable() {
                error!(
                    "Failed to roll back SSL_read hook after SSL_write enable failure: {:?}",
                    disable_err
                );
            }
        }

        *ssl_read_hook = None;
        *ssl_write_hook = None;
        *original_ssl_read = None;
        *original_ssl_write = None;
        *ssl_get_fd_slot = None;
        *ssl_is_init_finished_slot = None;
        return Err(e);
    }

    *hooks_installed = true;

    Ok(())
}

/// Same rationale as [`crate::hook_socket::uninstall_socket_hooks`]: avoid blocking forever on unload.
unsafe fn disable_one_ssl_detour<T: Copy + Function>(
    hook_label: &'static str,
    mutex: &StdMutex<Option<GenericDetour<T>>>,
) {
    let mut guard = match crate::lock_utils::try_lock_timeout(
        mutex,
        crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT,
    ) {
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
    let mut guard = match crate::lock_utils::try_lock_timeout(
        mutex,
        crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT,
    ) {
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
    match crate::lock_utils::try_lock_timeout(mutex, crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT)
    {
        Ok(mut g) => *g = value,
        Err(e) => error!("uninstall_ssl_hooks: timed out clearing {}: {}", label, e),
    }
}

pub fn uninstall_ssl_hooks() {
    #[cfg(debug_assertions)]
    info!("Uninstalling SSL hooks...");

    unsafe {
        // Phase 1: disable every detour so no new call can enter.
        disable_one_ssl_detour("SSL_read", &*SSL_READ_HOOK);
        disable_one_ssl_detour("SSL_write", &*SSL_WRITE_HOOK);
        disable_one_ssl_detour("SSL_connect", &*SSL_CONNECT_HOOK);
        disable_one_ssl_detour("SSL_new", &*SSL_NEW_HOOK);
        disable_one_ssl_detour("SSL_free", &*SSL_FREE_HOOK);

        // Phase 2: bounded wait for threads already inside a hook.
        let drained = wait_for_in_flight(
            &SSL_HOOKS_IN_FLIGHT,
            crate::lock_utils::IN_FLIGHT_DRAIN_TIMEOUT,
        );
        if !drained {
            warn!(
                "uninstall_ssl_hooks: {} hook call(s) still in flight after timeout",
                SSL_HOOKS_IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire)
            );
        }

        // Phase 3: drop only when safe, otherwise leak.
        drop_one_ssl_detour("SSL_read", &*SSL_READ_HOOK, drained);
        drop_one_ssl_detour("SSL_write", &*SSL_WRITE_HOOK, drained);
        drop_one_ssl_detour("SSL_connect", &*SSL_CONNECT_HOOK, drained);
        drop_one_ssl_detour("SSL_new", &*SSL_NEW_HOOK, drained);
        drop_one_ssl_detour("SSL_free", &*SSL_FREE_HOOK, drained);
    }

    SslSocketMapping::clear();

    clear_ssl_slot("ORIGINAL_SSL_READ", &*ORIGINAL_SSL_READ, None);
    clear_ssl_slot("ORIGINAL_SSL_WRITE", &*ORIGINAL_SSL_WRITE, None);
    clear_ssl_slot("ORIGINAL_SSL_CONNECT", &*ORIGINAL_SSL_CONNECT, None);
    clear_ssl_slot("ORIGINAL_SSL_NEW", &*ORIGINAL_SSL_NEW, None);
    clear_ssl_slot("ORIGINAL_SSL_FREE", &*ORIGINAL_SSL_FREE, None);
    clear_ssl_slot("SSL_HOOKS_INSTALLED", &*SSL_HOOKS_INSTALLED, false);
}

unsafe fn get_socket_from_ssl_context(ssl: *mut SSL) -> Option<u32> {
    SslSocketMapping::get_socket(ssl)
}
