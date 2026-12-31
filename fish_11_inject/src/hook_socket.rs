//! This module contains the hooks for Winsock functions
//! It includes the hooks for recv, send, connect, and closesocket

use std::ffi::c_int;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex as StdMutex};

#[cfg(debug_assertions)]
use fish_11_core::globals::{
    CMD_JOIN, CMD_NOTICE, CMD_PRIVMSG, KEY_EXCHANGE_INIT, KEY_EXCHANGE_PUBKEY,
};
#[cfg(debug_assertions)]
use log::{debug, trace};
use log::{error, info, warn};
use retour::{Function, GenericDetour};
#[cfg(debug_assertions)]
use sha2::{Digest, Sha256};
use windows::Win32::Networking::WinSock::{
    SOCKADDR, SOCKET, SOCKET_ERROR, WSAEINTR, WSAEINVAL, WSAGetLastError, WSASetLastError,
};

use crate::lock_utils::{InFlightGuard, wait_for_in_flight};
use crate::socket::info::SocketInfo;
use crate::socket::state::SocketState;
use crate::ssl_mapping::SslSocketMapping;
use crate::zeroize_utils::zeroize_vec;
use crate::{ACTIVE_SOCKETS, DISCARDED_SOCKETS, InjectEngines};

/// Number of threads currently executing inside a Winsock detour.
///
/// Unload waits (bounded) for this to drain before dropping a detour: dropping
/// one while another thread is still inside it is a use-after-free.
static SOCKET_HOOKS_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Return [`SOCKET_ERROR`] and set a Winsock error for callers (`WSAGetLastError`).
#[inline]
unsafe fn wsa_fail(code: i32) -> c_int {
    WSASetLastError(code);
    SOCKET_ERROR
}

// Type definitions for Winsock functions and ensure "system" ABI (stdcall) for function types
pub type RecvFn = unsafe extern "system" fn(SOCKET, *mut u8, c_int, c_int) -> c_int;
pub type SendFn = unsafe extern "system" fn(SOCKET, *const u8, c_int, c_int) -> c_int;
pub type ConnectFn = unsafe extern "system" fn(SOCKET, *const SOCKADDR, c_int) -> c_int;
pub type ClosesocketFn = unsafe extern "system" fn(SOCKET) -> c_int;

// Thread-safe static variables for function hooks
pub static RECV_HOOK: StdMutex<Option<GenericDetour<RecvFn>>> = StdMutex::new(None);
pub static SEND_HOOK: StdMutex<Option<GenericDetour<SendFn>>> = StdMutex::new(None);
pub static CONNECT_HOOK: StdMutex<Option<GenericDetour<ConnectFn>>> = StdMutex::new(None);
pub static CLOSESOCKET_HOOK: StdMutex<Option<GenericDetour<ClosesocketFn>>> = StdMutex::new(None);

/// Copy the trampoline (original API) out of a detour. Callers must **drop the hook mutex**
/// before invoking the returned pointer, or same-thread re-entry into the hook deadlocks on a
/// non-reentrant `std::sync::Mutex`. (`GenericDetour::trampoline` is `&()`; transmute needs a
/// concrete function type : see `retour` tests.)
///
/// # Safety
/// - The `hook` must be a valid, installed detour created by `retour::detour`
/// - The returned function pointer is valid only while the detour is installed
/// - The caller must not call the returned function while holding the hook mutex
#[inline]
unsafe fn recv_detour_original(hook: &GenericDetour<RecvFn>) -> RecvFn {
    std::mem::transmute(hook.trampoline())
}
/// SAFETY: Same constraints as `recv_detour_original` above.
#[inline]
unsafe fn send_detour_original(hook: &GenericDetour<SendFn>) -> SendFn {
    std::mem::transmute(hook.trampoline())
}
/// SAFETY: Same constraints as `recv_detour_original` above.
#[inline]
unsafe fn connect_detour_original(hook: &GenericDetour<ConnectFn>) -> ConnectFn {
    std::mem::transmute(hook.trampoline())
}
/// SAFETY: Same constraints as `recv_detour_original` above.
#[inline]
unsafe fn closesocket_detour_original(hook: &GenericDetour<ClosesocketFn>) -> ClosesocketFn {
    std::mem::transmute(hook.trampoline())
}

/// Hook implementation for recv
pub unsafe extern "system" fn hooked_recv(
    s: SOCKET,
    buf: *mut u8,
    len: c_int,
    flags: c_int,
) -> c_int {
    // Must be the first thing in the hook: unload waits on this counter
    // before dropping the detour.
    let _in_flight = InFlightGuard::enter(&SOCKET_HOOKS_IN_FLIGHT);

    #[cfg(debug_assertions)]
    info!("* hooked_recv() called for socket {}", s.0);

    let socket_id = s.0 as u32;
    let existed = ACTIVE_SOCKETS.contains_key(&socket_id);
    let socket_info = get_or_create_socket(socket_id);

    // Acquire the hook lock with timeout to avoid deadlocks during hook uninstall
    let hook_guard = match crate::lock_utils::try_lock_timeout(
        &RECV_HOOK,
        crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
    ) {
        Ok(guard) => guard,
        Err(e) => {
            error!("Failed to acquire RECV_HOOK lock: {}", e);
            return wsa_fail(WSAEINTR.0);
        }
    };
    let original_fn: RecvFn = match hook_guard.as_ref() {
        Some(hook) => unsafe { recv_detour_original(hook) },
        None => {
            error!("Original recv() function not available!");
            return wsa_fail(WSAEINVAL.0);
        }
    };
    drop(hook_guard);

    if buf.is_null() || len <= 0 {
        return original_fn(s, buf, len, flags);
    }

    if socket_info.is_ssl() {
        // For SSL sockets, skip processing here; SSL_read will handle it.
        return original_fn(s, buf, len, flags);
    }

    let max_len = len as usize;

    // A previous call may have decrypted more bytes than fit in its buffer.
    // Deliver that queued plaintext before reading the socket again.
    let pending = socket_info.take_processed_bytes(max_len);
    if !pending.is_empty() {
        std::ptr::copy_nonoverlapping(pending.as_ptr(), buf, pending.len());
        return pending.len() as c_int;
    }

    // Never hand partial raw bytes to the caller while also retaining them:
    // they would be emitted a second time when the line completes. Read into
    // an internal buffer and loop until a complete IRC line is transformed
    // (or the original recv reports an error/EOF).
    let scratch_len = std::cmp::min(max_len, 64 * 1024).max(1);
    let mut scratch = vec![0u8; scratch_len];
    let mut stored_any = false;

    loop {
        let bytes_received = original_fn(s, scratch.as_mut_ptr(), scratch_len as c_int, flags);
        if bytes_received <= 0 {
            let last_error = WSAGetLastError();
            if bytes_received < 0 && !existed && !stored_any {
                ACTIVE_SOCKETS.remove(&socket_id);
            }
            if bytes_received < 0 {
                WSASetLastError(last_error.0);
            }
            return bytes_received;
        }

        let received_len = bytes_received as usize;
        let data_slice = &scratch[..received_len];

        // Only IRC-classified sockets are processed. DCC transfers, HTTP and
        // other protocols are returned to the caller untouched.
        if !socket_info.classify_irc_traffic(data_slice) {
            if !existed && !stored_any {
                ACTIVE_SOCKETS.remove(&socket_id);
            }
            std::ptr::copy_nonoverlapping(data_slice.as_ptr(), buf, received_len);
            return bytes_received;
        }

        stored_any = true;

        #[cfg(debug_assertions)]
        {
            debug!("[RECV DEBUG] socket {}: received {} bytes from recv()", s.0, bytes_received);
            if let Ok(text) = std::str::from_utf8(data_slice) {
                if text.contains(" 005 ") {
                    if let Some(network_part) =
                        text.split_whitespace().find(|s| s.starts_with("NETWORK="))
                    {
                        let network_name = network_part.trim_start_matches("NETWORK=");
                        let mut network_name_guard = socket_info.network_name.write();
                        *network_name_guard = Some(network_name.to_string());
                        info!("Socket {}: detected network name: {}", s.0, network_name);
                    }
                }
                if text.contains(CMD_PRIVMSG)
                    || text.contains(CMD_NOTICE)
                    || text.contains(CMD_JOIN)
                {
                    debug!("[RECV DEBUG] socket {}: detected IRC protocol command", s.0);
                }
                if text.contains(KEY_EXCHANGE_INIT) || text.contains(KEY_EXCHANGE_PUBKEY) {
                    debug!("[RECV DEBUG] socket {}: detected FiSH key exchange data", s.0);
                }
            }
        }

        socket_info.write_received_data(data_slice);
        if let Err(e) = socket_info.process_received_lines() {
            error!("Error processing received lines: {:?}", e);
        }

        let processed = socket_info.take_processed_bytes(max_len);
        if !processed.is_empty() {
            std::ptr::copy_nonoverlapping(processed.as_ptr(), buf, processed.len());
            #[cfg(debug_assertions)]
            debug!(
                "[RECV DEBUG] socket {}: returning {} processed bytes to mIRC",
                s.0,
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

/// Hook implementation for send
pub unsafe extern "system" fn hooked_send(
    s: SOCKET,
    buf: *const u8,
    len: c_int,
    flags: c_int,
) -> c_int {
    let _in_flight = InFlightGuard::enter(&SOCKET_HOOKS_IN_FLIGHT);

    #[cfg(debug_assertions)]
    info!("* hooked_send() called for socket {}", s.0);

    let socket_id = s.0 as u32;
    let existed = ACTIVE_SOCKETS.contains_key(&socket_id);
    let socket_info = get_or_create_socket(socket_id);

    let hook_guard = match crate::lock_utils::try_lock_timeout(
        &SEND_HOOK,
        crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
    ) {
        Ok(guard) => guard,
        Err(e) => {
            error!("Failed to acquire SEND_HOOK lock: {}", e);
            return wsa_fail(WSAEINTR.0);
        }
    };
    let original_fn: SendFn = match hook_guard.as_ref() {
        Some(hook) => unsafe { send_detour_original(hook) },
        None => {
            error!("Original send function not available!");
            return wsa_fail(WSAEINVAL.0);
        }
    };
    drop(hook_guard);

    if socket_info.is_ssl() {
        // For SSL sockets, skip processing here; SSL_write will handle it.
        return original_fn(s, buf, len, flags);
    }

    if len < 0 || buf.is_null() {
        return original_fn(s, buf, len, flags);
    }

    // Safety: checked len >= 0 and non-null buf above.
    let data_slice = std::slice::from_raw_parts(buf, len as usize);

    #[cfg(debug_assertions)]
    debug!("[SEND DEBUG] socket {}: sending {} bytes via send()", s.0, len);

    #[cfg(debug_assertions)]
    if data_slice.len() > 128 {
        let mut hasher = Sha256::new();
        hasher.update(data_slice);
        let hash = hasher.finalize();
        let hash_hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();

        trace!(
            "Socket {}: [SEND HOOK] large buffer: len={} SHA256={}",
            s.0,
            data_slice.len(),
            hash_hex
        );
    }

    // Run the IRC engines. The returned buffer is what must actually be
    // transmitted: never send the original plaintext when an engine rewrote
    // the line.
    let mut outgoing = socket_info.on_sending(data_slice);

    if outgoing.is_empty() {
        // Everything was an incomplete line and is buffered internally.
        // Report the caller's bytes as consumed.
        return len;
    }

    // Never write transformed bytes back into the caller's *const buffer:
    // that violates the Winsock/C contract and corrupts a retry buffer. Always
    // send from our own allocation.
    let source: *const u8 = outgoing.as_ptr();
    let transformed_len_changed =
        outgoing.len() != data_slice.len() || outgoing.as_slice() != data_slice;

    // Send the whole transformed buffer. A partial send cannot be mapped
    // back to the caller's plaintext offsets (the engine may have changed
    // lengths), so retry the remainder instead of letting the caller resend
    // plaintext that would be encrypted twice.
    let total = outgoing.len();
    let mut sent = 0usize;
    while sent < total {
        let result = original_fn(s, source.add(sent), (total - sent) as c_int, flags);
        if result <= 0 {
            zeroize_vec(&mut outgoing);
            if sent == 0 {
                if !existed && transformed_len_changed {
                    // Failed before consuming anything on a newly tracked
                    // socket; drop the tracking entry (no partial state yet).
                    ACTIVE_SOCKETS.remove(&socket_id);
                }
                return result;
            }
            warn!(
                "Socket {}: partial send ({} of {} transformed bytes); reporting all plaintext as consumed to avoid resending it",
                s.0, sent, total
            );
            return len;
        }
        sent += result as usize;
    }

    zeroize_vec(&mut outgoing);

    // All of the caller's plaintext was consumed and transformed.
    len
}

/// Hook implementation for connect
pub unsafe extern "system" fn hooked_connect(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: c_int,
) -> c_int {
    let _in_flight = InFlightGuard::enter(&SOCKET_HOOKS_IN_FLIGHT);

    #[cfg(debug_assertions)]
    info!("* hooked_connect() called for socket {}", s.0);

    // Get or create socket info
    let _socket_info = get_or_create_socket(s.0 as u32);

    let hook_guard = match crate::lock_utils::try_lock_timeout(
        &CONNECT_HOOK,
        crate::lock_utils::EXTENDED_LOCK_TIMEOUT,
    ) {
        Ok(guard) => guard,
        Err(e) => {
            error!("Failed to acquire CONNECT_HOOK lock: {}", e);
            return wsa_fail(WSAEINTR.0);
        }
    };
    let original_fn: ConnectFn = match hook_guard.as_ref() {
        Some(hook) => unsafe { connect_detour_original(hook) },
        None => {
            error!("Original connect() function not available!");
            return wsa_fail(WSAEINVAL.0);
        }
    };
    drop(hook_guard);

    let result = original_fn(s, name, namelen);

    let socket_info = get_or_create_socket(s.0 as u32);

    if result == 0 {
        #[cfg(debug_assertions)]
        debug!("Socket {}: connection established", s.0);

        let current_state = socket_info.get_state();

        if current_state == SocketState::Initializing {
            socket_info.set_state(SocketState::Connected);
        }
    } else if result == SOCKET_ERROR {
        let error = WSAGetLastError();

        if error != WSAEINTR {
            #[cfg(debug_assertions)]
            debug!("Socket {}: connection failed with error {:?}", s.0, error);
            socket_info.set_state(SocketState::Closed);
        }
    }

    result
}

/// Hook implementation for closesocket
pub unsafe extern "system" fn hooked_closesocket(s: SOCKET) -> c_int {
    let _in_flight = InFlightGuard::enter(&SOCKET_HOOKS_IN_FLIGHT);

    #[cfg(debug_assertions)]
    info!("* hooked_closesocket() called for socket {}", s.0);
    let socket_id = s.0 as u32;

    // Copy the engine list out and drop the DashMap shard guard before
    // calling into engine code: a callback must never run under a shard lock.
    let engines = ACTIVE_SOCKETS.get(&socket_id).map(|entry| Arc::clone(&entry.engines));
    if let Some(engines) = engines {
        engines.on_socket_closed(socket_id);
    }

    // Drop the SSL mapping too, otherwise a reused SSL* could be matched to
    // this dead socket.
    SslSocketMapping::remove_socket(socket_id);

    if ACTIVE_SOCKETS.remove(&socket_id).is_some() {
        #[cfg(debug_assertions)]
        debug!("Socket {} removed from tracking", socket_id);
    }

    let hook_guard = match crate::lock_utils::try_lock_timeout(
        &CLOSESOCKET_HOOK,
        crate::lock_utils::DEFAULT_LOCK_TIMEOUT,
    ) {
        Ok(guard) => guard,
        Err(e) => {
            error!("Failed to acquire CLOSESOCKET_HOOK lock: {}", e);
            return wsa_fail(WSAEINTR.0);
        }
    };
    let original_fn: ClosesocketFn = match hook_guard.as_ref() {
        Some(hook) => unsafe { closesocket_detour_original(hook) },
        None => {
            error!("Original closesocket() function not available !");
            return wsa_fail(WSAEINVAL.0);
        }
    };
    drop(hook_guard);

    original_fn(s)
}

/// Get the socket info (thread-safe with DashMap)
///
/// Lock ordering: **`ENGINES` before `ACTIVE_SOCKETS` insertion** (never hold a DashMap shard
/// lock while waiting on `ENGINES`). This matches `FiSH11_InjectDebugInfo` and avoids deadlock
/// with code that locks `ENGINES` then walks `ACTIVE_SOCKETS`.
pub fn get_or_create_socket(socket_id: u32) -> Arc<SocketInfo> {
    if let Some(socket_info) = ACTIVE_SOCKETS.get(&socket_id) {
        return socket_info.clone();
    }

    let engines = match crate::lock_utils::try_lock_engines() {
        Ok(mut engines_guard) => {
            if engines_guard.is_none() {
                *engines_guard = Some(Arc::new(InjectEngines::new()));
            }
            engines_guard.as_ref().map(Arc::clone).unwrap_or_else(|| Arc::new(InjectEngines::new()))
        }
        Err(e) => {
            // Do not reuse a poisoned inner state (and never panic across the
            // FFI hook boundary): fall back to a fresh, known-good engine set.
            error!("get_or_create_socket() : ENGINES lock unavailable: {}", e);
            Arc::new(InjectEngines::new())
        }
    };

    // Another thread may have inserted while we held ENGINES.
    if let Some(socket_info) = ACTIVE_SOCKETS.get(&socket_id) {
        return socket_info.clone();
    }

    ACTIVE_SOCKETS
        .entry(socket_id)
        .or_insert_with(|| Arc::new(SocketInfo::new(socket_id, engines)))
        .clone()
}

pub(crate) fn _remove_socket(socket_id: u32) {
    ACTIVE_SOCKETS.remove(&socket_id);

    match DISCARDED_SOCKETS.lock() {
        Ok(mut discarded) => discarded.push(socket_id),
        Err(e) => {
            // Do not reuse a poisoned Vec: log and let the id be reclaimed by
            // the OS anyway.
            error!("_remove_socket() : DISCARDED_SOCKETS mutex poisoned: {}", e);
        }
    }
}

/// Disable one Winsock detour without blocking indefinitely if the hook
/// mutex is contended by a thread that is still inside the hook.
unsafe fn disable_one_winsock_hook<T: Copy + Function>(
    hook_label: &'static str,
    mutex: &StdMutex<Option<GenericDetour<T>>>,
) {
    let mut guard = match crate::lock_utils::try_lock_timeout(
        mutex,
        crate::lock_utils::UNINSTALL_HOOK_LOCK_TIMEOUT,
    ) {
        Ok(g) => g,
        Err(e) => {
            error!("uninstall_socket_hooks: timed out acquiring {} mutex: {}", hook_label, e);
            return;
        }
    };

    if let Some(hook) = guard.as_mut() {
        match hook.disable() {
            Ok(_) => info!("  - {}() hook disabled", hook_label),
            Err(e) => warn!("  - failed to disable {}() hook: {:?}", hook_label, e),
        }
    }
}

/// Retire a disabled detour.
///
/// The detour is always leaked intentionally: a thread may have jumped into
/// the hook but not yet incremented the in-flight counter, so even a drained
/// counter cannot prove that dropping the detour is safe. Keeping it alive
/// for the process lifetime removes that use-after-free window; only the
/// trampoline allocation is retained (the hook itself is disabled).
unsafe fn drop_one_winsock_hook<T: Copy + Function>(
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
            error!("uninstall_socket_hooks: timed out acquiring {} mutex: {}", hook_label, e);
            return;
        }
    };

    if let Some(hook) = guard.take() {
        std::mem::forget(hook);
        if drained {
            info!("  - {}() hook disabled and retained for the process lifetime", hook_label);
        } else {
            warn!(
                "  - {}() hook retained: in-flight calls did not drain, dropping it would risk use-after-free",
                hook_label
            );
        }
    }
}

pub fn uninstall_socket_hooks() {
    unsafe {
        // Phase 1: disable every detour so no new call can enter.
        disable_one_winsock_hook("closesocket", &CLOSESOCKET_HOOK);
        disable_one_winsock_hook("connect", &CONNECT_HOOK);
        disable_one_winsock_hook("send", &SEND_HOOK);
        disable_one_winsock_hook("recv", &RECV_HOOK);

        // Phase 2: bounded wait for threads already inside a hook.
        let drained =
            wait_for_in_flight(&SOCKET_HOOKS_IN_FLIGHT, crate::lock_utils::IN_FLIGHT_DRAIN_TIMEOUT);
        if !drained {
            warn!(
                "uninstall_socket_hooks: {} hook call(s) still in flight after timeout",
                SOCKET_HOOKS_IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire)
            );
        }

        // Phase 3: drop only when safe, otherwise leak.
        drop_one_winsock_hook("closesocket", &CLOSESOCKET_HOOK, drained);
        drop_one_winsock_hook("connect", &CONNECT_HOOK, drained);
        drop_one_winsock_hook("send", &SEND_HOOK, drained);
        drop_one_winsock_hook("recv", &RECV_HOOK, drained);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wsa_fail_sets_last_error() {
        let rc = unsafe { wsa_fail(WSAEINVAL.0) };
        assert_eq!(rc, -1);
        assert_eq!(unsafe { WSAGetLastError() }, WSAEINVAL);
    }
}
