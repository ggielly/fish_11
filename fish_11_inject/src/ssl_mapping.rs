//! ssl_mapping.rs
//! Thread-safe mapping between SSL contexts and socket file descriptors.
//!
//! # State of this module
//!
//! The mapping is **inert in production unless association is explicitly
//! performed**: the `SSL_set_fd` detour is declared in [`crate::hook_ssl`] but
//! is not installed by `install_ssl_hooks` today (it would need runtime
//! testing against a live mIRC/OpenSSL pair). `SSL_free` is likewise not
//! hooked. Association therefore only happens if a future change wires those
//! hooks or calls [`SslSocketMapping::associate`] directly.
//!
//! What is enforced today so the mapping is safe even when it *is* used:
//! - every entry carries a generation; a lookup only succeeds when **both**
//!   directions still agree on pointer, socket and generation, so a reused
//!   `SSL*`/socket can never resolve to a stale peer;
//! - [`crate::hook_socket::hooked_closesocket`] removes the socket mapping;
//! - re-associating either side repairs the opposite map instead of leaving
//!   an inconsistent pair behind.
//!
//! Removal never holds a guard of one map while locking the other: entries
//! are copied out first, and conditional removals use `DashMap::remove_if`.

use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use log::{debug, trace, warn};
use once_cell::sync::Lazy;

use crate::hook_ssl::SSL;

/// One direction of a mapping: SSL* -> socket, tagged with a generation.
#[derive(Clone, Copy)]
struct SslEntry {
    socket_id: u32,
    generation: u64,
}

/// Reverse direction: socket -> SSL*, tagged with the same generation.
#[derive(Clone, Copy)]
struct SocketEntry {
    ssl: *mut SSL,
    generation: u64,
}

// SAFETY: the entries only store raw OpenSSL pointers for identity
// comparison. They are never dereferenced from Rust; actual SSL operations go
// through the original OpenSSL function pointers. DashMap's own synchronisation
// makes access thread-safe.
unsafe impl Send for SslEntry {}
unsafe impl Sync for SslEntry {}
unsafe impl Send for SocketEntry {}
unsafe impl Sync for SocketEntry {}

/// Global thread-safe mapping from SSL pointer (as usize) to socket ID
static SSL_TO_SOCKET: Lazy<DashMap<usize, SslEntry>> = Lazy::new(DashMap::new);

/// Global thread-safe mapping from socket ID to SSL entry
static SOCKET_TO_SSL: Lazy<DashMap<u32, SocketEntry>> = Lazy::new(DashMap::new);

/// Monotonic generation source. A generation is never reused.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Thread-safe SSL-Socket mapping operations.
pub struct SslSocketMapping;

impl SslSocketMapping {
    /// Associate an SSL context with a socket ID.
    ///
    /// Repairs both directions: if either side was mapped to a different
    /// peer, the opposite map's stale entry is removed only when it still
    /// carries the expected generation.
    ///
    /// # Safety
    /// The caller must ensure `ssl` is a valid SSL* pointer.
    pub fn associate(ssl: *mut SSL, socket_id: u32) {
        if ssl.is_null() {
            warn!("SslSocketMapping::associate called with null SSL pointer");
            return;
        }

        let generation = next_generation();

        let ssl_entry = SslEntry { socket_id, generation };
        if let Some(previous) = SSL_TO_SOCKET.insert(ssl as usize, ssl_entry) {
            SOCKET_TO_SSL.remove_if(&previous.socket_id, |_, entry| {
                entry.generation == previous.generation
            });
        }

        let socket_entry = SocketEntry { ssl, generation };
        if let Some(previous) = SOCKET_TO_SSL.insert(socket_id, socket_entry) {
            SSL_TO_SOCKET.remove_if(&(previous.ssl as usize), |_, entry| {
                entry.generation == previous.generation
            });
        }

        #[cfg(debug_assertions)]
        trace!(
            "SslSocketMapping: associated SSL {:p} with socket {} (generation {})",
            ssl, socket_id, generation
        );
    }

    /// Get the socket ID associated with an SSL context.
    ///
    /// Returns `None` when the mapping is missing or inconsistent (stale
    /// generation, reused pointer).
    pub fn get_socket(ssl: *mut SSL) -> Option<u32> {
        if ssl.is_null() {
            return None;
        }

        // Copy the entry out and release the shard guard before touching the
        // other map: never hold guards of both maps at once.
        let ssl_entry = {
            let entry = SSL_TO_SOCKET.get(&(ssl as usize))?;
            *entry.value()
        };

        let socket_entry = {
            let entry = SOCKET_TO_SSL.get(&ssl_entry.socket_id)?;
            *entry.value()
        };

        if socket_entry.generation == ssl_entry.generation && socket_entry.ssl == ssl {
            Some(ssl_entry.socket_id)
        } else {
            warn!(
                "SslSocketMapping: inconsistent mapping for SSL {:p} (socket {})",
                ssl, ssl_entry.socket_id
            );
            None
        }
    }

    /// Get the SSL context associated with a socket ID.
    ///
    /// Returns `None` when the mapping is missing or inconsistent.
    ///
    /// # Safety
    /// The returned pointer must only be used if it's still valid (i.e.,
    /// SSL_free hasn't been called on it).
    pub fn get_ssl(socket_id: u32) -> Option<*mut SSL> {
        let socket_entry = {
            let entry = SOCKET_TO_SSL.get(&socket_id)?;
            *entry.value()
        };

        let ssl_entry = {
            let entry = SSL_TO_SOCKET.get(&(socket_entry.ssl as usize))?;
            *entry.value()
        };

        if ssl_entry.generation == socket_entry.generation && ssl_entry.socket_id == socket_id {
            Some(socket_entry.ssl)
        } else {
            warn!(
                "SslSocketMapping: inconsistent mapping for socket {} (SSL {:p})",
                socket_id, socket_entry.ssl
            );
            None
        }
    }

    /// Remove an SSL context from the mappings.
    ///
    /// The reverse entry is removed only when it still belongs to the same
    /// generation, so a concurrently re-associated socket is never deleted.
    pub fn remove_ssl(ssl: *mut SSL) -> Option<u32> {
        if ssl.is_null() {
            return None;
        }

        let removed = SSL_TO_SOCKET.remove(&(ssl as usize))?;
        let (_, entry) = removed;

        SOCKET_TO_SSL.remove_if(&entry.socket_id, |_, socket| {
            socket.generation == entry.generation
        });

        #[cfg(debug_assertions)]
        debug!(
            "SslSocketMapping: removed SSL {:p} (was mapped to socket {})",
            ssl, entry.socket_id
        );

        Some(entry.socket_id)
    }

    /// Remove a socket from the mappings.
    ///
    /// The SSL entry is removed only when it still belongs to the same
    /// generation.
    pub fn remove_socket(socket_id: u32) -> Option<*mut SSL> {
        let removed = SOCKET_TO_SSL.remove(&socket_id)?;
        let (_, entry) = removed;

        SSL_TO_SOCKET.remove_if(&(entry.ssl as usize), |_, ssl| {
            ssl.generation == entry.generation
        });

        #[cfg(debug_assertions)]
        debug!(
            "SslSocketMapping: removed socket {} (was mapped to SSL {:p})",
            socket_id, entry.ssl
        );

        Some(entry.ssl)
    }

    /// Check if an SSL context is currently mapped (and consistent).
    pub fn contains_ssl(ssl: *mut SSL) -> bool {
        Self::get_socket(ssl).is_some()
    }

    /// Check if a socket is currently mapped (and consistent).
    pub fn contains_socket(socket_id: u32) -> bool {
        Self::get_ssl(socket_id).is_some()
    }

    /// Get the current number of active SSL-socket mappings.
    pub fn len() -> usize {
        SSL_TO_SOCKET.len()
    }

    /// Check if there are no active mappings.
    pub fn is_empty() -> bool {
        SSL_TO_SOCKET.is_empty()
    }

    /// Clear all mappings (used during cleanup/unload).
    pub fn clear() {
        let ssl_count = SSL_TO_SOCKET.len();
        let socket_count = SOCKET_TO_SSL.len();

        if ssl_count != socket_count {
            warn!(
                "SslSocketMapping: clearing inconsistent mappings - SSL_TO_SOCKET: {}, SOCKET_TO_SSL: {}",
                ssl_count, socket_count
            );
        }

        SSL_TO_SOCKET.clear();
        SOCKET_TO_SSL.clear();

        #[cfg(debug_assertions)]
        debug!("SslSocketMapping: cleared {} mappings", ssl_count);
    }

    /// Check and repair consistency between the two mappings.
    ///
    /// Removes entries whose opposite direction is missing or belongs to a
    /// different generation.
    ///
    /// # Returns
    /// Number of inconsistencies found and repaired
    pub fn check_and_repair_consistency() -> usize {
        let mut repaired = 0;

        // Snapshot first, then validate: never hold a shard guard of one map
        // while locking the other.
        let ssl_snapshot: Vec<(usize, SslEntry)> =
            SSL_TO_SOCKET.iter().map(|entry| (*entry.key(), *entry.value())).collect();

        let stale_ssl: Vec<(usize, u64)> = ssl_snapshot
            .into_iter()
            .filter_map(|(ssl_key, ssl_entry)| {
                match SOCKET_TO_SSL.get(&ssl_entry.socket_id) {
                    Some(socket) if socket.generation == ssl_entry.generation => None,
                    _ => Some((ssl_key, ssl_entry.generation)),
                }
            })
            .collect();

        for (ssl_key, generation) in stale_ssl {
            if SSL_TO_SOCKET
                .remove_if(&ssl_key, |_, entry| entry.generation == generation)
                .is_some()
            {
                warn!("SslSocketMapping: repaired orphaned SSL entry {:p}", ssl_key as *mut SSL);
                repaired += 1;
            }
        }

        let socket_snapshot: Vec<(u32, SocketEntry)> =
            SOCKET_TO_SSL.iter().map(|entry| (*entry.key(), *entry.value())).collect();

        let stale_sockets: Vec<(u32, u64)> = socket_snapshot
            .into_iter()
            .filter_map(|(socket_id, socket_entry)| {
                match SSL_TO_SOCKET.get(&(socket_entry.ssl as usize)) {
                    Some(ssl) if ssl.generation == socket_entry.generation => None,
                    _ => Some((socket_id, socket_entry.generation)),
                }
            })
            .collect();

        for (socket_id, generation) in stale_sockets {
            if SOCKET_TO_SSL
                .remove_if(&socket_id, |_, entry| entry.generation == generation)
                .is_some()
            {
                warn!(
                    "SslSocketMapping: repaired orphaned socket entry {}",
                    socket_id
                );
                repaired += 1;
            }
        }

        if repaired > 0 {
            warn!("SslSocketMapping: repaired {} consistency issues", repaired);
        }

        repaired
    }

    /// Get debug info about current mappings.
    pub fn debug_info() -> String {
        let ssl_count = SSL_TO_SOCKET.len();
        let socket_count = SOCKET_TO_SSL.len();

        if ssl_count != socket_count {
            format!(
                "WARNING: mapping inconsistency - SSL_TO_SOCKET: {}, SOCKET_TO_SSL: {}",
                ssl_count, socket_count
            )
        } else {
            format!("Active SSL-socket mappings: {}", ssl_count)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_associate_and_get() {
        // Use a fake pointer for testing
        let fake_ssl = 0x12345678 as *mut SSL;
        let socket_id = 42u32;

        SslSocketMapping::associate(fake_ssl, socket_id);

        assert_eq!(SslSocketMapping::get_socket(fake_ssl), Some(socket_id));
        assert_eq!(SslSocketMapping::get_ssl(socket_id), Some(fake_ssl));

        // Cleanup
        SslSocketMapping::remove_ssl(fake_ssl);
    }

    #[test]
    fn test_remove_ssl() {
        let fake_ssl = 0xABCDEF00 as *mut SSL;
        let socket_id = 100u32;

        SslSocketMapping::associate(fake_ssl, socket_id);
        assert!(SslSocketMapping::contains_ssl(fake_ssl));
        assert!(SslSocketMapping::contains_socket(socket_id));

        let removed_socket = SslSocketMapping::remove_ssl(fake_ssl);
        assert_eq!(removed_socket, Some(socket_id));
        assert!(!SslSocketMapping::contains_ssl(fake_ssl));
        assert!(!SslSocketMapping::contains_socket(socket_id));
    }

    #[test]
    fn test_remove_socket() {
        let fake_ssl = 0xDEADBEEF as *mut SSL;
        let socket_id = 200u32;

        SslSocketMapping::associate(fake_ssl, socket_id);

        let removed_ssl = SslSocketMapping::remove_socket(socket_id);
        assert_eq!(removed_ssl, Some(fake_ssl));
        assert!(!SslSocketMapping::contains_ssl(fake_ssl));
        assert!(!SslSocketMapping::contains_socket(socket_id));
    }

    #[test]
    fn test_reassociation_repairs_old_socket() {
        let fake_ssl = 0x0BADF00D as *mut SSL;
        SslSocketMapping::associate(fake_ssl, 300);
        SslSocketMapping::associate(fake_ssl, 301);

        assert_eq!(SslSocketMapping::get_socket(fake_ssl), Some(301));
        assert_eq!(SslSocketMapping::get_ssl(300), None);
        assert_eq!(SslSocketMapping::get_ssl(301), Some(fake_ssl));

        SslSocketMapping::remove_ssl(fake_ssl);
    }

    #[test]
    fn test_reassociation_repairs_old_ssl() {
        let first_ssl = 0x01020304 as *mut SSL;
        let second_ssl = 0x05060708 as *mut SSL;
        SslSocketMapping::associate(first_ssl, 400);
        SslSocketMapping::associate(second_ssl, 400);

        assert_eq!(SslSocketMapping::get_socket(second_ssl), Some(400));
        assert_eq!(SslSocketMapping::get_socket(first_ssl), None);

        SslSocketMapping::remove_socket(400);
    }

    #[test]
    fn test_generation_blocks_stale_pair() {
        let fake_ssl = 0x11112222 as *mut SSL;
        SslSocketMapping::associate(fake_ssl, 500);

        // Simulate a stale reverse entry from an older association.
        let stale_generation = {
            let entry = SOCKET_TO_SSL.get(&500).unwrap();
            entry.generation
        };
        SOCKET_TO_SSL.insert(
            500,
            SocketEntry { ssl: fake_ssl, generation: stale_generation.wrapping_sub(1) },
        );

        assert_eq!(SslSocketMapping::get_socket(fake_ssl), None);
        assert_eq!(SslSocketMapping::get_ssl(500), None);

        SslSocketMapping::clear();
    }

    #[test]
    fn test_null_ssl_handling() {
        let null_ssl: *mut SSL = std::ptr::null_mut();

        // Should not crash, should return None
        assert_eq!(SslSocketMapping::get_socket(null_ssl), None);
        assert!(!SslSocketMapping::contains_ssl(null_ssl));

        // Associate with null should be a no-op
        SslSocketMapping::associate(null_ssl, 999);
        assert!(!SslSocketMapping::contains_socket(999));
    }
}
