use log::{trace, warn};

use crate::socket::handlers::protocol_detection::looks_like_irc_prefix;
use crate::socket::info::SocketInfo;
use crate::socket::state::SocketError;
use crate::zeroize_utils::zeroize_string;

/// Safety cap for a pending partial outgoing line. IRC lines are at most 512
/// bytes, but clients pipeline data; if no CRLF arrives within this window the
/// bytes are forwarded unchanged instead of being buffered forever.
const MAX_PENDING_OUTGOING_BYTES: usize = 64 * 1024;

impl SocketInfo {
    /// Feed outgoing bytes through the IRC engines.
    ///
    /// Returns the bytes that must actually be transmitted in place of
    /// `data`. When no engine is registered, the socket is not IRC-classified
    /// or the payload is not UTF-8, the input is returned unchanged.
    /// Incomplete trailing lines are buffered until their `\r\n` arrives (or
    /// [`MAX_PENDING_OUTGOING_BYTES`] is reached), so an engine never sees
    /// half a line. An empty return value means everything was buffered and
    /// nothing must be sent yet.
    pub fn on_sending(&self, data: &[u8]) -> Vec<u8> {
        let first_data = match self.stats.try_lock() {
            Some(mut stats) => {
                let is_first = stats.bytes_sent == 0;
                stats.bytes_sent += data.len();
                is_first
            }
            None => {
                warn!(
                    "Socket {}: could not acquire stats lock in on_sending, assuming not first data",
                    self.socket
                );
                false
            }
        };

        // Check for protocol detection if this is the first data being sent
        if first_data {
            if let Err(e) = self.handle_protocol_detection(data) {
                trace!("Socket {}: protocol detection failed: {:?}", self.socket, e);
            }
        }

        if data.is_empty() {
            return Vec::new();
        }

        // Fast path: nothing to transform when no engine is registered.
        if !self.engines.has_engines() {
            let _ = self.classify_irc_traffic(data);
            return data.to_vec();
        }

        let text = match std::str::from_utf8(data) {
            Ok(text) => text,
            Err(e) => {
                // Non-UTF8 data, likely binary/TLS. Never log its content.
                trace!(
                    "Socket {}: outgoing non-UTF8 data ({} bytes): {}",
                    self.socket,
                    data.len(),
                    e
                );
                return data.to_vec();
            }
        };

        let mut line_buffer = self.outgoing_line_buffer.lock();
        line_buffer.push_str(text);

        // Never grow an unbounded partial line in memory.
        if line_buffer.len() > MAX_PENDING_OUTGOING_BYTES && !line_buffer.contains('\n') {
            warn!(
                "Socket {}: pending outgoing line exceeded {} bytes, forwarding unchanged",
                self.socket, MAX_PENDING_OUTGOING_BYTES
            );
            let raw = std::mem::take(&mut *line_buffer);
            return raw.into_bytes();
        }

        // Classify using the reassembled line(s), not just the current chunk:
        // a command split as "NI" then "CK ..." must still be recognized.
        if !self.classify_irc_traffic(line_buffer.as_bytes()) {
            if looks_like_irc_prefix(line_buffer.as_bytes()) {
                // Keep buffering until the command prefix becomes unambiguous.
                return Vec::new();
            }
            // Not IRC (e.g. DCC/binary text): forward all buffered bytes
            // untouched. Previous chunks were reported as consumed, so they
            // must be emitted together with this one rather than dropped.
            let raw = std::mem::take(&mut *line_buffer);
            return raw.into_bytes();
        }

        let mut output: Vec<u8> = Vec::with_capacity(text.len());

        // Accept CRLF and bare LF as line terminators: an engine must never be
        // handed half a line, and a client sending LF-only must not stall.
        while let Some(newline) = line_buffer.find('\n') {
            let line_end = newline + 1;
            let mut line: String = line_buffer[..line_end].to_string();
            line_buffer.drain(..line_end);

            let modified = self.engines.on_outgoing_irc_line(self.socket, &mut line);

            {
                let mut stats = self.stats.lock();
                stats.lines_sent += 1;
                if modified {
                    stats.lines_encrypted += 1;
                }
            }

            if modified {
                trace!(
                    "Socket {}: engine modified an outgoing line ({} -> {} bytes)",
                    self.socket,
                    line_end,
                    line.len()
                );
            }

            output.extend_from_slice(line.as_bytes());
            zeroize_string(&mut line);
        }

        // Never buffer an unbounded partial line: forward it unchanged.
        if line_buffer.len() > MAX_PENDING_OUTGOING_BYTES {
            warn!(
                "Socket {}: pending outgoing line exceeded {} bytes, forwarding unchanged",
                self.socket, MAX_PENDING_OUTGOING_BYTES
            );
            let mut raw = std::mem::take(&mut *line_buffer);
            output.extend_from_slice(raw.as_bytes());
            zeroize_string(&mut raw);
        } else if line_buffer.is_empty() {
            // Wipe the drained line bytes that remain in the allocation.
            zeroize_string(&mut line_buffer);
        }

        output
    }

    pub fn prepare_outgoing_data(&self, data: &[u8]) -> Result<Vec<u8>, SocketError> {
        let mut output = String::from_utf8_lossy(data).into_owned();
        if self.engines.on_outgoing_irc_line(self.socket, &mut output) {
            Ok(output.into_bytes())
        } else {
            Ok(data.to_vec())
        }
    }

    pub fn on_outgoing_irc_line(&self, socket: u32, line: &mut String) -> bool {
        self.engines.on_outgoing_irc_line(socket, line)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::sync::Arc;

    use fish_11_core::globals::FISH_INJECT_ENGINE_VERSION;

    use crate::engines::{FishInjectEngine, InjectEngines};

    use super::*;

    unsafe extern "C" fn noop_out(_: u32, _: *const i8, _: usize) -> *mut i8 {
        std::ptr::null_mut()
    }
    unsafe extern "C" fn noop_in(_: u32, _: *const i8, _: usize) -> *mut i8 {
        std::ptr::null_mut()
    }
    unsafe extern "C" fn noop_closed(_: u32) {}
    unsafe extern "C" fn valid_free(ptr: *mut i8) {
        if !ptr.is_null() {
            unsafe { drop(CString::from_raw(ptr)) };
        }
    }
    unsafe extern "C" fn noop_network(_: u32) -> *mut i8 {
        std::ptr::null_mut()
    }

    #[test]
    fn split_irc_command_is_reassembled_before_processing() {
        let engines = Arc::new(InjectEngines::new());
        let name = CString::new("test").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: name.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(noop_out),
            on_incoming_irc_line: Some(noop_in),
            on_socket_closed: Some(noop_closed),
            free_string: Some(valid_free),
            get_network_name: Some(noop_network),
        };
        assert!(engines.register(&engine));

        let info = SocketInfo::new(7, Arc::clone(&engines));
        assert!(info.on_sending(b"NI").is_empty());
        let out = info.on_sending(b"CK #test :hello\r\n");
        assert_eq!(out, b"NICK #test :hello\r\n");
        assert!(engines.unregister(&engine));
    }

    #[test]
    fn implausible_prefix_is_flushed_not_dropped() {
        let engines = Arc::new(InjectEngines::new());
        let name = CString::new("test2").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: name.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(noop_out),
            on_incoming_irc_line: Some(noop_in),
            on_socket_closed: Some(noop_closed),
            free_string: Some(valid_free),
            get_network_name: Some(noop_network),
        };
        assert!(engines.register(&engine));

        let info = SocketInfo::new(8, Arc::clone(&engines));
        assert!(info.on_sending(b"NI").is_empty());
        let out = info.on_sending(b"XYZ");
        assert_eq!(out, b"NIXYZ");
        assert!(engines.unregister(&engine));
    }
}
