use log::{trace, warn};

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
        // Using a safer pattern with try_lock to handle potential mutex poisoning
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
                false // Conservative assumption if lock is poisoned
            }
        }; // Lock is automatically released here when stats goes out of scope

        // Check for protocol detection if this is the first data being sent
        if first_data {
            if let Err(e) = self.handle_protocol_detection(data) {
                trace!("Socket {}: protocol detection failed: {:?}", self.socket, e);
            }
        }

        if data.is_empty() {
            return Vec::new();
        }

        // Only IRC-classified sockets are handed to the engine. DCC, HTTP and
        // other binary protocols must pass through untouched.
        if !self.classify_irc_traffic(data) {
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

        // Fast path: nothing to transform when no engine is registered.
        if self.engines.get_engines().is_empty() {
            return data.to_vec();
        }

        let mut line_buffer = self.outgoing_line_buffer.lock();
        line_buffer.reserve(text.len());
        line_buffer.push_str(text);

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
            output.extend_from_slice(line_buffer.as_bytes());
            zeroize_string(&mut line_buffer);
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
        let mut modified = false;

        // Process through normal engines first
        for engine in self.engines.get_engines() {
            let before = line.clone();
            if !engine.is_postprocessor {
                if engine.on_outgoing_irc_line(socket, line) {
                    modified = true;
                }
            }
            if modified {
                trace!(
                    "Socket {}: engine '{}' modified outgoing line:\n  before: {}\n  After:  {}",
                    socket,
                    engine.engine_name,
                    before.trim_end(),
                    line.trim_end()
                );
            } else {
                trace!(
                    "Socket {}: engine '{}' did not modify outgoing line:",
                    socket, engine.engine_name
                );
            }
        }

        // Then through postprocessors
        for engine in self.engines.get_engines() {
            if engine.is_postprocessor {
                if engine.on_outgoing_irc_line(socket, line) {
                    modified = true;
                }
            }
        }

        modified
    }
}
