#[cfg(debug_assertions)]
use fish_11_core::globals::{
    CMD_NOTICE, CMD_PRIVMSG, ENCRYPTION_PREFIX_FISH, ENCRYPTION_PREFIX_MCPS, ENCRYPTION_PREFIX_OK,
    KEY_EXCHANGE_INIT, KEY_EXCHANGE_PUBKEY,
};
#[cfg(debug_assertions)]
use log::debug;
use log::{info, trace, warn};

use crate::log_sensitive;
use crate::socket::info::SocketInfo;
use crate::socket::state::SocketError;
use crate::zeroize_utils::zeroize_string;

impl SocketInfo {
    /// Process received data as UTF-8 lines.
    ///
    /// Only complete lines (ending with `\r\n`) are passed to the engine for decryption.
    /// Any trailing partial data (incomplete line) is preserved in `received_buffer` so
    /// it can be completed by the next `recv()` call, preventing protocol corruption
    /// from truncated messages.
    pub fn process_received_lines(&self) -> Result<(), SocketError> {
        // Serialize processing per socket. The partial-line restore must be
        // prepended to any bytes written concurrently by another thread.
        let _process_guard = self.incoming_process_lock.lock();

        let data = {
            let mut buffer = self.received_buffer.lock();
            if buffer.is_empty() {
                return Ok(());
            }

            info!("Socket {}: processing {} bytes of received data", self.socket, buffer.len());

            #[cfg(debug_assertions)]
            {
                debug!(
                    "[PROCESS_LINES DEBUG] socket {}: received_buffer has {} bytes before processing",
                    self.socket,
                    buffer.len()
                );
            }

            // Take ownership of the raw bytes; only the trailing partial line
            // is restored below, prepended before any newer concurrent data.
            std::mem::take(&mut *buffer)
        };

        log_sensitive!(
            trace,
            "Socket {}: [IN RAW] full received buffer ({} bytes): {:02X?}",
            self.socket,
            data.len(),
            data
        );

        #[cfg(debug_assertions)]
        {
            debug!(
                "[PROCESS_LINES DEBUG] socket {}: processing buffer of {} bytes",
                self.socket,
                data.len()
            );
        }

        let mut data = data;

        // Single UTF-8 validation for the entire buffer
        match std::str::from_utf8(&data) {
            Ok(data_str) => {
                log_sensitive!(
                    trace,
                    "Socket {}: [IN RAW] UTF-8: {}",
                    self.socket,
                    data_str.trim_end()
                );

                #[cfg(debug_assertions)]
                {
                    let sanitized: String = data_str
                        .chars()
                        .take(256)
                        .map(|c| {
                            if c.is_control() && c != '\r' && c != '\n' && c != '\t' {
                                '.'
                            } else {
                                c
                            }
                        })
                        .collect();
                    log_sensitive!(
                        debug,
                        "[PROCESS_LINES DEBUG] socket {}: UTF-8 content preview (sanitized, first 256 chars): {:?}",
                        self.socket,
                        sanitized
                    );
                }

                let mut lines_processed = 0;
                let mut bytes_processed = 0;

                let estimated_capacity = std::cmp::min(4096, data.len().saturating_add(64));
                let mut line_buffer = String::with_capacity(estimated_capacity);

                // Split into lines. The last element may be a partial line (no trailing \r\n).
                // We only pass complete lines to the engine; partial data is restored into
                // received_buffer so it survives for the next recv() call.
                let segments: Vec<&str> = data_str.split("\r\n").collect();
                let last_segment = segments.last().copied().unwrap_or("");
                let complete_len = if data_str.ends_with("\r\n") {
                    segments.len()
                } else {
                    segments.len().saturating_sub(1)
                };

                for line in segments.iter().take(complete_len) {
                    if line.is_empty() {
                        continue;
                    }

                    log_sensitive!(debug, "Socket {}: [IRC IN] {}", self.socket, line);

                    #[cfg(debug_assertions)]
                    {
                        log_sensitive!(
                            debug,
                            "[PROCESS_LINES DEBUG] socket {}: processing IRC line ({} bytes): {:?}",
                            self.socket,
                            line.len(),
                            line
                        );

                        if line.contains(CMD_PRIVMSG) || line.contains(CMD_NOTICE) {
                            debug!(
                                "[PROCESS_LINES DEBUG] socket {}: detected IRC message command",
                                self.socket
                            );

                            if line.contains(ENCRYPTION_PREFIX_OK)
                                || line.contains(ENCRYPTION_PREFIX_FISH)
                                || line.contains(ENCRYPTION_PREFIX_MCPS)
                            {
                                debug!(
                                    "[PROCESS_LINES DEBUG] socket {}: detected encrypted FiSH message",
                                    self.socket
                                );
                            }
                        }

                        if line.contains(KEY_EXCHANGE_INIT) || line.contains(KEY_EXCHANGE_PUBKEY) {
                            debug!(
                                "[PROCESS_LINES DEBUG] socket {}: detected FiSH key exchange",
                                self.socket
                            );
                        }
                    }

                    line_buffer.clear();
                    line_buffer.push_str(line);
                    line_buffer.push_str("\r\n");

                    // Process the line through the engines (decryption happens here)
                    self.on_incoming_irc_line(self.socket, &mut line_buffer);

                    bytes_processed += line_buffer.len();

                    match self.stats.try_lock() {
                        Some(mut stats) => {
                            stats.lines_received += 1;
                        }
                        None => {
                            warn!(
                                "Socket {}: could not update stats, mutex unavailable",
                                self.socket
                            );
                        }
                    }

                    // Use a blocking lock to prevent silent data loss. The lock is
                    // released immediately after appending; consumers drain it with
                    // take_complete_processed_lines under a single lock.
                    {
                        let mut buffer = self.processed_incoming_buffer.lock();
                        buffer.extend(line_buffer.as_bytes());

                        #[cfg(debug_assertions)]
                        {
                            debug!(
                                "[PROCESS_LINES DEBUG] socket {}: added {} bytes to processed_incoming_buffer (total now: {} bytes)",
                                self.socket,
                                line_buffer.len(),
                                buffer.len()
                            );
                        }
                        drop(buffer);
                        zeroize_string(&mut line_buffer);
                    }

                    lines_processed += 1;
                }

                // Restore any trailing partial data into received_buffer so it
                // survives for the next recv() call and avoids protocol corruption.
                if !data_str.ends_with("\r\n") && !last_segment.is_empty() {
                    self.prepend_received_partial(last_segment.as_bytes());
                    #[cfg(debug_assertions)]
                    {
                        debug!(
                            "[PROCESS_LINES DEBUG] socket {}: restored {} bytes of partial data to received_buffer",
                            self.socket,
                            last_segment.len()
                        );
                    }
                }

                info!(
                    "Socket {}: processed {} lines ({} bytes)",
                    self.socket, lines_processed, bytes_processed
                );

                #[cfg(debug_assertions)]
                {
                    debug!(
                        "[PROCESS_LINES DEBUG] socket {}: finished processing, {} lines total",
                        self.socket, lines_processed
                    );
                }

                zeroize_string(&mut line_buffer);
                crate::zeroize_utils::zeroize_vec(&mut data);
                Ok(())
            }
            Err(e) => {
                trace!("Socket {}: [IN RAW] Non-UTF8 data", self.socket);
                warn!("Socket {}: received data contains invalid UTF-8: {}", self.socket, e);

                // Try to salvage what we can: split only on complete \r\n boundaries
                // and process each complete line with lossy UTF-8 conversion. The
                // trailing incomplete line is restored once, not processed early.
                let mut lines_processed = 0;
                let mut line_buffer = String::with_capacity(4096);
                let mut start = 0usize;
                while let Some(rel) = data[start..].windows(2).position(|w| w == b"\r\n") {
                    let line_bytes = &data[start..start + rel];
                    start += rel + 2;
                    if line_bytes.is_empty() {
                        continue;
                    }

                    line_buffer.clear();
                    line_buffer.push_str(&String::from_utf8_lossy(line_bytes));
                    line_buffer.push_str("\r\n");

                    self.on_incoming_irc_line(self.socket, &mut line_buffer);

                    let mut buffer = self.processed_incoming_buffer.lock();
                    buffer.extend(line_buffer.as_bytes());
                    drop(buffer);
                    zeroize_string(&mut line_buffer);

                    lines_processed += 1;
                }

                // Preserve the trailing bytes (they do not end with CRLF).
                let trailing = &data[start..];
                if !trailing.is_empty() {
                    self.prepend_received_partial(trailing);
                }

                warn!(
                    "Socket {}: salvaged {} lines from non-UTF8 data",
                    self.socket, lines_processed
                );

                zeroize_string(&mut line_buffer);
                crate::zeroize_utils::zeroize_vec(&mut data);
                Ok(())
            }
        }
    }

    /// Prepend an older trailing partial line before newer bytes that may have
    /// arrived while the current buffer was being processed.
    fn prepend_received_partial(&self, partial: &[u8]) {
        if partial.is_empty() {
            return;
        }
        let mut buffer = self.received_buffer.lock();
        let mut newer = std::mem::take(&mut *buffer);
        let total = partial.len() + newer.len();
        buffer.reserve(total);
        buffer.extend_from_slice(partial);
        buffer.extend_from_slice(&newer);
        crate::zeroize_utils::zeroize_vec(&mut newer);
    }

    pub fn on_incoming_irc_line(&self, socket: u32, line: &mut String) -> bool {
        self.engines.on_incoming_irc_line(socket, line)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::engines::InjectEngines;

    use super::*;

    fn socket_info() -> SocketInfo {
        SocketInfo::new(1, Arc::new(InjectEngines::new()))
    }

    #[test]
    fn partial_line_is_not_returned_before_completion_and_not_duplicated() {
        let info = socket_info();

        info.write_received_data(b"PRIVMSG #c :partial");
        info.process_received_lines().unwrap();
        assert!(info.take_processed_bytes(1024).is_empty());
        assert_eq!(info.received_len(), b"PRIVMSG #c :partial".len());

        info.write_received_data(b" end\r\n");
        info.process_received_lines().unwrap();
        let out = info.take_processed_bytes(1024);
        assert_eq!(out, b"PRIVMSG #c :partial end\r\n");
        assert!(info.take_processed_bytes(1024).is_empty());
    }

    #[test]
    fn take_processed_bytes_preserves_order_and_remainder() {
        let info = socket_info();
        info.write_received_data(b"PRIVMSG #c :first\r\nPRIVMSG #c :second\r\n");
        info.process_received_lines().unwrap();

        let first = info.take_processed_bytes(10);
        assert_eq!(first, b"PRIVMSG #c");
        let rest = info.take_processed_bytes(1024);
        assert_eq!(rest, b" :first\r\nPRIVMSG #c :second\r\n");
        assert!(info.take_processed_bytes(1024).is_empty());
    }

    #[test]
    fn non_utf8_fallback_does_not_process_or_duplicate_trailing_partial_line() {
        let info = socket_info();
        info.write_received_data(b"PRIVMSG #c :\xffbad\r\nPRIVMSG #c :tail");
        info.process_received_lines().unwrap();
        let out = info.take_processed_bytes(1024);
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text, "PRIVMSG #c :\u{fffd}bad\r\n");
        assert_eq!(info.received_len(), b"PRIVMSG #c :tail".len());

        info.write_received_data(b" end\r\n");
        info.process_received_lines().unwrap();
        let out = info.take_processed_bytes(1024);
        assert_eq!(String::from_utf8_lossy(&out), "PRIVMSG #c :tail end\r\n");
    }

    #[test]
    fn prepend_keeps_partial_before_newer_concurrent_bytes() {
        let info = socket_info();
        info.write_received_data(b"NEW");
        info.prepend_received_partial(b"OLD");
        assert_eq!(info.take_received_raw_bytes(10), b"OLDNEW");
    }
}
