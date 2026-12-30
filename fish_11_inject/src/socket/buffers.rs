use log::{debug, info, warn};

use super::info::SocketInfo;

/// Hard cap for the per-socket raw receive buffer (anti-DoS).
const MAX_RECEIVED_BUFFER: usize = 1_000_000;
/// Free space kept after truncation so small reads do not truncate every time.
const RECEIVED_BUFFER_MARGIN: usize = 10_000;

impl SocketInfo {
    pub fn write_received_data(&self, data: &[u8]) {
        // Safely handle buffer extension without catch_unwind on the entire operation
        match self.received_buffer.try_lock() {
            Some(mut buffer) => {
                // Check for potential buffer overflows before extending
                let needed = buffer.len().saturating_add(data.len());
                if needed > MAX_RECEIVED_BUFFER {
                    warn!(
                        "Socket {}: received buffer exceeds {} bytes, truncating older data to mitigate DoS attack",
                        self.socket, MAX_RECEIVED_BUFFER
                    );

                    // Calculate how much data we need to drop to make room for new data
                    let overflow_amount =
                        needed.saturating_sub(MAX_RECEIVED_BUFFER - RECEIVED_BUFFER_MARGIN);

                    // Drop the oldest data from the front of the buffer
                    if overflow_amount < buffer.len() {
                        buffer.drain(0..overflow_amount);
                    } else {
                        // If the current data is too big, clear the buffer completely
                        buffer.clear();
                    }

                    info!(
                        "Socket {}: buffer truncated, removed {} bytes of older data",
                        self.socket, overflow_amount
                    );
                }

                buffer.extend_from_slice(data);
                debug!("Socket {}: write_received_data called, {} bytes", self.socket, data.len());
            }
            None => {
                warn!("Socket {}: could not acquire lock on received_buffer", self.socket);
            }
        }
    }

    pub fn read_processed_data(&self, buffer: &mut [u8]) -> usize {
        // Safely handle potential lock issues without catch_unwind
        // which avoids the UnwindSafe requirement
        match self.processed_incoming_buffer.try_lock() {
            Some(mut processed) => {
                let bytes_to_copy = std::cmp::min(buffer.len(), processed.len());

                if bytes_to_copy == 0 {
                    return 0; // Nothing to copy
                }

                // Use a safer approach with try/catch pattern
                let copy_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let (slice1, slice2) = processed.as_slices();
                    let total_bytes = slice1.len() + slice2.len();

                    // Additional validation to prevent potential out-of-bounds access
                    if total_bytes < bytes_to_copy {
                        warn!(
                            "Socket {}: buffer inconsistency detected in read_processed_data: expected at least {} bytes but found {}",
                            self.socket, bytes_to_copy, total_bytes
                        );
                        return 0;
                    }

                    if bytes_to_copy <= slice1.len() {
                        buffer[..bytes_to_copy].copy_from_slice(&slice1[..bytes_to_copy]);
                    } else {
                        buffer[..slice1.len()].copy_from_slice(slice1);
                        let second_part_size = bytes_to_copy - slice1.len();

                        // Validate second_part_size is not larger than slice2
                        if second_part_size > slice2.len() {
                            warn!(
                                "Socket {}: buffer inconsistency detected: trying to copy {} bytes from slice2 but only {} available",
                                self.socket,
                                second_part_size,
                                slice2.len()
                            );
                            return slice1.len(); // Return only what we copied successfully
                        }

                        buffer[slice1.len()..bytes_to_copy]
                            .copy_from_slice(&slice2[..second_part_size]);
                    }

                    bytes_to_copy
                }));

                match copy_result {
                    Ok(bytes_copied) => {
                        // Only drain if the copy was successful
                        if bytes_copied > 0 {
                            processed.drain(..bytes_copied);
                        }
                        bytes_copied
                    }
                    Err(_) => {
                        warn!(
                            "Socket {}: panic occurred while copying from processed buffer",
                            self.socket
                        );
                        0 // Return 0 bytes read on error
                    }
                }
            }
            None => {
                warn!(
                    "Socket {}: could not acquire lock on processed_incoming_buffer",
                    self.socket
                );
                0 // Return zero bytes read if lock cannot be acquired
            }
        }
    }

    pub fn get_processed_buffer(&self) -> Vec<u8> {
        match self.processed_incoming_buffer.try_lock() {
            Some(processed) => processed.iter().cloned().collect(),
            None => {
                warn!(
                    "Socket {}: could not acquire lock on processed_incoming_buffer",
                    self.socket
                );
                Vec::new()
            }
        }
    }

    /// Drain only complete lines (ending with `\r\n`) from the processed
    /// buffer, leaving any incomplete trailing data untouched.
    ///
    /// Copying and draining happen under a single lock, so another thread's
    /// appended data can never be wiped by this operation. At most
    /// `max_bytes` are returned, cut at the last complete line boundary.
    pub fn take_complete_processed_lines(&self, max_bytes: usize) -> Vec<u8> {
        if max_bytes == 0 {
            return Vec::new();
        }

        let mut processed = match self.processed_incoming_buffer.try_lock() {
            Some(guard) => guard,
            None => {
                warn!(
                    "Socket {}: could not acquire lock on processed_incoming_buffer",
                    self.socket
                );
                return Vec::new();
            }
        };
        if processed.is_empty() {
            return Vec::new();
        }

        let limit = std::cmp::min(max_bytes, processed.len());
        let (first, second) = processed.as_slices();
        let boundary = match last_crlf_boundary(first, second, limit) {
            Some(boundary) => boundary,
            None => return Vec::new(),
        };

        let mut taken = Vec::with_capacity(boundary);
        for _ in 0..boundary {
            if let Some(byte) = processed.pop_front() {
                taken.push(byte);
            } else {
                break;
            }
        }
        taken
    }

    /// Drain up to `max_bytes` bytes from the processed incoming stream.
    ///
    /// Unlike `take_complete_processed_lines`, this may split a processed
    /// stream when the caller's buffer is smaller than the queued plaintext;
    /// the remainder stays in order for the next read.
    pub fn take_processed_bytes(&self, max_bytes: usize) -> Vec<u8> {
        if max_bytes == 0 {
            return Vec::new();
        }

        let mut processed = match self.processed_incoming_buffer.try_lock() {
            Some(guard) => guard,
            None => {
                warn!(
                    "Socket {}: could not acquire lock on processed_incoming_buffer",
                    self.socket
                );
                return Vec::new();
            }
        };
        let count = std::cmp::min(max_bytes, processed.len());
        if count == 0 {
            return Vec::new();
        }

        let mut taken = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(byte) = processed.pop_front() {
                taken.push(byte);
            } else {
                break;
            }
        }
        taken
    }

    /// Drain up to `max_bytes` raw received bytes. Used only as a bounded
    /// anti-DoS flush when a peer sends a very long line without CRLF.
    pub fn take_received_raw_bytes(&self, max_bytes: usize) -> Vec<u8> {
        if max_bytes == 0 {
            return Vec::new();
        }
        let mut buffer = match self.received_buffer.try_lock() {
            Some(guard) => guard,
            None => {
                warn!("Socket {}: could not acquire lock on received_buffer", self.socket);
                return Vec::new();
            }
        };
        let count = std::cmp::min(max_bytes, buffer.len());
        if count == 0 {
            return Vec::new();
        }
        let mut taken = Vec::with_capacity(count);
        taken.extend_from_slice(&buffer[..count]);
        buffer.drain(..count);
        taken
    }

    pub fn received_len(&self) -> usize {
        match self.received_buffer.try_lock() {
            Some(buffer) => buffer.len(),
            None => {
                warn!("Socket {}: could not acquire lock on received_buffer", self.socket);
                0
            }
        }
    }

    pub fn clear_processed_buffer(&self) {
        if let Some(mut buffer) = self.processed_incoming_buffer.try_lock() {
            crate::zeroize_utils::zeroize_vecdeque(&mut buffer);
        }
    }

    /// Wipe and clear the raw received buffer.
    pub fn clear_received_buffer(&self) {
        if let Some(mut buffer) = self.received_buffer.try_lock() {
            crate::zeroize_utils::zeroize_vec(&mut buffer);
        }
    }
}

/// Position just after the last `\r\n` within the first `limit` bytes of the
/// concatenation of `first` and `second`.
fn last_crlf_boundary(first: &[u8], second: &[u8], limit: usize) -> Option<usize> {
    if limit == 0 {
        return None;
    }

    let first_len = std::cmp::min(limit, first.len());
    if let Some(position) = first[..first_len].windows(2).rposition(|w| w == b"\r\n") {
        return Some(position + 2);
    }

    // A CRLF may span the two slices of a VecDeque.
    let remaining = limit.saturating_sub(first_len);
    if remaining == 0 || first_len != first.len() {
        return None;
    }

    if !first.is_empty()
        && first[first.len() - 1] == b'\r'
        && !second.is_empty()
        && second[0] == b'\n'
    {
        return Some(first.len() + 1);
    }

    let second_len = std::cmp::min(remaining, second.len());
    second[..second_len]
        .windows(2)
        .rposition(|w| w == b"\r\n")
        .map(|position| first.len() + position + 2)
}

#[cfg(test)]
mod tests {
    use super::last_crlf_boundary;

    #[test]
    fn finds_last_crlf_in_first_slice() {
        assert_eq!(last_crlf_boundary(b"a\r\nb\r\nc", b"", 100), Some(6));
    }

    #[test]
    fn finds_crlf_spanning_the_two_slices() {
        assert_eq!(last_crlf_boundary(b"abc\r", b"\nxyz", 100), Some(5));
    }

    #[test]
    fn respects_the_limit() {
        // The limit stops inside the first slice, before the CRLF.
        assert_eq!(last_crlf_boundary(b"abc\r\n", b"", 4), None);
    }

    #[test]
    fn returns_none_without_crlf() {
        assert_eq!(last_crlf_boundary(b"abcdef", b"ghij", 100), None);
        assert_eq!(last_crlf_boundary(b"", b"", 100), None);
    }
}
