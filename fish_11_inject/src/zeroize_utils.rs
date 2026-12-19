//! Best-effort wiping of sensitive buffers without adding dependencies.
//!
//! `zeroize` is not a direct dependency of this crate, so we use volatile
//! writes plus a compiler fence. This prevents the compiler from eliding the
//! wipe as a dead store in practice; it is best-effort, not a hard guarantee
//! (a copy made elsewhere, e.g. by the allocator, cannot be reached).

use std::collections::VecDeque;
use std::sync::atomic::{Ordering, compiler_fence};

/// Overwrite a byte slice with zeroes using volatile writes.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference to a u8.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite a Vec's contents and clear it.
pub fn zeroize_vec(buffer: &mut Vec<u8>) {
    zeroize_bytes(buffer.as_mut_slice());
    buffer.clear();
}

/// Overwrite a VecDeque's contents and clear it.
pub fn zeroize_vecdeque(buffer: &mut VecDeque<u8>) {
    for byte in buffer.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference to a u8.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    buffer.clear();
}

/// Overwrite a String's contents and clear it.
pub fn zeroize_string(text: &mut String) {
    // SAFETY: we only overwrite bytes with zeroes and then clear the string,
    // so the contents stay valid UTF-8 at every observable point.
    unsafe { zeroize_bytes(text.as_mut_vec()) };
    text.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zeroize_vec() {
        let mut buffer = vec![1u8, 2, 3, 4];
        zeroize_vec(&mut buffer);
        assert!(buffer.is_empty());
    }

    #[test]
    fn test_zeroize_string() {
        let mut text = String::from("secret");
        zeroize_string(&mut text);
        assert!(text.is_empty());
    }

    #[test]
    fn test_zeroize_vecdeque() {
        let mut buffer: VecDeque<u8> = VecDeque::from(vec![1u8, 2, 3]);
        zeroize_vecdeque(&mut buffer);
        assert!(buffer.is_empty());
    }
}
