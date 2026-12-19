//! Functions for managing channel ratchet state and nonce caches.
//!
//! Ratchet invariant: the sender advances exactly once per encrypted message
//! and the receiver exactly once per successfully decrypted message.
//!
//! Double-processing investigation: the inject engine and the mIRC script
//! fallback cannot both process the same message. The engine rewrites the IRC
//! line before mIRC dispatches it, so on success the script no longer sees the
//! `+FiSH` prefix; if the engine fails to decrypt, it has not advanced the
//! ratchet either, and the script performs the single advance. Should the same
//! ciphertext reach a decrypt path twice anyway (e.g. a manual
//! `/fish11_decrypt_msg`), the per-channel nonce cache rejects the second
//! attempt without advancing the ratchet.

use super::config_access::{with_config, with_config_mut};
use super::models::{NonceCache, RatchetState};
use crate::crypto::chacha20::{
    NONCE_SIZE_BYTES, advance_ratchet_key, decrypt_message, encrypt_message,
};
use crate::unified_error::{DllResult, FishError};

/// Initializes the ratchet state for a channel if it doesn't exist.
pub fn init_ratchet_state(channel: &str, initial_key: [u8; 32]) -> DllResult<()> {
    let channel_name = channel.to_lowercase();
    with_config_mut(|config| {
        config
            .channel_ratchet_states
            .entry(channel_name)
            .or_insert_with(|| RatchetState::new(initial_key));
        Ok(())
    })?;
    Ok(())
}

/// Retrieves a mutable reference to a channel's ratchet state.
///
/// The closure runs while the global CONFIG write lock is held. It must not
/// call back into CONFIG (parking_lot locks are not reentrant): use the
/// config-free crypto primitives directly.
pub fn with_ratchet_state_mut<F, R>(channel: &str, mut action: F) -> DllResult<R>
where
    F: FnMut(&mut RatchetState) -> DllResult<R>,
{
    let channel_name = channel.to_lowercase();
    let outer_result: Result<R, FishError> = with_config_mut(|config| {
        if let Some(state) = config.channel_ratchet_states.get_mut(&channel_name) {
            action(state).map_err(|e| FishError::ConfigError(e.to_string()))
        } else {
            Err(FishError::ConfigError(format!(
                "Ratchet state not found for channel {}",
                &channel_name
            )))
        }
    });

    match outer_result {
        Ok(val) => Ok(val),
        Err(e) => Err(e.into()),
    }
}

/// Checks if a nonce has been seen before for a channel.
/// Returns `true` if the nonce is a duplicate (potential replay).
pub fn check_nonce(channel: &str, nonce: &[u8; 24]) -> DllResult<bool> {
    let channel_name = channel.to_lowercase();
    let result = with_config(|config| {
        if let Some(cache) = config.channel_nonce_caches.get(&channel_name) {
            Ok(cache.recent_nonces.contains(nonce))
        } else {
            Ok(false) // No cache exists, so nonce can't be a duplicate
        }
    })?;
    Ok(result)
}

/// Adds a nonce to the cache for a specific channel.
pub fn add_nonce(channel: &str, nonce: [u8; 24]) -> DllResult<()> {
    let channel_name = channel.to_lowercase();
    with_config_mut(|config| {
        let cache = config.channel_nonce_caches.entry(channel_name).or_insert_with(NonceCache::new);
        cache.check_and_add(nonce); // The model's check_and_add now just adds
        Ok(())
    })?;
    Ok(())
}

/// Extracts the XChaCha20 nonce (first 24 bytes) from a base64 payload.
fn extract_nonce(ciphertext_b64: &str) -> Result<[u8; NONCE_SIZE_BYTES], FishError> {
    let bytes = crate::utils::base64_decode(ciphertext_b64)
        .map_err(|e| FishError::CryptoError(format!("Invalid base64 payload: {}", e)))?;

    if bytes.len() <= NONCE_SIZE_BYTES {
        return Err(FishError::InvalidCiphertext);
    }

    bytes[..NONCE_SIZE_BYTES].try_into().map_err(|_| FishError::InvalidCiphertext)
}

/// Encrypts `plaintext` with a ratchet state and advances it exactly once.
///
/// Must be called with exclusive access to a single channel's ratchet state.
fn encrypt_with_ratchet_state(
    state: &mut RatchetState,
    channel: &str,
    plaintext: &str,
) -> Result<String, FishError> {
    let current_key = state.current_key;

    // No CONFIG access happens inside encrypt_message (see crypto::chacha20),
    // so this is safe to call while the caller holds the CONFIG lock.
    let encrypted =
        encrypt_message(&current_key, plaintext, Some(channel), Some(channel.as_bytes()))?;

    // The nonce is part of the ciphertext; both sides derive the next key from it.
    let nonce = extract_nonce(&encrypted)?;
    let next_key = advance_ratchet_key(&current_key, &nonce, channel)?;
    state.advance(next_key);

    Ok(encrypted)
}

/// Decrypts `ciphertext` with a ratchet state, trying the current key first and
/// then the previous-keys window for out-of-order messages.
///
/// - advances the ratchet only on a successful decrypt with the current key
/// - caches the nonce only after successful authentication
/// - returns `FishError::NonceReuse` if the nonce was already seen
fn decrypt_with_ratchet_state(
    state: &mut RatchetState,
    nonces: &mut NonceCache,
    channel: &str,
    ciphertext: &str,
) -> Result<String, FishError> {
    let nonce = extract_nonce(ciphertext)?;

    // Replay check and nonce insert happen under the same lock as the key
    // trial and ratchet advance, so a message can never be processed twice.
    if nonces.recent_nonces.contains(&nonce) {
        return Err(FishError::NonceReuse);
    }

    if let Ok(plaintext) = decrypt_message(&state.current_key, ciphertext, Some(channel.as_bytes()))
    {
        let next_key = advance_ratchet_key(&state.current_key, &nonce, channel)?;
        state.advance(next_key);
        nonces.check_and_add(nonce);
        return Ok(plaintext);
    }

    // Out-of-order message: try the previous-keys window, newest first.
    // A successful decrypt with an old key must NOT advance the ratchet.
    for old_key in state.previous_keys.iter().rev() {
        if let Ok(plaintext) = decrypt_message(old_key, ciphertext, Some(channel.as_bytes())) {
            nonces.check_and_add(nonce);
            return Ok(plaintext);
        }
    }

    Err(FishError::CryptoError("Invalid key or corrupted data (ratchet exhausted)".to_string()))
}

/// Encrypts a channel message using the channel's ratchet state and advances
/// the ratchet exactly once for the sent message.
pub fn ratchet_encrypt(channel: &str, plaintext: &str) -> DllResult<String> {
    let channel_name = channel.to_lowercase();

    let result = with_config_mut(|config| {
        let state = config.channel_ratchet_states.get_mut(&channel_name).ok_or_else(|| {
            FishError::ConfigError(format!("Ratchet state not found for channel {}", channel_name))
        })?;

        encrypt_with_ratchet_state(state, &channel_name, plaintext)
    });

    result.map_err(|e| e.into())
}

/// Decrypts a channel message using the channel's ratchet state inside a
/// single CONFIG critical section: replay check, key trial, ratchet advance and
/// nonce insert are atomic.
pub fn ratchet_decrypt(channel: &str, ciphertext: &str) -> DllResult<String> {
    let channel_name = channel.to_lowercase();

    let result = with_config_mut(|config| {
        let state = config.channel_ratchet_states.get_mut(&channel_name).ok_or_else(|| {
            FishError::ConfigError(format!("Ratchet state not found for channel {}", channel_name))
        })?;

        // Nonce cache is a different field of the same locked config; the
        // borrow of `state` ends before this access.
        let nonces =
            config.channel_nonce_caches.entry(channel_name.clone()).or_insert_with(NonceCache::new);

        decrypt_with_ratchet_state(state, nonces, &channel_name, ciphertext)
    });

    match result {
        Ok(plaintext) => Ok(plaintext),
        Err(FishError::NonceReuse) => Err(crate::unified_error::DllError::ReplayAttackDetected {
            channel: channel.to_string(),
        }),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: &str = "#ratchet-unit-test";

    fn fresh_sender_receiver() -> (RatchetState, RatchetState, NonceCache) {
        let initial_key = [7u8; 32];
        (RatchetState::new(initial_key), RatchetState::new(initial_key), NonceCache::new())
    }

    #[test]
    fn test_full_multi_message_exchange() {
        let (mut sender, mut receiver, mut receiver_nonces) = fresh_sender_receiver();

        for i in 0..8 {
            let plaintext = format!("message number {}", i);
            let ciphertext = encrypt_with_ratchet_state(&mut sender, CHANNEL, &plaintext).unwrap();
            let decrypted = decrypt_with_ratchet_state(
                &mut receiver,
                &mut receiver_nonces,
                CHANNEL,
                &ciphertext,
            )
            .unwrap();

            assert_eq!(decrypted, plaintext);
            assert_eq!(sender.epoch, receiver.epoch, "ratchets must stay in sync");
        }
    }

    #[test]
    fn test_replay_is_rejected_without_advancing() {
        let (mut sender, mut receiver, mut receiver_nonces) = fresh_sender_receiver();

        let ciphertext = encrypt_with_ratchet_state(&mut sender, CHANNEL, "only once").unwrap();
        let decrypted =
            decrypt_with_ratchet_state(&mut receiver, &mut receiver_nonces, CHANNEL, &ciphertext)
                .unwrap();
        assert_eq!(decrypted, "only once");

        let epoch_after_first = receiver.epoch;
        let replay =
            decrypt_with_ratchet_state(&mut receiver, &mut receiver_nonces, CHANNEL, &ciphertext);
        assert!(matches!(replay, Err(FishError::NonceReuse)), "replay must be rejected");
        assert_eq!(receiver.epoch, epoch_after_first, "replay must not advance the ratchet");
    }

    #[test]
    fn test_out_of_order_message_uses_previous_key_without_advancing() {
        let (mut sender, mut receiver, mut receiver_nonces) = fresh_sender_receiver();

        // Sender produces msg1 (key0) then msg2 (key1).
        let msg1 = encrypt_with_ratchet_state(&mut sender, CHANNEL, "first").unwrap();
        let msg2 = encrypt_with_ratchet_state(&mut sender, CHANNEL, "second").unwrap();

        // Receiver decrypts msg1, advancing to key1.
        assert_eq!(
            decrypt_with_ratchet_state(&mut receiver, &mut receiver_nonces, CHANNEL, &msg1)
                .unwrap(),
            "first"
        );
        let epoch_before = receiver.epoch;

        // Receiver is already at key1; force it to key2 to emulate msg2 having
        // been processed first (previous-keys window holds key1).
        let nonce = extract_nonce(&msg2).unwrap();
        let key2 = advance_ratchet_key(&receiver.current_key, &nonce, CHANNEL).unwrap();
        receiver.advance(key2);

        // msg2 now decrypts with a previous key, and must not advance again.
        assert_eq!(
            decrypt_with_ratchet_state(&mut receiver, &mut receiver_nonces, CHANNEL, &msg2)
                .unwrap(),
            "second"
        );
        assert_eq!(receiver.epoch, epoch_before + 1, "previous-key decrypt must not advance");
    }

    #[test]
    fn test_ratchet_decrypt_replay_returns_dll_error() {
        let channel = "#replay-dll-test";
        let key = [11u8; 32];
        init_ratchet_state(channel, key).unwrap();

        // Encrypt without advancing the stored state.
        let ciphertext =
            encrypt_message(&key, "dll-level", Some(channel), Some(channel.as_bytes())).unwrap();

        assert_eq!(ratchet_decrypt(channel, &ciphertext).unwrap(), "dll-level");

        let replay = ratchet_decrypt(channel, &ciphertext);
        assert!(
            matches!(&replay, Err(crate::unified_error::DllError::ReplayAttackDetected { .. })),
            "duplicate must return ReplayAttackDetected, got {:?}",
            replay
        );
    }

    #[test]
    fn test_with_ratchet_state_mut_crypto_does_not_deadlock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let channel = "#deadlock-regression";
        init_ratchet_state(channel, [13u8; 32]).unwrap();

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = with_ratchet_state_mut(channel, |state| {
                // These calls used to re-enter CONFIG and self-deadlock.
                let encrypted = encrypt_message(
                    &state.current_key,
                    "no deadlock",
                    Some(channel),
                    Some(channel.as_bytes()),
                )
                .map_err(crate::unified_error::DllError::from)?;
                let decrypted =
                    decrypt_message(&state.current_key, &encrypted, Some(channel.as_bytes()))
                        .map_err(crate::unified_error::DllError::from)?;
                Ok(decrypted)
            });
            let _ = tx.send(result.map(|s| s == "no deadlock").unwrap_or(false));
        });

        let ok = rx.recv_timeout(Duration::from_secs(10)).unwrap_or(false);
        assert!(ok, "crypto inside with_ratchet_state_mut must not deadlock");
    }
}
