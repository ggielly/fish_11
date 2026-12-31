use std::time::Instant;

use secrecy::ExposeSecret;
use subtle::ConstantTimeEq;

use crate::config::{CONFIG, get_keypair, save_config, store_keypair};
use crate::crypto::KeyExchange;
use crate::crypto::x25519::{
    X25519KeyExchange, X25519KeyPair, format_public_key, format_public_key_stealth,
};
use crate::dll_interface::KEY_EXCHANGE_TIMEOUT_SECONDS;
use crate::unified_error::{DllError, DllResult};
use crate::utils::{is_socket_connected, normalize_nick};
use crate::{buffer_utils, dll_function_identifier, log_debug, log_info, log_warn};

dll_function_identifier!(FiSH11_ExchangeKey, data, {
    let overall_start = Instant::now();

    // This function is time-sensitive as it's part of an interactive user workflow.
    // A timeout ensures we don't block the program-caller indefinitely
    // if crypto operations hang.
    let start_time = Instant::now();
    let timeout = std::time::Duration::from_secs(KEY_EXCHANGE_TIMEOUT_SECONDS as u64);

    log_info!("=== Key exchange (serial {:?}) initiated ===", start_time);

    // Parse and validate input
    let parse_start = Instant::now();
    let mut input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let input_trimmed = input.trim();

    // Normalize target to strip STATUSMSG prefixes (@#chan, +#chan, etc.)
    let normalized_input = crate::utils::normalize_target(input_trimmed);
    let nickname = normalize_nick(normalized_input);

    #[cfg(debug_assertions)]
    log_debug!("Parse input took {:?}", parse_start.elapsed());

    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }

    #[cfg(debug_assertions)]
    log_debug!(
        "Key exchange initiated for nickname/channel: {} (original: {})",
        nickname,
        input_trimmed
    );

    // Timeout check 1
    check_timeout(start_time, timeout, "before key check")?;

    // Track if we need to save config at the end
    let mut config_modified = false;

    // Check if we're currently connected to IRC
    if !is_likely_connected() {
        log_warn!("Key exchange attempted while not connected to IRC");

        return Err(crate::unified_error::DllError::NotConnected(
            "Cannot perform key exchange when not connected to IRC".to_string(),
        ));
    }

    // Timeout check 2
    check_timeout(start_time, timeout, "before keypair generation")?;

    // Step 2: get or generate keypair
    let step2_start = Instant::now();

    #[cfg(debug_assertions)]
    log_debug!("Starting get_or_generate_keypair_internal...");

    let (keypair, keypair_was_generated) = get_or_generate_keypair_internal()?;

    if keypair_was_generated {
        config_modified = true;
    }
    let step2_duration = step2_start.elapsed();

    #[cfg(debug_assertions)]
    log_debug!(
        "Generate or get a keypair took {:?} - keypair_generated: {}",
        step2_duration,
        keypair_was_generated
    );

    #[cfg(debug_assertions)]
    if step2_duration.as_millis() > 500 {
        log_warn!("Get or Generate a keypair 2 took more than 500ms : {:?}", step2_duration);
    }

    // Timeout check 3
    check_timeout(start_time, timeout, "before keypair validation")?;

    // Step 3: validate keypair
    let step3_start = Instant::now();

    #[cfg(debug_assertions)]
    log_debug!("Starting validate_keypair_safety...");

    validate_keypair_safety(&keypair)?;

    let step3_duration = step3_start.elapsed();

    #[cfg(debug_assertions)]
    log_debug!("SValidate keypair took {:?}", step3_duration);

    #[cfg(debug_assertions)]
    if step3_duration.as_millis() > 100 {
        log_warn!("Validate keypair took more than 100ms : {:?}", step3_duration);
    }

    // Step 4: format public key for sharing
    let step4_start = Instant::now();

    #[cfg(debug_assertions)]
    log_debug!("Starting format_public_key...");

    let use_elligator =
        crate::config::get_fish11_config().map(|cfg| cfg.use_elligator).unwrap_or(true);
    let formatted_key = match keypair.representative {
        Some(representative) if use_elligator => format_public_key_stealth(&representative),
        _ => format_public_key(&keypair.public_key),
    };
    let step4_duration = step4_start.elapsed();

    #[cfg(debug_assertions)]
    log_debug!("Step 4 (formatting) took {:?}", step4_duration);

    if !formatted_key.starts_with("X25519_INIT:") && !formatted_key.starts_with("X25519_ES:") {
        return Err(DllError::KeyInvalid {
            reason: "invalid public key format generated".to_string(),
        });
    }

    #[cfg(debug_assertions)]
    log_debug!("Public key formatted successfully (length: {})", formatted_key.len());

    // Step 5: save config ONCE if anything was modified
    if config_modified {
        let save_start = Instant::now();

        log_info!("Saving configuration changes...");

        // Take a snapshot of the config and release the lock immediately
        let config_snapshot = {
            let config_guard = CONFIG.write();
            config_guard.clone()
        }; // Lock released here

        // Now save without holding the lock
        save_config(&config_snapshot, None)?;

        let save_duration = save_start.elapsed();

        #[cfg(debug_assertions)]
        log_debug!("Configuration saved in {:?}", save_duration);

        if save_duration.as_secs() > 2 {
            log_warn!("Config save took longer than 2 seconds ! Check disk I/O performance.");
        }
    } else {
        #[cfg(debug_assertions)]
        log_debug!("No configuration changes to save");
    }

    // Return the formatted public key token directly so callers
    let total_duration = overall_start.elapsed();

    if keypair_was_generated {
        #[cfg(debug_assertions)]
        log_debug!(
            "Key exchange setup completed for {} (generated new key) in {:?}",
            nickname,
            total_duration
        );
    } else {
        #[cfg(debug_assertions)]
        log_debug!(
            "Key exchange setup completed successfully for {} in {:?}",
            nickname,
            total_duration
        );
    }

    if total_duration.as_secs() > 3 {
        log_warn!("Key exchange took longer than 3 seconds ! Duration: {:?}", total_duration);
    }

    log_info!("=== Key exchange (serial {:?}) completed ===", start_time);

    // Increment key exchange counter
    crate::config::increment_key_exchange_counter();

    // SECURITY: Clear the source buffer from memory
    crate::utils::secure_clear_string(&mut input);

    // Return only the token, e.g. "FiSH11-PubKey:BASE64..."
    Ok(formatted_key)
});

// ========== HELPER FUNCTIONS ==========

/// Get or generate our Curve25519 keypair for Diffie-Hellman key exchange
/// Returns (keypair, was_generated: bool)
fn get_or_generate_keypair_internal() -> DllResult<(X25519KeyPair, bool)> {
    let lookup_start = Instant::now();
    let existing_keypair = get_keypair();

    #[cfg(debug_assertions)]
    log_debug!("get_keypair lookup took {:?}", lookup_start.elapsed());

    match existing_keypair {
        Ok(kp) => {
            #[cfg(debug_assertions)]
            log_debug!("Retrieved existing keypair");
            Ok((kp, false))
        }
        Err(_) => {
            #[cfg(debug_assertions)]
            log_debug!("No keypair found, generating new one");

            let keygen_start = Instant::now();

            #[cfg(debug_assertions)]
            log_debug!("Starting keypair generation...");

            // Use Trait for generation
            let engine = X25519KeyExchange;
            let boxed_keypair = engine
                .generate_keypair()
                .map_err(|e| DllError::KeyExchangeFailed(e.to_string()))?;

            // Downcast to concrete type for storage/return
            // Note: Unwrapping is safe here because we know X25519KeyExchange produces X25519KeyPair
            // and we are inside the dll where we know the types.
            let new_keypair = match boxed_keypair.as_any().downcast_ref::<X25519KeyPair>() {
                Some(kp) => X25519KeyPair {
                    private_key: secrecy::SecretBox::new(Box::new(*kp.private_key.expose_secret())),
                    public_key: kp.public_key,
                    creation_time: kp.creation_time,
                    representative: kp.representative,
                },
                None => {
                    return Err(DllError::KeyExchangeFailed(
                        "Failed to downcast keypair".to_string(),
                    ));
                }
            };

            let keygen_duration = keygen_start.elapsed();

            #[cfg(debug_assertions)]
            log_debug!("Keypair generation took {:?}", keygen_duration);

            #[cfg(debug_assertions)]
            if keygen_duration.as_millis() > 200 {
                log_warn!("Keypair generation took more than 200ms: {:?}", keygen_duration);
            }

            let store_start = Instant::now();

            #[cfg(debug_assertions)]
            log_debug!("Storing keypair in config...");

            // Store the new keypair (in-memory only, no disk I/O yet)
            store_keypair(&new_keypair)?;

            #[cfg(debug_assertions)]
            log_debug!("store_keypair took {:?}", store_start.elapsed());

            log_info!("Successfully generated and stored new keypair (not yet saved to disk)");
            Ok((new_keypair, true))
        }
    }
}

/// Get or generate our Curve25519 keypair
/// TODO : this is a public API for backward compatibility, need to fix this later
#[allow(dead_code)]
fn get_or_generate_keypair() -> DllResult<X25519KeyPair> {
    get_or_generate_keypair_internal().map(|(kp, _)| kp)
}

/// Validate that a keypair is not all zeros (safety check)
fn validate_keypair_safety(keypair: &X25519KeyPair) -> DllResult<()> {
    // Use the comprehensive validation function
    validate_keypair(keypair)
}

/// Check if function has timed out
fn check_timeout(start_time: Instant, timeout: std::time::Duration, stage: &str) -> DllResult<()> {
    let elapsed = start_time.elapsed();
    if elapsed > timeout {
        Err(DllError::Timeout {
            operation: "Key Exchange".to_string(),
            duration_secs: timeout.as_secs(),
            stage: stage.to_string(),
        })
    } else {
        #[cfg(debug_assertions)]
        log_debug!("Timeout check passed at stage '{}': {:?} elapsed", stage, elapsed);
        Ok(())
    }
}

/// Validate a keypair using comprehensive checks
fn validate_keypair(keypair: &X25519KeyPair) -> DllResult<()> {
    // Check for all-zero keys
    let zeros = [0u8; 32];
    if keypair.public_key.ct_eq(&zeros).into() {
        return Err(DllError::KeyInvalid { reason: "Public key is all zeros".to_string() });
    }
    if keypair.private_key.expose_secret().ct_eq(&zeros).into() {
        return Err(DllError::KeyInvalid { reason: "Private key is all zeros".to_string() });
    }

    // Verify the stored public key really is the one derived from the private
    // key. RFC 7748 masks the MSB of the u-coordinate, so the MSB being set is
    // NOT an invalid point and must not be rejected; the derivation check is
    // what actually catches corrupted/mismatched key material.
    let secret = x25519_dalek::StaticSecret::from(*keypair.private_key.expose_secret());
    let derived_public = x25519_dalek::PublicKey::from(&secret);

    if !bool::from(derived_public.as_bytes().ct_eq(&keypair.public_key)) {
        // An Elligator-encoded key deliberately publishes a torsion-dirty
        // point: it differs from the derived point by a small-order component
        // that the clamped scalar annihilates. Accept it only if the stored
        // representative decodes to it AND it derives the same shared secret.
        let representative_matches = keypair
            .representative
            .map(|r| crate::crypto::elligator::decode_representative(&r) == keypair.public_key)
            .unwrap_or(false);

        if !representative_matches {
            return Err(DllError::KeyInvalid {
                reason: "public key does not match the configured private key".to_string(),
            });
        }

        let stored_secret =
            secret.diffie_hellman(&x25519_dalek::PublicKey::from(keypair.public_key));
        let derived_secret = secret.diffie_hellman(&derived_public);
        if !bool::from(stored_secret.as_bytes().ct_eq(derived_secret.as_bytes())) {
            return Err(DllError::KeyInvalid {
                reason: "public key does not match the configured private key".to_string(),
            });
        }
    }

    Ok(())
}

fn is_likely_connected() -> bool {
    // Use the robust GetTcpTable2 check implemented in utils
    // This reliably detects if we have an ESTABLISHED TCP connection
    if is_socket_connected() {
        #[cfg(debug_assertions)]
        log_debug!("is_likely_connected: verified TCP connection found via GetTcpTable2");
        return true;
    }

    // Fallback/Log if not connected
    #[cfg(debug_assertions)]
    log_debug!("is_likely_connected: no verified TCP connection found");
    false
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::ptr;

    use super::*;
    use std::ffi::c_char;

    /// Teardown: restore CONFIG keypair to None to prevent cross-test contamination
    fn teardown_keypair() {
        let mut config = CONFIG.write();
        config.our_public_key = None;
        config.our_private_key = None;
        config.our_public_representative = None;
    }

    // Helper function to create a test buffer
    fn _create_test_buffer(initial_content: &str) -> (*mut c_char, usize) {
        let buffer_size = 4096;
        let c_string = CString::new(initial_content).expect("CString creation failed");
        let bytes = c_string.as_bytes_with_nul();

        unsafe {
            {
                let buffer = libc::malloc(buffer_size) as *mut c_char;
                ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buffer, bytes.len());
                (buffer, buffer_size)
            }
        }
    }

    // Helper to free test buffer
    unsafe fn _free_test_buffer(buffer: *mut c_char) {
        libc::free(buffer as *mut libc::c_void);
    }

    // Helper to read buffer content
    unsafe fn _read_buffer_content(buffer: *mut c_char) -> String {
        std::ffi::CStr::from_ptr(buffer).to_string_lossy().into_owned()
    }

    #[test]
    fn test_get_or_generate_keypair_creates_new() {
        teardown_keypair();

        // Call get_or_generate_keypair
        let result = get_or_generate_keypair();

        assert!(result.is_ok());

        let keypair = result.unwrap();

        // Verify it's not all zeros
        assert_ne!(keypair.public_key, [0u8; 32]);
        assert_ne!(keypair.private_key.expose_secret(), &[0u8; 32]);
    }

    #[test]
    fn test_get_or_generate_keypair_returns_existing() {
        teardown_keypair();
        use crate::crypto::generate_keypair;
        // Generate and store a keypair
        let original_keypair = generate_keypair();
        let _ = store_keypair(&original_keypair);

        // Call get_or_generate_keypair
        let result = get_or_generate_keypair();

        assert!(result.is_ok());

        let retrieved_keypair = result.unwrap();

        // Verify we got the same keypair back
        assert_eq!(retrieved_keypair.public_key, original_keypair.public_key);
    }

    #[test]
    fn test_validate_keypair_safety_valid() {
        use crate::crypto::generate_keypair;
        let keypair = generate_keypair();

        let result = validate_keypair_safety(&keypair);

        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_keypair_safety_all_zeros() {
        let keypair = X25519KeyPair {
            public_key: [0u8; 32],
            private_key: secrecy::SecretBox::new(Box::new([0u8; 32])),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair_safety(&keypair);

        assert!(result.is_err());

        if let Err(DllError::KeyInvalid { reason }) = result {
            assert!(reason.contains("all zeros"));
        } else {
            panic!("Expected KeyInvalid error");
        }
    }

    #[test]
    fn test_validate_keypair_safety_public_zero() {
        let mut private_key = [0u8; 32];
        private_key[0] = 1;

        let keypair = X25519KeyPair {
            public_key: [0u8; 32],
            private_key: secrecy::SecretBox::new(Box::new(private_key)),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair_safety(&keypair);

        assert!(result.is_err());
    }

    #[test]
    fn test_validate_keypair_safety_private_zero() {
        let mut public_key = [0u8; 32];
        public_key[0] = 1;

        let keypair = X25519KeyPair {
            public_key,
            private_key: secrecy::SecretBox::new(Box::new([0u8; 32])),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair_safety(&keypair);

        assert!(result.is_err());
    }
    #[test]
    fn test_check_timeout_not_expired() {
        let start_time = Instant::now();
        let timeout = std::time::Duration::from_secs(30);

        let result = check_timeout(start_time, timeout, "test stage");

        assert!(result.is_ok());
    }

    #[test]
    fn test_check_timeout_expired() {
        let start_time = Instant::now() - std::time::Duration::from_secs(100);
        let timeout = std::time::Duration::from_secs(30);

        let result = check_timeout(start_time, timeout, "test stage");

        assert!(result.is_err());
        if let Err(DllError::Timeout { .. }) = result {
            // Correct error type
        } else {
            panic!("Expected Timeout error");
        }
    }

    #[test]
    fn test_validate_keypair_valid() {
        let keypair = crate::crypto::generate_keypair();
        let result = validate_keypair(&keypair);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_keypair_generated_public_key_is_canonical() {
        // A Montgomery u-coordinate is < 2^255, so a locally generated public
        // key always has bit 255 clear. RFC 7748 masks that bit on input, but
        // it can never be set in our own canonical encoding.
        let keypair = crate::crypto::generate_keypair();
        assert_eq!(keypair.public_key[31] & 0x80, 0, "generated u-coordinate must have MSB clear");
        assert!(validate_keypair(&keypair).is_ok());
    }

    #[test]
    fn test_validate_keypair_rejects_mismatched_public_key() {
        let mut keypair = crate::crypto::generate_keypair();

        // Flip a bit so the stored public key no longer matches the private key.
        keypair.public_key[0] ^= 0x01;

        let result = validate_keypair(&keypair);
        assert!(result.is_err(), "mismatched public key must be rejected");
        if let Err(DllError::KeyInvalid { reason }) = result {
            assert!(reason.contains("does not match"));
        } else {
            panic!("Expected KeyInvalid error");
        }
    }

    #[test]
    fn test_validate_keypair_all_zeros() {
        let keypair = X25519KeyPair {
            public_key: [0u8; 32],
            private_key: secrecy::SecretBox::new(Box::new([0u8; 32])),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair(&keypair);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_keypair_public_zero_only() {
        let mut private_key = [0u8; 32];
        private_key[0] = 1; // Make it non-zero

        let keypair = X25519KeyPair {
            public_key: [0u8; 32],
            private_key: secrecy::SecretBox::new(Box::new(private_key)),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair(&keypair);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_keypair_private_zero_only() {
        let mut public_key = [0u8; 32];
        public_key[0] = 1; // Make it non-zero

        let keypair = X25519KeyPair {
            public_key,
            private_key: secrecy::SecretBox::new(Box::new([0u8; 32])),
            creation_time: chrono::Utc::now(),
            representative: None,
        };

        let result = validate_keypair(&keypair);
        assert!(result.is_err());
    }

    #[test]
    fn test_get_or_generate_keypair_creates_and_persists_keypair() {
        teardown_keypair();

        let result = get_or_generate_keypair();
        assert!(result.is_ok());

        // Verify keypair was stored by retrieving it again
        let retrieved = get_keypair();
        assert!(retrieved.is_ok());

        teardown_keypair();
    }
}
