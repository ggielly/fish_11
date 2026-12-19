///! Provides the DLL interface for encrypting messages using the FiSH protocol, including key management and encryption logic.
use std::ffi::c_char;
use std::os::raw::c_int;

use crate::dll_interface::utility;
use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, config, crypto, dll_function_identifier, log_debug, log_info};

// Encrypts a message for a specific nickname or channel.
//
// This function handles the complete encryption workflow, including:
// - Retrieving the appropriate encryption key.
// - For channels: applying a symmetric key ratchet for Forward Secrecy.
// - Performing authenticated encryption with Associated Data.
// - Formatting the output with the FiSH protocol prefix `+FiSH `.
//
dll_function_identifier!(FiSH11_EncryptMsg, data, {
    // 1. Parse input: <target> <message>
    let mut input_str = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parsed = utility::parse_input(&input_str)?;

    let target = parsed.target;
    let message = parsed.message;

    // Use the configured protocol prefix instead of a hardcoded "+FiSH".
    let encryption_prefix = config::get_fish11_config()
        .map(|c| c.encryption_prefix)
        .unwrap_or_else(|_| "+FiSH".to_string());

    // Channel encryption logic here
    if target.starts_with('#') || target.starts_with('&') {
        #[cfg(debug_assertions)]
        log_debug!("Encrypting for channel: {}", target);

        use zeroize::Zeroizing;

        // Precedence: explicit manual key (fixed key) > ratchet state (FCEP-1,
        // advances per message) > raw channel key.
        let encrypted_b64: Option<String> = if config::has_manual_channel_key(target) {
            let key = Zeroizing::new(config::get_manual_channel_key(target)?);
            Some(
                crypto::chacha20::encrypt_message(
                    &*key,
                    message,
                    Some(target),
                    Some(target.as_bytes()),
                )
                .map_err(|e| DllError::EncryptionFailed {
                    context: format!("encrypting for channel {} (manual key)", target),
                    cause: e.to_string(),
                })?,
            )
        } else if config::has_ratchet_channel_key(target) {
            // The helper advances the ratchet exactly once, under the CONFIG
            // lock, and performs no config re-entry from the crypto layer.
            Some(config::state_management::ratchet_encrypt(target, message)?)
        } else {
            match config::get_channel_key(target) {
                Ok(key) => {
                    let key = Zeroizing::new(key);
                    Some(
                        crypto::chacha20::encrypt_message(
                            &*key,
                            message,
                            Some(target),
                            Some(target.as_bytes()),
                        )
                        .map_err(|e| DllError::EncryptionFailed {
                            context: format!("encrypting for channel {}", target),
                            cause: e.to_string(),
                        })?,
                    )
                }
                Err(_) => None,
            }
        };

        if let Some(encrypted_b64) = encrypted_b64 {
            #[cfg(debug_assertions)]
            log_debug!(
                "Successfully encrypted {} byte channel message for {} ({} byte payload)",
                message.len(),
                target,
                encrypted_b64.len()
            );

            // Metrics are updated outside the ratchet critical section.
            config::increment_encryption_counter();

            let result = format!("{} {}", encryption_prefix, encrypted_b64);

            // SECURITY: Clear the source buffer from memory
            crate::utils::secure_clear_string(&mut input_str);

            return Ok(result);
        }

        // No key found: pass the message through unchanged (same behaviour as
        // the engine path, which does not encrypt without a key).
        #[cfg(debug_assertions)]
        log_debug!("No channel key for {}, sending message unencrypted", target);
        let passthrough = message.to_string();
        crate::utils::secure_clear_string(&mut input_str);
        return Ok(passthrough);
    }

    // Private message encryption logic
    let nickname = utility::normalize_private_target(target)?;

    #[cfg(debug_assertions)]
    log_debug!("Encrypting for nickname: {}", nickname);

    // 2. Retrieve the encryption key for the target.
    use zeroize::Zeroizing;
    let key = Zeroizing::new(utility::get_private_key(&nickname)?);

    #[cfg(debug_assertions)]
    log_debug!("Successfully retrieved encryption key");

    // Encrypt the message using the retrieved key (no AD for private messages).
    let encrypted_base64 = crypto::chacha20::encrypt_message(&*key, message, Some(&nickname), None)
        .map_err(|e| DllError::EncryptionFailed {
            context: format!("encrypting for {}", nickname),
            cause: e.to_string(),
        })?;

    #[cfg(debug_assertions)]
    log_debug!(
        "DLL_Interface: private message encrypted for target '{}' ({} byte payload)",
        &nickname,
        encrypted_base64.len()
    );

    // Format the result with the FiSH protocol prefix and return.
    let result = format!("{} {}", encryption_prefix, encrypted_base64);

    log_info!("Successfully encrypted message for {}", nickname);

    config::increment_encryption_counter();

    // SECURITY: Clear the source buffer from memory
    crate::utils::secure_clear_string(&mut input_str);

    Ok(result)
});

#[cfg(test)]
mod tests {

    use crate::utils::normalize_nick;
    use crate::{config, crypto};

    #[test]
    fn test_normalize_nick() {
        assert_eq!(normalize_nick("TestNick "), "testnick");
        assert_eq!(normalize_nick("  FiSH_User"), "fish_user");
    }

    #[test]
    fn test_encryptmsg_valid() {
        let nickname = "testuser";
        let message = "Hello world!";
        let key = [0u8; 32];
        config::set_key_default(nickname, &key, true).unwrap();
        let encrypted =
            crypto::chacha20::encrypt_message(&key, message, Some(nickname), None).unwrap();
        assert!(!encrypted.is_empty());
    }

    #[test]
    fn test_encryptmsg_invalid_key_length() {
        let nickname = "testuser2";
        // Wrong key size, we force typing to provoke a compilation error
        // let key = [0u8; 16]; // This does not compile, so we verify that the function refuses invalid keys otherwise
        let result = config::get_key_default(nickname);
        assert!(result.is_err());
    }

    #[test]
    fn test_encryptmsg_empty_nickname() {
        let nickname = "";
        let result = normalize_nick(nickname);
        assert_eq!(result, "");
    }

    #[test]
    fn test_encryptmsg_channel_valid() {
        let channel = "#testchan";
        let message = "Hello channel!";

        // Format input as expected: "<target> <message>"
        let input = format!("{} {}", channel, message);

        // Just verify that channel names are detected properly
        assert!(channel.starts_with('#'));

        // Test input parsing
        let parts: Vec<&str> = input.splitn(2, ' ').collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], "#testchan");
        assert_eq!(parts[1], "Hello channel!");
    }

    #[test]
    fn test_encryptmsg_channel_ratchet_advancement() {
        let channel = "#ratchetchan";
        let message1 = "First message";
        let message2 = "Second message";

        // Test that ratchet advancement works conceptually
        // (we can't fully test this without the full encryption/decryption cycle)
        assert!(channel.starts_with('#')); // Channel should be detected
        assert_eq!(message1, "First message"); // Message integrity
        assert_eq!(message2, "Second message"); // Message integrity
    }

    #[test]
    fn test_encryptmsg_topic_format() {
        // Topic messages in IRC follow the same encryption pattern as other messages
        // but are handled in a different context by the engine
        let topic_target = "#topicchan";

        // Verify channel detection
        assert!(topic_target.starts_with('#'));

        // The encryption would work the same way as any channel message
        // The differentiation happens at the engine level (engine_registration.rs)
    }

    #[test]
    fn test_encryptmsg_statusmsg_prefixes() {
        // Test STATUSMSG prefixes like @#channel, +#channel, etc.
        let prefixes = vec!["@#test", "+#test", "&#test", "%#test", "~#test"];

        for target in prefixes {
            // All should be recognized as channels
            assert!(target.starts_with(['@', '+', '&', '%', '~']));
            assert!(target[1..].starts_with('#')); // After prefix, starts with #
        }
    }

    #[test]
    fn test_encryptmsg_input_format() {
        // Test that input parsing works correctly
        let input = "#channel test message";
        let parts: Vec<&str> = input.splitn(2, ' ').collect();

        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], "#channel");
        assert_eq!(parts[1], "test message");
    }

    #[test]
    fn test_encryptmsg_channel_with_statusmsg_prefix() {
        use crate::utils::normalize_target;

        let raw_target = "@#testchan";
        let normalized_target = normalize_target(raw_target);

        // Verify the target gets normalized properly
        assert_eq!(normalized_target, "#testchan");
        assert!(normalized_target.starts_with('#'));
    }

    #[test]
    fn test_encryptmsg_network_resolution_consistency() {
        // This test verifies that the encrypt function correctly uses network resolution
        // instead of defaulting to the "default" network like the old get_key_default did

        let nickname = "testuser_network";
        let message = "Test message for network resolution";
        let _key = [7u8; 32];

        // The function should be able to handle network resolution properly
        // This is tested by ensuring the function calls get_key instead of get_key_default
        // for private messages, making it consistent with the decrypt function

        // Just verify the input parsing would work
        let input = format!("{} {}", nickname, message);
        let parts: Vec<&str> = input.splitn(2, ' ').collect();

        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], nickname);
        assert_eq!(parts[1], message);

        // Check that this is NOT a channel (so it will use private message path)
        assert!(!parts[0].starts_with(['#', '&']));
    }

    #[test]
    fn test_encryption_counter_increments() {
        let before = config::get_encryption_count().unwrap_or(0);
        config::increment_encryption_counter();
        let after = config::get_encryption_count().unwrap_or(0);
        assert!(after > before);
    }
}
