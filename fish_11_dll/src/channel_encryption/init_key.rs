use std::ffi::{c_char, c_int};

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::{DllError, DllResult};
use crate::{buffer_utils, config, crypto, dll_function_identifier, log_info};

/// Generates a fresh channel key, wraps it for every listed member and returns
/// the mIRC `/notice` commands that distribute it.
///
/// Both the initial keying (`FiSH11_InitChannelKey`) and re-keying
/// (`FiSH11_RekeyChannel`) share this code: cryptographically the two
/// operations are identical, only the preconditions and the feedback differ.
///
/// The channel key and its ratchet state are only stored once every listed
/// member has a pre-shared key, so a failure never leaves partial channel
/// state behind.
fn distribute_channel_key(input: &str, rekey: bool) -> DllResult<String> {
    let args: Vec<&str> = input.split_whitespace().collect();

    if args.len() < 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "Usage: <#channel> <nick1> [nick2] ...".to_string(),
        });
    }

    let channel_name = args[0];
    let members = &args[1..];

    if !channel_name.starts_with('#') && !channel_name.starts_with('&') {
        return Err(DllError::InvalidInput {
            param: "channel".to_string(),
            reason: "Channel name must start with # or &".to_string(),
        });
    }

    // Re-keying rotates an existing channel key. Requiring one keeps the
    // semantics distinct from the initial setup and prevents a typo in the
    // channel name from silently installing a brand-new key.
    if rekey && !config::has_ratchet_channel_key(channel_name) {
        return Err(DllError::KeyNotFound(format!(
            "no channel key to re-key for {}. Use FiSH11_InitChannelKey first",
            channel_name
        )));
    }

    // Get the coordinator's own nickname from config
    let self_nick = config::get_fish11_config()?.nickname;

    if self_nick.is_empty() {
        return Err(DllError::ConfigError(
            "Nickname not set in configuration. Please set your nickname in the FiSH11 configuration."
                .to_string(),
        ));
    }

    // 1. Generate a fresh random 32-byte channel key
    let channel_key = crypto::generate_symmetric_key()?;

    // 2. Wrap the key for each member and build the NOTICE commands.
    //    Nothing is stored yet: a single missing pre-shared key aborts the
    //    whole command without leaving partial channel state behind.
    let mut commands = Vec::new();
    let mut failed_members = Vec::new();

    for member_nick in members {
        // Skip self (coordinator doesn't need to send to themselves)
        if *member_nick == self_nick {
            continue;
        }

        // Retrieve the pre-shared key with this member
        let shared_key: [u8; 32] = match config::get_key(member_nick, None) {
            Ok(shared_key_vec) => match shared_key_vec.as_slice().try_into() {
                Ok(key) => key,
                Err(_) => {
                    failed_members.push(*member_nick);
                    continue;
                }
            },
            Err(_) => {
                failed_members.push(*member_nick);
                continue;
            }
        };

        // Wrap with channel/coordinator binding (v2 format).
        let wrapped_key =
            crypto::wrap_key_with_context(&channel_key, &shared_key, channel_name, &self_nick)?;

        // Format: /notice <nick> :+FiSH-CEP-KEY <channel> <coordinator> <wrapped_key_b64>
        commands.push(format!(
            "/notice {} :+FiSH-CEP-KEY {} {} {}",
            member_nick, channel_name, self_nick, wrapped_key
        ));
    }

    // Abort before touching channel state if any member is missing a key.
    if !failed_members.is_empty() {
        let failed_list = failed_members.join(", ");
        return Err(DllError::ConfigError(format!(
            "Missing pre-shared keys for: {}. Please establish keys with these users first using /fish11_X25519_INIT",
            failed_list
        )));
    }

    // Abort if there is no valid recipient (all members were self).
    if commands.is_empty() {
        return Err(DllError::InvalidInput {
            param: "members".to_string(),
            reason: "No valid recipients (all members either lack pre-shared keys or are yourself)"
                .to_string(),
        });
    }

    // 3. All recipients are ready: store the channel key and reset the ratchet
    //    state atomically (single CONFIG write lock). A re-key starts a new
    //    epoch, so keys from the previous epoch are discarded.
    config::channel_keys::set_channel_key_and_ratchet(channel_name, &channel_key)?;

    // 4. Return all commands for mIRC to execute, plus a confirmation line.
    //    The count is captured before pushing the confirmation itself.
    let distributed_count = commands.len();
    if rekey {
        log_info!(
            "Channel key for {} re-generated and distributed to {} member(s)",
            channel_name,
            distributed_count
        );
        commands.push(format!(
            "[KEY] Channel key for {} re-generated and distributed to {} member(s)",
            channel_name, distributed_count
        ));
    } else {
        commands.push(format!(
            "[KEY] Channel key for {} generated and distributed to {} member(s)",
            channel_name, distributed_count
        ));
    }

    Ok(commands.join(" | "))
}

dll_function_identifier!(FiSH11_InitChannelKey, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    distribute_channel_key(&input, false)
});

dll_function_identifier!(FiSH11_RekeyChannel, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    distribute_channel_key(&input, true)
});

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::ptr;

    use super::*;
    use crate::dll_interface::MIRC_IDENTIFIER;

    use std::sync::Mutex;

    const CHAN: &str = "#rekey-unit-test";
    const PEER: &str = "RekeyPeer";

    // The configuration is process-global, so the re-key tests must not run
    // concurrently with each other (they share CHAN/PEER).
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn setup() -> String {
        let previous = config::get_fish11_config().expect("read fish11 config");
        let mut cfg = previous.clone();
        cfg.nickname = "RekeySelf".to_string();
        config::update_fish11_config(cfg).expect("store nickname");

        // Store the peer key on an explicit network and pin the mapping, so
        // the global "current network" used by other tests is left untouched.
        config::set_key(PEER, &[9u8; 32], Some("rekeynet"), true, false).expect("store peer key");
        config::set_network_for_nick(PEER, "rekeynet").expect("pin peer network");
        config::channel_keys::set_channel_key_and_ratchet(CHAN, &[5u8; 32])
            .expect("store channel key");

        previous.nickname
    }

    fn cleanup(previous_nickname: String) {
        let _ = config::remove_ratchet_channel_key(CHAN);
        let _ = config::delete_key(PEER, Some("rekeynet"));
        let mut cfg = config::get_fish11_config().expect("read fish11 config");
        cfg.nickname = previous_nickname;
        let _ = config::update_fish11_config(cfg);
    }

    fn call(
        f: unsafe extern "system" fn(
            crate::platform_types::HWND,
            crate::platform_types::HWND,
            *mut c_char,
            *mut c_char,
            BOOL,
            BOOL,
        ) -> c_int,
        input: &str,
        buffer_size: usize,
    ) -> (c_int, String) {
        let mut buffer = vec![0i8; buffer_size];

        if !input.is_empty() {
            let bytes = input.as_bytes();
            let copy_len = std::cmp::min(bytes.len(), buffer.len() - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    buffer.as_mut_ptr() as *mut u8,
                    copy_len,
                );
            }
        }

        let prev_size = crate::dll_interface::override_buffer_size_for_test(buffer_size);
        let result = unsafe {
            f(ptr::null_mut(), ptr::null_mut(), buffer.as_mut_ptr(), ptr::null_mut(), 0, 0)
        };
        crate::dll_interface::restore_buffer_size_for_test(prev_size);

        let c_str = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        (result, c_str.to_string_lossy().to_string())
    }

    fn call_rekey(input: &str, buffer_size: usize) -> (c_int, String) {
        call(FiSH11_RekeyChannel, input, buffer_size)
    }

    fn current_epoch() -> u64 {
        config::with_config(|cfg| {
            Ok(cfg.channel_ratchet_states.get(CHAN).map(|state| state.epoch).unwrap_or(u64::MAX))
        })
        .expect("read ratchet state")
    }

    #[test]
    fn rekey_rotates_key_resets_epoch_and_distributes() {
        let _guard = lock();
        let previous = setup();

        // Advance the ratchet so a reset is observable.
        config::state_management::ratchet_encrypt(CHAN, "advance").expect("advance ratchet");
        assert_eq!(current_epoch(), 1, "ratchet should have advanced");

        let (code, msg) = call_rekey(&format!("{} {}", CHAN, PEER), 4096);

        assert_eq!(code, MIRC_IDENTIFIER, "unexpected result: {}", msg);
        assert!(msg.contains("/notice"), "no distribution command: {}", msg);
        assert!(msg.contains(PEER), "peer missing from commands: {}", msg);
        assert!(
            msg.contains("re-generated and distributed"),
            "missing rekey confirmation: {}",
            msg
        );
        assert!(config::has_ratchet_channel_key(CHAN));
        assert_eq!(current_epoch(), 0, "re-key must start a new epoch");

        cleanup(previous);
    }

    #[test]
    fn rekey_without_existing_channel_key_is_rejected() {
        let _guard = lock();
        let previous = setup();
        config::remove_ratchet_channel_key(CHAN).expect("remove channel key");

        let (code, msg) = call_rekey(&format!("{} {}", CHAN, PEER), 1024);

        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(
            msg.to_lowercase().contains("no channel key to re-key"),
            "unexpected error: {}",
            msg
        );

        cleanup(previous);
    }

    #[test]
    fn rekey_rejects_missing_member_key_without_touching_state() {
        let _guard = lock();
        let previous = setup();
        let before_epoch = current_epoch();

        let (code, msg) = call_rekey(&format!("{} {} NoSuchPeer", CHAN, PEER), 4096);

        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(
            msg.contains("Missing pre-shared keys for: NoSuchPeer"),
            "unexpected error: {}",
            msg
        );
        // The existing key must be untouched when distribution cannot happen.
        assert_eq!(current_epoch(), before_epoch);

        cleanup(previous);
    }

    #[test]
    fn rekey_rejects_invalid_channel_name() {
        let _guard = lock();
        let previous = setup();

        let (code, msg) = call_rekey(&format!("notachannel {}", PEER), 1024);

        assert_eq!(code, MIRC_IDENTIFIER);
        assert!(msg.to_lowercase().contains("must start with # or &"), "{}", msg);

        cleanup(previous);
    }
}
