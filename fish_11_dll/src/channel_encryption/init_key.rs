use std::ffi::{c_char, c_int};

use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, config, crypto, dll_function_identifier};

dll_function_identifier!(FiSH11_InitChannelKey, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let args: Vec<&str> = input.split_whitespace().collect();

    if args.len() < 2 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "Usage: <#channel> <nick1> [nick2] ...".to_string(),
        });
    }

    let channel_name = args[0];
    let members = &args[1..];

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

    // 3. All recipients are ready: store the channel key and ratchet state
    //    atomically (single CONFIG write lock).
    config::channel_keys::set_channel_key_and_ratchet(channel_name, &channel_key)?;

    // 4. Return all commands for mIRC to execute, plus a confirmation line.
    //    The count is captured before pushing the confirmation itself.
    let distributed_count = commands.len();
    commands.push(format!(
        "[KEY] Channel key for {} generated and distributed to {} member(s)",
        channel_name, distributed_count
    ));

    Ok(commands.join(" | "))
});
