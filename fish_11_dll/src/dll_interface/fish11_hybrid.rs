//! HKX-1 (hybrid X25519 + ML-KEM-768) key exchange DLL exports.
//!
//! Both exports speak the mIRC convention used by the rest of the key
//! exchange scripts: the returned string is a ` | `-separated list where
//! parts starting with `/notice ` are executed and the remaining parts are
//! plain status messages. Incomplete fragments yield an empty string so the
//! script displays nothing.

use crate::error::FishError;
use crate::kex::session::{self, Outcome};
use crate::unified_error::{DllError, DllResult};
use crate::utils::{normalize_nick, normalize_target};
use crate::{buffer_utils, dll_function_identifier};

/// Network the current exchange is bound to.
fn current_network() -> String {
    crate::get_current_network().unwrap_or_else(|| "default".to_string())
}

/// Map a session-layer error onto the unified DLL error type.
fn map_session_error(error: FishError) -> DllError {
    match error {
        FishError::InvalidInput(reason) => {
            DllError::InvalidInput { param: "hybrid".to_string(), reason }
        }
        FishError::CryptoError(reason) => DllError::KeyExchangeFailed(reason),
        FishError::DuplicateEntry(reason) => DllError::KeyExchangeFailed(reason),
        FishError::KeyExpired(nickname) => DllError::KeyExpired { nickname },
        FishError::ConfigError(reason) => DllError::ConfigMalformed(reason),
        FishError::InvalidNetworkName(network) => DllError::InvalidNetwork(network),
        other => DllError::from(other),
    }
}

/// Strict nickname validation for the local entry point (RFC 1459 set).
fn validate_nick(nick: &str) -> DllResult<()> {
    use crate::dll_interface::NICK_VALIDATOR;

    if nick.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }
    if !NICK_VALIDATOR.is_match(nick) {
        return Err(DllError::InvalidInput {
            param: "nickname".to_string(),
            reason: "must be 1-16 chars, start with a letter/special, contain only IRC nickname characters"
                .to_string(),
        });
    }
    Ok(())
}

/// Render wire lines as `/notice <nick> :<line>` mIRC commands.
fn notice_parts(nick: &str, lines: Vec<String>) -> Vec<String> {
    lines.into_iter().map(|line| format!("/notice {} :{}", nick, line)).collect()
}

dll_function_identifier!(FiSH11_HybridInit, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let normalized_input = normalize_target(input.trim());
    let nickname = normalize_nick(normalized_input);
    validate_nick(&nickname)?;

    let network = current_network();
    let lines = session::start_exchange(&nickname, &network).map_err(map_session_error)?;

    let mut parts = notice_parts(&nickname, lines);
    // Final plain status part (no leading '/'): the script echoes it.
    parts.push(format!("HKX-1: probing {} (X25519 + ML-KEM-768)...", nickname));

    // '~' rather than '|': mIRC treats '|' as a command separator, which
    // corrupts any value containing it once it is substituted in a script line.
    Ok(parts.join(" ~ "))
});

dll_function_identifier!(FiSH11_KexNext, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let nickname = normalize_nick(normalize_target(input.trim()));
    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }

    // mIRC caps one $dll result at 900 bytes, so multi-fragment objects are
    // handed out one wire line at a time through this function.
    let network = current_network();
    match session::next_outgoing(&nickname, &network) {
        Some(line) => Ok(format!("/notice {} :{}", nickname, line)),
        None => Ok(String::new()),
    }
});

dll_function_identifier!(FiSH11_KexReceive, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };

    // Input is "<nickname> <full notice text>". The nickname comes from
    // mIRC's $nick, so only emptiness is enforced here: refusing fragments
    // because of an unusual but legal IRC nickname would break interop.
    let (nickname_raw, notice) = input
        .split_once(char::is_whitespace)
        .ok_or_else(|| DllError::MissingParameter("notice text".to_string()))?;
    let nickname = normalize_nick(nickname_raw);
    let notice = notice.trim();
    if nickname.is_empty() {
        return Err(DllError::MissingParameter("nickname".to_string()));
    }
    if notice.is_empty() {
        return Err(DllError::MissingParameter("notice text".to_string()));
    }

    let network = current_network();
    let outcome = session::handle_line(&nickname, &network, notice).map_err(map_session_error)?;

    let result = match outcome {
        // Fragmented object still incomplete: display nothing.
        Outcome::Incomplete | Outcome::Nothing => String::new(),
        Outcome::Lines(lines) => notice_parts(&nickname, lines).join(" ~ "),
        Outcome::Status(status) => status,
    };

    Ok(result)
});
