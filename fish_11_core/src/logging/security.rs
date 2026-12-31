use lazy_static::lazy_static;
use regex::Regex;

/// Redact a nickname, channel, address, path or identifier from logs.
///
/// Debug builds keep the value for troubleshooting; release builds replace
/// it before it reaches any log sink.
#[cfg(debug_assertions)]
pub fn redact_ident(value: impl std::fmt::Display) -> String {
    value.to_string()
}

#[cfg(not(debug_assertions))]
pub fn redact_ident(_value: impl std::fmt::Display) -> String {
    "[redacted]".to_string()
}

/// Release-only defense in depth: remove channels, paths, IP addresses and
/// opaque identifiers from a log message.
#[cfg_attr(debug_assertions, allow(dead_code))]
fn mask_release_sensitive_inner(input: &str) -> String {
    lazy_static! {
        static ref CHANNEL_PATTERN: Regex =
            Regex::new(r#"(^|[\s'\"(\[{,;])[#&][^\s'\")\]},;]+"#).unwrap();
        static ref WIN_PATH: Regex =
            Regex::new(r#"[A-Za-z]:[\\/][^\s'\")\]},;]+"#).unwrap();
        static ref UNC_PATH: Regex = Regex::new(r#"\\\\[^\s'\")\]},;]+"#).unwrap();
        static ref UNIX_PATH: Regex =
            Regex::new(r#"(^|[\s'\"(:=])(/(?:[^\s/'\")]+/)+[^\s'\")]*)"#).unwrap();
        static ref IPV4_PATTERN: Regex = Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\b"
        )
        .unwrap();
        static ref IPV6_BRACKET: Regex = Regex::new(r"\[[0-9A-Fa-f:]+\](?::\d+)?").unwrap();
        static ref IPV6: Regex =
            Regex::new(r"\b(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{0,4}\b").unwrap();
        static ref HEX_ID: Regex = Regex::new(r"\b[0-9A-Fa-f]{16,}\b").unwrap();
        static ref B64_ID: Regex = Regex::new(r"\b[A-Za-z0-9_-]{20,}={0,2}\b").unwrap();
    }
    let result = CHANNEL_PATTERN.replace_all(input, "${1}[redacted]").to_string();
    let result = WIN_PATH.replace_all(&result, "[redacted]").to_string();
    let result = UNC_PATH.replace_all(&result, "[redacted]").to_string();
    let result = UNIX_PATH.replace_all(&result, "${1}[redacted]").to_string();
    let result = IPV4_PATTERN.replace_all(&result, "[redacted]").to_string();
    let result = IPV6_BRACKET.replace_all(&result, "[redacted]").to_string();
    let result = IPV6.replace_all(&result, "[redacted]").to_string();
    let result = HEX_ID.replace_all(&result, "[redacted]").to_string();
    B64_ID.replace_all(&result, "[redacted]").to_string()
}

#[cfg(not(debug_assertions))]
pub fn mask_release_sensitive(input: &str) -> String {
    mask_release_sensitive_inner(input)
}

#[cfg(debug_assertions)]
pub fn mask_release_sensitive(input: &str) -> String {
    input.to_string()
}


/// Masks sensitive information in log messages
pub fn mask_sensitive_data(input: &str) -> String {
    // Use a single buffer to avoid multiple allocations
    // Process all patterns in one pass for better performance

    // First pass: mask X25519 keys
    let mut result = mask_x25519_keys(input);

    // Second pass: mask IP addresses
    result = mask_ip_addresses(&result);

    // Third pass: mask potential keys
    result = mask_potential_keys(&result);

    // Fourth pass: <redacted> bearer tokens
    result = mask_bearer_tokens(&result);

    // Fifth pass: <redacted> long hex secrets
    result = mask_hex_secrets(&result);

    result
}

fn mask_x25519_keys(input: &str) -> String {
    lazy_static! {
        // More precise pattern for X25519 public keys
        // - Exactly 43 base64 characters (32 bytes encoded)
        // - Optional padding (0-2 = signs)
        // - Word boundaries to avoid matching substrings
        static ref X25519_PATTERN: Regex = Regex::new(r"\b[A-Za-z0-9+/_-]{43}={0,2}\b").unwrap();
    }

    X25519_PATTERN
        .replace_all(input, |caps: &regex::Captures| {
            let matched = caps.get(0).unwrap().as_str();
            // Additional validation: X25519 keys should be valid base64
            if is_valid_base64(matched) {
                "X25519_KEY_REDACTED".to_string()
            } else {
                matched.to_string() // Not a valid key, leave as-is
            }
        })
        .to_string()
}

/// Validate that a string is valid base64
fn is_valid_base64(input: &str) -> bool {
    // Check if the string (without padding) is valid base64
    let base64_chars = input.trim_end_matches('=');
    if base64_chars.len() != 43 && base64_chars.len() != 44 {
        return false;
    }

    // Check that all characters are valid base64 or base64url
    base64_chars
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_'))
}

fn mask_ip_addresses(input: &str) -> String {
    lazy_static! {
        // IPv4 pattern - more comprehensive
        static ref IP_PATTERN: Regex = Regex::new(r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\b").unwrap();
    }

    IP_PATTERN.replace_all(input, "IP_REDACTED").to_string()
}

fn mask_potential_keys(input: &str) -> String {
    lazy_static! {
        // Match key/token/secret/password assignments including short values
        // and optionally quoted values: `password=hunter2`, `key: "..."`.
        static ref KEY_PATTERN: Regex = Regex::new(
            r#"(?i)\b(key|token|secret|password|passphrase|master[_-]?key)\b\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s"',;]+)"#
        )
        .unwrap();
    }

    KEY_PATTERN
        .replace_all(input, |caps: &regex::Captures| {
            if let Some(prefix) = caps.get(1) {
                format!("{}=REDACTED_VALUE", prefix.as_str())
            } else {
                // Fallback if capture groups don't match as expected
                "REDACTED_KEY_VALUE".to_string()
            }
        })
        .to_string()
}

fn mask_bearer_tokens(input: &str) -> String {
    lazy_static! {
        static ref BEARER_PATTERN: Regex = Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").unwrap();
    }

    BEARER_PATTERN.replace_all(input, "Bearer REDACTED").to_string()
}

fn mask_hex_secrets(input: &str) -> String {
    lazy_static! {
        static ref HEX_SECRET_PATTERN: Regex = Regex::new(r"\b[0-9a-fA-F]{64,}\b").unwrap();
    }

    HEX_SECRET_PATTERN.replace_all(input, "HEX_SECRET_REDACTED").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_x25519_keys() {
        let input = "Key: 3R6TSmBAdNS7Ek2NtfmjL2ocxntj5KlZsceiKjDeGZU=";
        let result = mask_x25519_keys(input);
        assert!(result.contains("X25519_KEY_REDACTED"));
    }

    #[test]
    fn test_mask_ip_addresses() {
        let input = "Connection from 192.168.1.1";
        let result = mask_ip_addresses(input);
        assert!(result.contains("IP_REDACTED"));
    }

    #[test]
    fn test_mask_assignments_tokens_and_hex() {
        let input = "password=hunter2 token: \"abc123\" Authorization: Bearer abcdef0123456789 key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let result = mask_sensitive_data(input);
        assert!(!result.contains("hunter2"));
        assert!(!result.contains("abc123"));
        assert!(!result.contains("abcdef0123456789"));
        assert!(!result.contains("0011223344556677"));
        assert!(result.contains("REDACTED"));
    }



    #[test]
    fn test_release_sanitizer_masks_paths_ips_ids_and_channels() {
        let input = "ch #secret from 10.1.2.3:6667 id 0123456789abcdef0123456789abcdef b64 AbCdEfGhIjKlMnOpQrStUv file /home/alice/fish.log win C:\\Users\\alice\\fish.ini";
        let out = mask_release_sensitive_inner(input);
        assert!(!out.contains("#secret"));
        assert!(!out.contains("10.1.2.3"));
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(!out.contains("AbCdEfGhIjKlMnOpQrStUv"));
        assert!(!out.contains("/home/alice"));
        assert!(!out.contains("C:\\Users"));
        assert!(out.contains("[redacted]"));
    }
}
