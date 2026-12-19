//! IRC bouncer (BNC) support helpers.
//!
//! Bouncers such as ZNC or psyBNC replay scrollback and may decorate the
//! replayed text with timestamps or a wrapper such as
//! `Thu Dec 27 20:52:38 :(nick!ident@host) +OK ...`.
//!
//! FiSH decryption expects the encrypted payload at the start of the message,
//! so those decorations make replayed messages undecryptable. This module
//! detects known bouncers and normalizes replayed lines back to
//! `<nick> <payload>`.

/// Known bouncer families, based on the server name mIRC connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BouncerKind {
    None,
    Znc,
    PsyBnc,
    Generic,
}

impl BouncerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BouncerKind::None => "none",
            BouncerKind::Znc => "znc",
            BouncerKind::PsyBnc => "psybnc",
            BouncerKind::Generic => "bnc",
        }
    }
}

/// Detects a bouncer from the server name mIRC is connected to.
pub fn detect_bouncer(server: &str) -> BouncerKind {
    let server = server.to_ascii_lowercase();
    if server.contains("znc") {
        BouncerKind::Znc
    } else if server.contains("psybnc") {
        BouncerKind::PsyBnc
    } else if server.contains("bouncer") || server.contains("bnc") {
        BouncerKind::Generic
    } else {
        BouncerKind::None
    }
}

/// A replayed line split back into its meaningful parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPlayback {
    /// Real sender, when the replay wrapper carries it.
    pub nick: Option<String>,
    /// Encrypted payload, with BNC decorations removed.
    pub payload: String,
    /// Timestamp that was attached to the replayed line, if any.
    pub timestamp: Option<String>,
    /// psyBNC multi-network prefix (for example `lk~`), if any.
    pub network_prefix: Option<String>,
}

/// Returns true when `payload` starts with something FiSH knows how to decrypt.
fn is_fish_payload(payload: &str, encryption_prefix: &str) -> bool {
    let payload = payload.trim_start();
    if !encryption_prefix.is_empty() && payload.starts_with(encryption_prefix) {
        return true;
    }
    payload.starts_with("+FiSH")
        || payload.starts_with("+OK")
        || payload.starts_with("mcps ")
        || payload.starts_with("+FCEP")
        || payload.starts_with("+FiSH-CEP")
}

/// Matches `HH:MM` and `HH:MM:SS`.
fn looks_like_time(value: &str) -> bool {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return false;
    }
    parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Removes a trailing `[HH:MM:SS]` or `HH:MM:SS` decoration added by a BNC.
fn strip_trailing_timestamp(payload: &str) -> (String, Option<String>) {
    let trimmed = payload.trim_end();

    if trimmed.ends_with(']') {
        if let Some(open) = trimmed.rfind('[') {
            let stamp = &trimmed[open + 1..trimmed.len() - 1];
            if looks_like_time(stamp) {
                return (trimmed[..open].trim_end().to_string(), Some(stamp.to_string()));
            }
        }
    }

    if let Some((head, last)) = trimmed.rsplit_once(' ') {
        if looks_like_time(last) {
            return (head.trim_end().to_string(), Some(last.to_string()));
        }
    }

    (trimmed.to_string(), None)
}

/// psyBNC playback wrapper:
/// `[network~]Thu Dec 27 20:52:38 :(nick!ident@host) +OK encrypted`
fn parse_psybnc(line: &str, encryption_prefix: &str) -> Option<NormalizedPlayback> {
    let contact_start = line.find(" :(")? + 3;
    let contact_end = line[contact_start..].find(") ")? + contact_start;
    let contact = &line[contact_start..contact_end];
    let raw_payload = line[contact_end + 2..].trim();

    let stamp_and_network = line[..contact_start - 3].trim();
    if stamp_and_network.is_empty() {
        return None;
    }

    // psyBNC multi-network prefixes look like `lk~` or `ef'`.
    let (network_prefix, timestamp) = match stamp_and_network.find(['~', '\'']) {
        Some(pos) => (
            Some(stamp_and_network[..=pos].to_string()),
            stamp_and_network[pos + 1..].trim().to_string(),
        ),
        None => (None, stamp_and_network.to_string()),
    };

    let (payload, trailing) = strip_trailing_timestamp(raw_payload);
    if !is_fish_payload(&payload, encryption_prefix) {
        return None;
    }

    let nick = contact.split('!').next().unwrap_or(contact).trim();
    if nick.is_empty() {
        return None;
    }

    Some(NormalizedPlayback {
        nick: Some(nick.to_string()),
        payload,
        timestamp: Some(timestamp).filter(|t| !t.is_empty()).or(trailing),
        network_prefix,
    })
}

/// Generic replay decorations:
/// `[HH:MM:SS] <nick> payload`, `HH:MM:SS payload`, `[12:34] payload`.
fn parse_generic(line: &str, encryption_prefix: &str) -> Option<NormalizedPlayback> {
    let line = line.trim_start();

    let (timestamp, rest) = if let Some(rest) = line.strip_prefix('[') {
        let end = rest.find(']')?;
        let stamp = &rest[..end];
        if !stamp.contains(':') {
            return None;
        }
        (stamp.to_string(), rest[end + 1..].trim_start())
    } else {
        let (token, rest) = line.split_once(' ')?;
        if !looks_like_time(token) {
            return None;
        }
        (token.to_string(), rest.trim_start())
    };

    let (nick, rest) = if let Some(rest) = rest.strip_prefix('<') {
        let end = rest.find('>')?;
        (Some(rest[..end].to_string()), rest[end + 1..].trim_start())
    } else {
        (None, rest)
    };

    let (payload, trailing) = strip_trailing_timestamp(rest);
    if !is_fish_payload(&payload, encryption_prefix) {
        return None;
    }

    Some(NormalizedPlayback {
        nick,
        payload,
        timestamp: Some(timestamp).or(trailing),
        network_prefix: None,
    })
}

/// Normalizes a replayed BNC line. Returns `None` when the line is not a
/// recognizable replay decoration around a FiSH payload.
pub fn normalize_playback(line: &str, encryption_prefix: &str) -> Option<NormalizedPlayback> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }

    if line.contains(" :(") {
        if let Some(parsed) = parse_psybnc(line, encryption_prefix) {
            return Some(parsed);
        }
    }

    parse_generic(line, encryption_prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "+FiSH";

    #[test]
    fn detects_known_bouncers() {
        assert_eq!(detect_bouncer("znc.example.org"), BouncerKind::Znc);
        assert_eq!(detect_bouncer("psybnc.local"), BouncerKind::PsyBnc);
        assert_eq!(detect_bouncer("my.bouncer.net"), BouncerKind::Generic);
        assert_eq!(detect_bouncer("irc.libera.chat"), BouncerKind::None);
    }

    #[test]
    fn parses_psybnc_playback_with_network_prefix() {
        let line = "lk~Thu Nov 29 00:01:43 :(TestB!ident@host) +OK abcdef";
        let parsed = normalize_playback(line, PREFIX).expect("psybnc playback");
        assert_eq!(parsed.nick.as_deref(), Some("TestB"));
        assert_eq!(parsed.payload, "+OK abcdef");
        assert_eq!(parsed.network_prefix.as_deref(), Some("lk~"));
        assert_eq!(parsed.timestamp.as_deref(), Some("Thu Nov 29 00:01:43"));
    }

    #[test]
    fn parses_psybnc_playback_without_network_prefix() {
        let line = "Thu Dec 27 20:52:38 :(nick!ident@host) +FiSH payload";
        let parsed = normalize_playback(line, PREFIX).expect("psybnc playback");
        assert_eq!(parsed.nick.as_deref(), Some("nick"));
        assert_eq!(parsed.payload, "+FiSH payload");
        assert_eq!(parsed.network_prefix, None);
    }

    #[test]
    fn strips_leading_bracket_timestamp_and_nick() {
        let parsed = normalize_playback("[12:34:56] <TestB> +FiSH abc", PREFIX).expect("generic");
        assert_eq!(parsed.nick.as_deref(), Some("TestB"));
        assert_eq!(parsed.payload, "+FiSH abc");
        assert_eq!(parsed.timestamp.as_deref(), Some("12:34:56"));
    }

    #[test]
    fn strips_bare_leading_timestamp() {
        let parsed = normalize_playback("12:34 +FiSH abc", PREFIX).expect("generic");
        assert_eq!(parsed.nick, None);
        assert_eq!(parsed.payload, "+FiSH abc");
    }

    #[test]
    fn strips_trailing_timestamp() {
        let parsed =
            normalize_playback("[12:34:56] +FiSH abc [12:34:57]", PREFIX).expect("generic");
        assert_eq!(parsed.payload, "+FiSH abc");
        assert_eq!(parsed.timestamp.as_deref(), Some("12:34:56"));
    }

    #[test]
    fn accepts_custom_encryption_prefix() {
        let parsed = normalize_playback("[12:34] <bob> +ENC abc", "+ENC").expect("generic");
        assert_eq!(parsed.payload, "+ENC abc");
    }

    #[test]
    fn ignores_plain_playback_lines() {
        assert_eq!(normalize_playback("[12:34] <bob> hello there", PREFIX), None);
        assert_eq!(normalize_playback("just a normal message", PREFIX), None);
        assert_eq!(normalize_playback("", PREFIX), None);
    }
}
