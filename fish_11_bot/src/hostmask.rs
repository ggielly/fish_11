//! Hostmask and wildcard matching (eggdrop-like user recognition).

/// Case-insensitive wildcard match supporting `*` and `?`.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Build the `nick!user@host` mask from an IRC prefix.
pub fn host_from_prefix(prefix: &str) -> Option<(String, String)> {
    let nick = prefix.split('!').next()?.to_string();
    let full = prefix.to_string();
    Some((nick, full))
}

/// True if any configured hostmask matches `prefix` (`nick!user@host`).
pub fn matches_any(masks: &[String], prefix: &str) -> bool {
    masks.iter().any(|m| wildcard_match(m, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_basics() {
        assert!(wildcard_match("*!*@localhost", "bob!user@localhost"));
        assert!(wildcard_match("*!*@*.example.org", "bob!u@a.example.org"));
        assert!(!wildcard_match("*!*@localhost", "bob!u@evil.net"));
        assert!(wildcard_match("b?b!*@*", "BOB!x@y"));
        assert!(wildcard_match("*", "anything"));
        assert!(!wildcard_match("abc", "abcd"));
    }

    #[test]
    fn hostmask_extract() {
        let (nick, full) = host_from_prefix("Alice!u@host").unwrap();
        assert_eq!(nick, "Alice");
        assert_eq!(full, "Alice!u@host");
    }
}
