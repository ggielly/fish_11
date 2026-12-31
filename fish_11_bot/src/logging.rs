//! File logger writing to `<exe_dir>/log/`.
//!
//! Creates `bot-YYYYMMDD.log` for system events and
//! `channel-<name>-YYYYMMDD.log` for channel traffic.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Local;
#[cfg(not(debug_assertions))]
use sha2::{Digest, Sha256};

#[cfg(debug_assertions)]
pub fn redact_ident(value: impl std::fmt::Display) -> String {
    value.to_string()
}

#[cfg(not(debug_assertions))]
pub fn redact_ident(_value: impl std::fmt::Display) -> String {
    "[redacted]".to_string()
}


pub struct Logger {
    dir: PathBuf,
    console: bool,
    lock: Mutex<()>,
}

impl Logger {
    pub fn new(dir: PathBuf, console: bool) -> Result<Self, String> {
        fs::create_dir_all(&dir).map_err(|e| format!("create log dir {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { dir, console, lock: Mutex::new(()) })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn timestamp() -> (String, String) {
        let now = Local::now();
        (now.format("%Y-%m-%d %H:%M:%S").to_string(), now.format("%Y%m%d").to_string())
    }

    fn append(&self, file: &str, line: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let ts = Self::timestamp().0;
        let full = format!("[{ts}] {line}\n");
        let full = fish_11_core::logging::security::mask_release_sensitive(&full);
        let path = self.dir.join(file);
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut f) = options.open(&path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            let _ = f.write_all(full.as_bytes());
        }
        if self.console {
            eprint!("{full}");
        }
    }

    /// System event (connection, bot lifecycle, cluster, FCEP-2).
    pub fn system(&self, message: impl AsRef<str>) {
        let (_, day) = Self::timestamp();
        self.append(&format!("bot-{day}.log"), message.as_ref());
    }

    /// Channel message or event.
    pub fn channel(&self, channel: &str, message: impl AsRef<str>) {
        let (_, day) = Self::timestamp();
        self.append(&format!("channel-{}-{day}.log", channel_log_id(channel)), message.as_ref());
    }
}

fn channel_log_id(channel: &str) -> String {
    #[cfg(debug_assertions)]
    {
        sanitize(channel)
    }
    #[cfg(not(debug_assertions))]
    {
        let digest = Sha256::digest(channel.as_bytes());
        digest.iter().take(8).map(|b| format!("{:02x}", b)).collect()
    }
}

#[cfg(debug_assertions)]
fn sanitize(name: &str) -> String {
    name.trim_start_matches(['#', '&'])
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

#[cfg(not(debug_assertions))]
fn sanitize(name: &str) -> String {
    let _ = name;
    String::new()
}

/// Read the last `n` lines of a file (helper for `.logs` command / tests).
pub fn tail(path: &Path, n: usize) -> Vec<String> {
    let content = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = content.lines().collect();
    lines[lines.len().saturating_sub(n)..].iter().map(|s| s.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_system_and_channel_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let logger = Logger::new(tmp.path().join("log"), false).unwrap();
        logger.system("bot started");
        logger.channel("#test", "<bob> hello");
        let sys = tail(
            &tmp.path().join("log").join(format!("bot-{}.log", Local::now().format("%Y%m%d"))),
            5,
        );
        assert!(sys.iter().any(|l| l.contains("bot started")));
        let chan = tail(
            &tmp.path()
                .join("log")
                .join(format!("channel-test-{}.log", Local::now().format("%Y%m%d"))),
            5,
        );
        assert!(chan.iter().any(|l| l.contains("<bob> hello")));
    }

    #[test]
    fn sanitize_channel_name() {
        assert_eq!(sanitize("#my/chan"), "my_chan");
    }
}
