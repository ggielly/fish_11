//! TOML configuration loaded from next to the executable.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub bot: BotConfig,
    pub owner: OwnerConfig,
    pub cluster: ClusterConfig,
    pub logger: LogConfig,
    pub fcep2: Fcep2Config,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bot: BotConfig::default(),
            owner: OwnerConfig::default(),
            cluster: ClusterConfig::default(),
            logger: LogConfig::default(),
            fcep2: Fcep2Config::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct BotConfig {
    pub nickname: String,
    pub alt_nicks: Vec<String>,
    pub username: String,
    pub realname: String,
    pub server: String,
    pub port: u16,
    pub password: Option<String>,
    pub channels: Vec<String>,
    pub reconnect_delay_secs: u64,
    pub max_reconnect_delay_secs: u64,
    pub auto_rejoin: bool,
    /// Hostmasks allowed to auto-op when they join a channel.
    pub auto_op: Vec<String>,
    /// Optional prefix for bot commands (default ".").
    pub command_prefix: String,
}

impl Default for BotConfig {
    fn default() -> Self {
        Self {
            nickname: "fishbot".to_string(),
            alt_nicks: vec!["fishbot_".to_string(), "fishbot__".to_string()],
            username: "fishbot".to_string(),
            realname: "FiSH-11 FCEP-2 Bot".to_string(),
            server: "127.0.0.1".to_string(),
            port: 6667,
            password: None,
            channels: Vec::new(),
            reconnect_delay_secs: 5,
            max_reconnect_delay_secs: 300,
            auto_rejoin: true,
            auto_op: Vec::new(),
            command_prefix: ".".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct OwnerConfig {
    /// Hostmasks of bot owners, e.g. `*!*@example.org`.
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ClusterConfig {
    pub enabled: bool,
    /// Shared cluster name: only bots with the same name and secret pair.
    pub name: String,
    /// Shared secret used to authenticate HELLO / PING frames.
    pub secret: String,
    /// Consider a peer gone after this many seconds without a heartbeat.
    pub peer_timeout_secs: u64,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "fishbot".to_string(),
            secret: String::new(),
            peer_timeout_secs: 90,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LogConfig {
    /// Log directory, relative to the executable directory.
    pub dir: String,
    /// Write logs to stderr as well.
    pub console: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { dir: "log".to_string(), console: false }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Fcep2Config {
    pub enabled: bool,
    /// Directory (relative to the executable) for the encrypted MLS database
    /// and device identity.
    pub data_dir: String,
    /// Secret used to encrypt local MLS state. Minimum 16 bytes.
    pub data_key: String,
    /// Number of KeyPackages kept in the pool.
    pub keypackages: usize,
    /// Channels on which the bot automatically creates/joins an MLS group
    /// when another cluster peer advertises a KeyPackage.
    pub auto_channels: Vec<String>,
}

impl Default for Fcep2Config {
    fn default() -> Self {
        Self {
            enabled: false,
            data_dir: "data".to_string(),
            data_key: String::new(),
            keypackages: 10,
            auto_channels: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let cfg: Config = toml::from_str(&text).map_err(|e| format!("parse TOML: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.bot.nickname.trim().is_empty() {
            return Err("bot.nickname must not be empty".to_string());
        }
        if self.bot.server.trim().is_empty() {
            return Err("bot.server must not be empty".to_string());
        }
        if self.cluster.enabled && (self.cluster.secret.len() < 8 || self.cluster.name.is_empty()) {
            return Err(
                "cluster.secret must be at least 8 characters and cluster.name non-empty".to_string(),
            );
        }
        if self.fcep2.enabled && self.fcep2.data_key.len() < 16 {
            return Err("fcep2.data_key must be at least 16 characters".to_string());
        }
        Ok(())
    }

    /// Path of the default config: `fish_11_bot.toml` next to the executable.
    pub fn default_path() -> PathBuf {
        exe_dir().join("fish_11_bot.toml")
    }
}

/// Directory containing the running executable (fallback: current dir).
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Resolve a path from the config relative to the executable directory.
pub fn resolve_dir(base: &Path, value: &str) -> PathBuf {
    let p = Path::new(value);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_config() {
        let cfg: Config = toml::from_str(
            r##"
[bot]
nickname = "bob"
server = "irc.example.net"
port = 6667
channels = ["#a", "#b"]

[cluster]
enabled = true
name = "farm"
secret = "supersecret"
"##,
        )
        .unwrap();
        assert_eq!(cfg.bot.nickname, "bob");
        assert_eq!(cfg.bot.channels, vec!["#a", "#b"]);
        assert!(cfg.cluster.enabled);
        assert_eq!(cfg.logger.dir, "log");
        cfg.validate().unwrap();
    }

    #[test]
    fn invalid_cluster_secret_rejected() {
        let mut cfg = Config::default();
        cfg.cluster.enabled = true;
        cfg.cluster.name = "farm".into();
        cfg.cluster.secret = "short".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn invalid_fcep2_key_rejected() {
        let mut cfg = Config::default();
        cfg.fcep2.enabled = true;
        cfg.fcep2.data_key = "short".into();
        assert!(cfg.validate().is_err());
    }
}
