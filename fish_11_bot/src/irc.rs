//! Minimal async IRC client over plain TCP.
//!
//! Multi-OS, no TLS dependency: the transport is a `tokio::net::TcpStream`.
//! Handles PING/PONG, registration (001), nickname collisions (433), and
//! exposes raw send commands used by the bot.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrcMessage {
    pub prefix: Option<String>,
    pub command: String,
    pub params: Vec<String>,
}

impl IrcMessage {
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            return None;
        }
        let (prefix, rest) = if let Some(rest) = line.strip_prefix(':') {
            match rest.split_once(' ') {
                Some((p, r)) => (Some(p.to_string()), r.trim_start()),
                None => return None,
            }
        } else {
            (None, line)
        };

        let (head, trailing) = match rest.split_once(" :") {
            Some((h, t)) => (h, Some(t.to_string())),
            None => (rest, None),
        };

        let mut parts = head.split_whitespace();
        let command = parts.next()?.to_uppercase();
        let mut params: Vec<String> = parts.map(|s| s.to_string()).collect();
        if let Some(t) = trailing {
            params.push(t);
        }
        if params.is_empty() && command.is_empty() {
            return None;
        }
        Some(Self { prefix, command, params })
    }

    pub fn nick(&self) -> Option<&str> {
        self.prefix.as_deref().and_then(|p| p.split('!').next())
    }

    pub fn target(&self) -> Option<&str> {
        self.params.first().map(|s| s.as_str())
    }

    pub fn text(&self) -> Option<&str> {
        self.params.get(1).map(|s| s.as_str())
    }
}

pub struct IrcClient {
    writer: OwnedWriteHalf,
    reader: BufReader<OwnedReadHalf>,
    pub nick: String,
}

pub enum ReadEvent {
    Message(IrcMessage),
    Timeout,
    Closed,
}

impl IrcClient {
    /// Connect and send NICK/USER. `nick` is the first choice; `alts` are
    /// tried on 433 (nickname in use).
    pub async fn connect(
        host: &str,
        port: u16,
        nick: &str,
        alts: &[String],
        username: &str,
        realname: &str,
        password: Option<&str>,
    ) -> Result<Self, String> {
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("connect {host}:{port}: {e}"))?;
        let _ = stream.set_nodelay(true);
        let (read, mut writer) = stream.into_split();
        let mut client = Self { writer, reader: BufReader::new(read), nick: nick.to_string() };

        if let Some(pw) = password {
            client.send(&format!("PASS {pw}")).await?;
        }
        client.send(&format!("NICK {nick}")).await?;
        client.send(&format!("USER {username} 0 * :{realname}")).await?;

        // Wait for registration; try alternate nicks on 433.
        let mut alt_idx = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("registration timeout".to_string());
            }
            match tokio::time::timeout(remaining, client.next_line()).await {
                Ok(Ok(Some(msg))) => match msg.command.as_str() {
                    "001" => return Ok(client),
                    "433" | "432" | "436" => {
                        if alt_idx < alts.len() {
                            client.nick = alts[alt_idx].clone();
                            alt_idx += 1;
                            client.send(&format!("NICK {}", client.nick)).await?;
                        } else {
                            return Err("all nicknames in use".to_string());
                        }
                    }
                    "ERROR" => {
                        return Err(format!("server error: {}", msg.params.join(" ")));
                    }
                    _ => {}
                },
                Ok(Ok(None)) => return Err("connection closed during registration".to_string()),
                Ok(Err(e)) => return Err(format!("read error: {e}")),
                Err(_) => return Err("registration timeout".to_string()),
            }
        }
    }

    async fn next_line(&mut self) -> std::io::Result<Option<IrcMessage>> {
        let mut buf = String::new();
        let n = self.reader.read_line(&mut buf).await?;
        if n == 0 {
            return Ok(None);
        }
        Ok(IrcMessage::parse(&buf))
    }

    pub async fn read_event(&mut self, timeout: Duration) -> ReadEvent {
        match tokio::time::timeout(timeout, self.next_line()).await {
            Ok(Ok(Some(msg))) => ReadEvent::Message(msg),
            Ok(Ok(None)) => ReadEvent::Closed,
            Ok(Err(_)) => ReadEvent::Closed,
            Err(_) => ReadEvent::Timeout,
        }
    }

    pub async fn send(&mut self, line: &str) -> Result<(), String> {
        // Guard against CR/LF injection from dynamic values.
        let clean: String = line.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        self.writer
            .write_all(format!("{clean}\r\n").as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        self.writer.flush().await.map_err(|e| format!("flush: {e}"))
    }

    pub async fn pong(&mut self, token: &str) -> Result<(), String> {
        self.send(&format!("PONG :{token}")).await
    }

    pub async fn join(&mut self, channel: &str) -> Result<(), String> {
        self.send(&format!("JOIN {channel}")).await
    }

    pub async fn part(&mut self, channel: &str, reason: &str) -> Result<(), String> {
        self.send(&format!("PART {channel} :{reason}")).await
    }

    pub async fn privmsg(&mut self, target: &str, text: &str) -> Result<(), String> {
        for line in split_irc_text(text) {
            self.send(&format!("PRIVMSG {target} :{line}")).await?;
        }
        Ok(())
    }

    pub async fn notice(&mut self, target: &str, text: &str) -> Result<(), String> {
        for line in split_irc_text(text) {
            self.send(&format!("NOTICE {target} :{line}")).await?;
        }
        Ok(())
    }

    pub async fn mode(&mut self, target: &str, mode: &str, arg: &str) -> Result<(), String> {
        if arg.is_empty() {
            self.send(&format!("MODE {target} {mode}")).await
        } else {
            self.send(&format!("MODE {target} {mode} {arg}")).await
        }
    }

    pub async fn kick(&mut self, channel: &str, nick: &str, reason: &str) -> Result<(), String> {
        self.send(&format!("KICK {channel} {nick} :{reason}")).await
    }

    pub async fn topic(&mut self, channel: &str, topic: &str) -> Result<(), String> {
        self.send(&format!("TOPIC {channel} :{topic}")).await
    }

    pub async fn quit(&mut self, reason: &str) -> Result<(), String> {
        self.send(&format!("QUIT :{reason}")).await
    }
}

/// Split a text into IRC-safe chunks (512-byte line budget, UTF-8 safe).
pub fn split_irc_text(text: &str) -> Vec<String> {
    const MAX: usize = 400;
    if text.len() <= MAX {
        return vec![text.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if cur.len() + ch.len_utf8() > MAX {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_privmsg() {
        let m = IrcMessage::parse(":bob!u@h PRIVMSG #chan :hello world").unwrap();
        assert_eq!(m.prefix.as_deref(), Some("bob!u@h"));
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.nick(), Some("bob"));
        assert_eq!(m.target(), Some("#chan"));
        assert_eq!(m.text(), Some("hello world"));
    }

    #[test]
    fn parse_ping_and_numeric() {
        let m = IrcMessage::parse("PING :irc.local").unwrap();
        assert_eq!(m.command, "PING");
        assert_eq!(m.params, vec!["irc.local"]);
        let n = IrcMessage::parse(":irc.local 001 fishbot :Welcome").unwrap();
        assert_eq!(n.command, "001");
        assert_eq!(n.params[0], "fishbot");
    }

    #[test]
    fn parse_join_without_trailing() {
        let m = IrcMessage::parse(":bob!u@h JOIN #test").unwrap();
        assert_eq!(m.command, "JOIN");
        assert_eq!(m.target(), Some("#test"));
    }

    #[test]
    fn split_long_text() {
        let text = "a".repeat(900);
        let parts = split_irc_text(&text);
        assert!(parts.len() >= 3);
        assert!(parts.iter().all(|p| p.len() <= 400));
        assert_eq!(parts.concat().len(), 900);
    }
}
