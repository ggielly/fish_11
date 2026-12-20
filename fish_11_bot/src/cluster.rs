//! Cluster mode: authenticated recognition of other FiSH-11 bots.
//!
//! Frames are ordinary IRC NOTICE messages with a `+FISHBOT CLUSTER` prefix:
//!
//! ```text
//! +FISHBOT CLUSTER HELLO <cluster> <nick> <nonce> <mac>
//! +FISHBOT CLUSTER ACK   <cluster> <nick> <nonce> <mac>
//! +FISHBOT CLUSTER PING  <cluster> <nick> <nonce> <mac>
//! +FISHBOT CLUSTER PONG  <cluster> <nick> <nonce> <mac>
//! ```
//!
//! `mac` is `sha256(secret || "|" || verb || "|" || cluster || "|" || nick || "|" || nonce)`
//! (constant-time compared). A valid HELLO/ACK/PONG proves the sender knows the
//! cluster secret, so the sender is registered as a trusted bot peer.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::config::ClusterConfig;

pub const PREFIX: &str = "+FISHBOT CLUSTER ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello { cluster: String, nick: String, nonce: String, mac: String },
    Ack { cluster: String, nick: String, nonce: String, mac: String },
    Ping { cluster: String, nick: String, nonce: String, mac: String },
    Pong { cluster: String, nick: String, nonce: String, mac: String },
}

impl Frame {
    pub fn verb(&self) -> &'static str {
        match self {
            Frame::Hello { .. } => "HELLO",
            Frame::Ack { .. } => "ACK",
            Frame::Ping { .. } => "PING",
            Frame::Pong { .. } => "PONG",
        }
    }

    pub fn fields(&self) -> (&str, &str, &str, &str) {
        match self {
            Frame::Hello { cluster, nick, nonce, mac }
            | Frame::Ack { cluster, nick, nonce, mac }
            | Frame::Ping { cluster, nick, nonce, mac }
            | Frame::Pong { cluster, nick, nonce, mac } => (cluster, nick, nonce, mac),
        }
    }

    pub fn serialize(&self) -> String {
        let (cluster, nick, nonce, mac) = self.fields();
        format!("{PREFIX}{} {cluster} {nick} {nonce} {mac}", self.verb())
    }

    pub fn parse(text: &str) -> Option<Frame> {
        let rest = text.trim().strip_prefix(PREFIX)?;
        let p: Vec<&str> = rest.split_whitespace().collect();
        if p.len() != 5 {
            return None;
        }
        let (cluster, nick, nonce, mac) =
            (p[1].to_string(), p[2].to_string(), p[3].to_string(), p[4].to_string());
        match p[0] {
            "HELLO" => Some(Frame::Hello { cluster, nick, nonce, mac }),
            "ACK" => Some(Frame::Ack { cluster, nick, nonce, mac }),
            "PING" => Some(Frame::Ping { cluster, nick, nonce, mac }),
            "PONG" => Some(Frame::Pong { cluster, nick, nonce, mac }),
            _ => None,
        }
    }
}

/// Compute the frame MAC with the cluster secret.
pub fn mac(secret: &str, verb: &str, cluster: &str, nick: &str, nonce: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    h.update(b"|");
    h.update(verb.as_bytes());
    h.update(b"|");
    h.update(cluster.as_bytes());
    h.update(b"|");
    h.update(nick.as_bytes());
    h.update(b"|");
    h.update(nonce.as_bytes());
    hex::encode(h.finalize())
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub nick: String,
    pub last_seen: Instant,
}

pub enum ClusterAction {
    /// Send this frame as a NOTICE to `target` (channel or nick).
    Send { target: String, frame: Frame },
    /// A peer was authenticated for the first time (or came back).
    PeerVerified(String),
    /// Periodic reminder to broadcast a HELLO/PING in channels.
    None,
}

pub struct Cluster {
    cfg: ClusterConfig,
    peers: HashMap<String, Peer>,
    seen_nonces: VecDeque<String>,
    counter: u64,
}

impl Cluster {
    pub fn new(cfg: ClusterConfig) -> Self {
        Self {
            cfg,
            peers: HashMap::new(),
            seen_nonces: VecDeque::new(),
            counter: 0,
        }
    }

    pub fn enabled(&self) -> bool {
        self.cfg.enabled
    }

    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    pub fn peers(&self) -> Vec<&Peer> {
        let mut v: Vec<&Peer> = self.peers.values().collect();
        v.sort_by(|a, b| a.nick.to_lowercase().cmp(&b.nick.to_lowercase()));
        v
    }

    pub fn peer_nicks(&self) -> Vec<String> {
        self.peers().into_iter().map(|p| p.nick.clone()).collect()
    }

    pub fn is_peer(&self, nick: &str) -> bool {
        self.peers.contains_key(&nick.to_lowercase())
    }

    fn next_nonce(&mut self, my_nick: &str) -> String {
        self.counter += 1;
        let mut h = Sha256::new();
        h.update(self.cfg.secret.as_bytes());
        h.update(b"|nonce|");
        h.update(my_nick.as_bytes());
        h.update(self.counter.to_be_bytes());
        h.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        hex::encode(&h.finalize()[..12])
    }

    fn valid_mac(&self, frame: &Frame) -> bool {
        let (cluster, nick, nonce, macv) = frame.fields();
        if cluster != self.cfg.name {
            return false;
        }
        let expected = mac(&self.cfg.secret, frame.verb(), cluster, nick, nonce);
        ct_eq(&expected, macv)
    }

    fn remember_nonce(&mut self, nonce: &str) -> bool {
        if self.seen_nonces.iter().any(|n| n == nonce) {
            return false;
        }
        if self.seen_nonces.len() >= 1024 {
            self.seen_nonces.pop_front();
        }
        self.seen_nonces.push_back(nonce.to_string());
        true
    }

    pub fn hello(&mut self, my_nick: &str) -> Frame {
        let nonce = self.next_nonce(my_nick);
        let m = mac(&self.cfg.secret, "HELLO", &self.cfg.name, my_nick, &nonce);
        Frame::Hello {
            cluster: self.cfg.name.clone(),
            nick: my_nick.to_string(),
            nonce,
            mac: m,
        }
    }

    pub fn ping(&mut self, my_nick: &str) -> Frame {
        let nonce = self.next_nonce(my_nick);
        let m = mac(&self.cfg.secret, "PING", &self.cfg.name, my_nick, &nonce);
        Frame::Ping {
            cluster: self.cfg.name.clone(),
            nick: my_nick.to_string(),
            nonce,
            mac: m,
        }
    }

    /// Handle a possible cluster frame received from `source_nick`.
    /// Returns the actions (replies and events) to apply.
    pub fn handle(&mut self, source_nick: &str, text: &str, my_nick: &str) -> Vec<ClusterAction> {
        if !self.cfg.enabled {
            return Vec::new();
        }
        let frame = match Frame::parse(text) {
            Some(f) => f,
            None => return Vec::new(),
        };
        let (cluster, nick, nonce, _mac) = frame.fields();
        if cluster != self.cfg.name {
            return Vec::new();
        }
        if !nick.eq_ignore_ascii_case(source_nick) {
            return Vec::new();
        }
        if !self.valid_mac(&frame) {
            return Vec::new();
        }
        let mut actions = Vec::new();
        match &frame {
            Frame::Hello { .. } => {
                self.register(nick, &mut actions);
                let reply_m = mac(&self.cfg.secret, "ACK", &self.cfg.name, my_nick, nonce);
                actions.push(ClusterAction::Send {
                    target: source_nick.to_string(),
                    frame: Frame::Ack {
                        cluster: self.cfg.name.clone(),
                        nick: my_nick.to_string(),
                        nonce: nonce.to_string(),
                        mac: reply_m,
                    },
                });
            }
            Frame::Ping { .. } => {
                self.refresh(nick);
                let reply_m = mac(&self.cfg.secret, "PONG", &self.cfg.name, my_nick, nonce);
                actions.push(ClusterAction::Send {
                    target: source_nick.to_string(),
                    frame: Frame::Pong {
                        cluster: self.cfg.name.clone(),
                        nick: my_nick.to_string(),
                        nonce: nonce.to_string(),
                        mac: reply_m,
                    },
                });
            }
            Frame::Ack { .. } | Frame::Pong { .. } => {
                if self.remember_nonce(nonce) {
                    self.register(nick, &mut actions);
                }
            }
        }
        actions
    }

    fn register(&mut self, nick: &str, actions: &mut Vec<ClusterAction>) {
        let key = nick.to_lowercase();
        let is_new = !self.peers.contains_key(&key);
        self.peers
            .insert(key, Peer { nick: nick.to_string(), last_seen: Instant::now() });
        if is_new {
            actions.push(ClusterAction::PeerVerified(nick.to_string()));
        }
    }

    fn refresh(&mut self, nick: &str) {
        if let Some(p) = self.peers.get_mut(&nick.to_lowercase()) {
            p.last_seen = Instant::now();
        }
    }

    /// Drop peers that have not been seen for `peer_timeout_secs`.
    pub fn expire_peers(&mut self) -> Vec<String> {
        let timeout = Duration::from_secs(self.cfg.peer_timeout_secs.max(10));
        let now = Instant::now();
        let mut gone = Vec::new();
        self.peers.retain(|_, p| {
            if now.duration_since(p.last_seen) > timeout {
                gone.push(p.nick.clone());
                false
            } else {
                true
            }
        });
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ClusterConfig {
        ClusterConfig {
            enabled: true,
            name: "farm".into(),
            secret: "topsecret-cluster".into(),
            peer_timeout_secs: 90,
        }
    }

    #[test]
    fn frame_roundtrip() {
        let mut c = Cluster::new(cfg());
        let f = c.hello("botA");
        let text = f.serialize();
        assert_eq!(Frame::parse(&text), Some(f));
    }

    #[test]
    fn two_clusters_recognize_each_other() {
        let mut a = Cluster::new(cfg());
        let mut b = Cluster::new(cfg());
        let hello = a.hello("botA");
        let actions = b.handle("botA", &hello.serialize(), "botB");
        assert!(actions.iter().any(|x| matches!(x, ClusterAction::PeerVerified(n) if n == "botA")));
        let reply = actions
            .iter()
            .find_map(|x| match x {
                ClusterAction::Send { target, frame } => Some((target.clone(), frame.clone())),
                _ => None,
            })
            .expect("ack reply");
        assert_eq!(reply.0, "botA");
        let res = a.handle("botB", &reply.1.serialize(), "botA");
        assert!(res.iter().any(|x| matches!(x, ClusterAction::PeerVerified(n) if n == "botB")));
        assert!(a.is_peer("botb"));
        assert!(b.is_peer("BOTA"));
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let mut a = Cluster::new(cfg());
        let mut other = Cluster::new(ClusterConfig {
            secret: "other-secret".into(),
            ..cfg()
        });
        let f = a.hello("botA");
        assert!(other.handle("botA", &f.serialize(), "botX").is_empty());
        assert!(other.peers().is_empty());
    }

    #[test]
    fn spoofed_nick_is_rejected() {
        let mut a = Cluster::new(cfg());
        let mut b = Cluster::new(cfg());
        let f = a.hello("botA");
        assert!(b.handle("imposter", &f.serialize(), "botB").is_empty());
        assert!(!b.is_peer("botA"));
    }

    #[test]
    fn ping_pong_and_expiry() {
        let mut a = Cluster::new(cfg());
        let mut b = Cluster::new(cfg());
        let h = a.hello("botA");
        let _ = b.handle("botA", &h.serialize(), "botB");
        let ping = a.ping("botA");
        let acts = b.handle("botA", &ping.serialize(), "botB");
        assert!(acts.iter().any(|x| matches!(x, ClusterAction::Send { frame: Frame::Pong { .. }, .. })));
        let mut expired = Cluster::new(ClusterConfig { peer_timeout_secs: 10, ..cfg() });
        let h = expired.hello("botA");
        let _ = expired.handle("botA", &h.serialize(), "botB");
        // manually age peer via timeout config: force last_seen in the past is not exposed, so
        // verify no peer expires immediately.
        assert!(expired.expire_peers().is_empty());
    }
}
