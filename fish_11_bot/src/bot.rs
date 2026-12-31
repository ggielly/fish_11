//! Core bot logic: IRC event handling, simple eggdrop-like commands,
//! cluster recognition and FCEP-2 integration.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cluster::{Cluster, ClusterAction};
use crate::config::{Config, resolve_dir};
use crate::fcep2::{MlsEvent, MlsManager};
use crate::hostmask::matches_any;
use crate::irc::{IrcClient, IrcMessage, ReadEvent};
use crate::logging::Logger;

pub const KP_PREFIX: &str = "+FISHBOT KP ";

#[derive(Debug, Clone)]
struct Member {
    nick: String,
    op: bool,
    voice: bool,
}

#[derive(Default)]
struct ChannelState {
    members: Vec<Member>,
}

impl ChannelState {
    fn set_flag(&mut self, nick: &str, op: Option<bool>, voice: Option<bool>) {
        let low = nick.to_lowercase();
        if let Some(m) = self.members.iter_mut().find(|m| m.nick.to_lowercase() == low) {
            if let Some(v) = op {
                m.op = v;
            }
            if let Some(v) = voice {
                m.voice = v;
            }
        } else {
            self.members.push(Member {
                nick: nick.to_string(),
                op: op.unwrap_or(false),
                voice: voice.unwrap_or(false),
            });
        }
    }

    fn remove(&mut self, nick: &str) {
        let low = nick.to_lowercase();
        self.members.retain(|m| m.nick.to_lowercase() != low);
    }

    fn is_op(&self, nick: &str) -> bool {
        self.members.iter().any(|m| m.nick.eq_ignore_ascii_case(nick) && m.op)
    }
}

pub struct Bot {
    cfg: Config,
    logger: Logger,
    mls: Option<MlsManager>,
    cluster: Cluster,
    client: Option<IrcClient>,
    channels: HashMap<String, ChannelState>,
    joined: Vec<String>,
    started: Instant,
    running: bool,
    last_heartbeat: Instant,
}

impl Bot {
    pub fn new(cfg: Config, logger: Logger, base_dir: PathBuf) -> Result<Self, String> {
        let mls = if cfg.fcep2.enabled {
            let data_dir = resolve_dir(&base_dir, &cfg.fcep2.data_dir);
            Some(MlsManager::open(
                &data_dir,
                &cfg.fcep2.data_key,
                &cfg.bot.nickname,
                cfg.fcep2.keypackages,
            )?)
        } else {
            None
        };
        let cluster = Cluster::new(cfg.cluster.clone());
        Ok(Self {
            cfg,
            logger,
            mls,
            cluster,
            client: None,
            channels: HashMap::new(),
            joined: Vec::new(),
            started: Instant::now(),
            running: true,
            last_heartbeat: Instant::now(),
        })
    }

    fn cmd_prefix(&self) -> &str {
        &self.cfg.bot.command_prefix
    }

    pub async fn run(&mut self) {
        let mut delay = self.cfg.bot.reconnect_delay_secs.max(1);
        let max_delay = self.cfg.bot.max_reconnect_delay_secs.max(delay);
        while self.running {
            match self.connect_and_run().await {
                Ok(()) => {
                    if !self.running {
                        break;
                    }
                    self.logger.system("disconnected from IRC server");
                }
                Err(e) => self.logger.system(format!("connection error: {e}")),
            }
            self.client = None;
            self.joined.clear();
            self.channels.clear();
            if !self.running {
                break;
            }
            tokio::time::sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(max_delay).max(1);
        }
    }

    async fn connect_and_run(&mut self) -> Result<(), String> {
        let b = &self.cfg.bot;
        let client = IrcClient::connect(
            &b.server,
            b.port,
            &b.nickname,
            &b.alt_nicks,
            &b.username,
            &b.realname,
            b.password.as_deref(),
        )
        .await?;
        self.logger.system(format!(
            "connected to {}:{} as {}",
            crate::logging::redact_ident(&b.server),
            b.port,
            crate::logging::redact_ident(&client.nick)
        ));
        self.client = Some(client);
        let channels = self.cfg.bot.channels.clone();
        for ch in &channels {
            self.send_line(&format!("JOIN {ch}")).await;
        }

        loop {
            if !self.running {
                return Ok(());
            }
            let ev = {
                let c = self.client.as_mut().expect("client");
                c.read_event(Duration::from_millis(500)).await
            };
            match ev {
                ReadEvent::Message(msg) => self.handle_message(msg).await,
                ReadEvent::Timeout => {}
                ReadEvent::Closed => return Ok(()),
            }
            self.tick().await;
        }
    }

    async fn send_line(&mut self, line: &str) {
        if let Some(c) = self.client.as_mut() {
            if let Err(e) = c.send(line).await {
                self.logger.system(format!("send failed: {e}"));
            }
        }
    }

    async fn privmsg(&mut self, target: &str, text: &str) {
        if let Some(c) = self.client.as_mut() {
            let _ = c.privmsg(target, text).await;
        }
    }

    async fn notice(&mut self, target: &str, text: &str) {
        if let Some(c) = self.client.as_mut() {
            let _ = c.notice(target, text).await;
        }
    }

    async fn tick(&mut self) {
        // Cluster heartbeat + expiry.
        let expired = self.cluster.expire_peers();
        for nick in expired {
            self.logger
                .system(format!("cluster peer timed out: {}", crate::logging::redact_ident(&nick)));
        }
        if self.cluster.enabled() && self.last_heartbeat.elapsed() >= Duration::from_secs(25) {
            self.last_heartbeat = Instant::now();
            let my_nick = self.my_nick();
            let frame = self.cluster.ping(&my_nick).serialize();
            let joined = self.joined.clone();
            for ch in joined {
                if self.cfg.cluster.enabled {
                    self.notice(&ch, &frame).await;
                }
            }
        }
    }

    fn my_nick(&self) -> String {
        self.client
            .as_ref()
            .map(|c| c.nick.clone())
            .unwrap_or_else(|| self.cfg.bot.nickname.clone())
    }

    fn is_owner(&self, prefix: &str) -> bool {
        matches_any(&self.cfg.owner.hosts, prefix)
    }

    async fn handle_message(&mut self, msg: IrcMessage) {
        let full_prefix = msg.prefix.clone().unwrap_or_default();
        let nick = msg.nick().unwrap_or("").to_string();
        let target = msg.target().unwrap_or("").to_string();
        let text = msg.text().unwrap_or("").to_string();

        match msg.command.as_str() {
            "PING" => {
                let token = msg.params.first().cloned().unwrap_or_default();
                if let Some(c) = self.client.as_mut() {
                    let _ = c.pong(&token).await;
                }
            }
            "001" => {}
            "ERROR" => {
                self.logger.system(format!(
                    "server error: {}",
                    crate::logging::redact_ident(&msg.params.join(" "))
                ));
            }
            "JOIN" => {
                let chan = target.clone();
                self.channels.entry(chan.clone()).or_default().set_flag(&nick, Some(false), None);
                if nick.eq_ignore_ascii_case(&self.my_nick()) {
                    if !self.joined.iter().any(|c| c.eq_ignore_ascii_case(&chan)) {
                        self.joined.push(chan.clone());
                    }
                    self.on_self_join(&chan).await;
                } else {
                    // Auto-op trusted hostmasks.
                    if !full_prefix.is_empty() && matches_any(&self.cfg.bot.auto_op, &full_prefix) {
                        let _ = self.mode(&chan, "+o", &nick).await;
                    }
                }
            }
            "PART" => {
                self.remove_member(&target, &nick);
                if nick.eq_ignore_ascii_case(&self.my_nick()) {
                    self.joined.retain(|c| !c.eq_ignore_ascii_case(&target));
                }
            }
            "KICK" => {
                let victim = msg.params.get(1).cloned().unwrap_or_default();
                self.remove_member(&target, &victim);
                if victim.eq_ignore_ascii_case(&self.my_nick()) {
                    self.joined.retain(|c| !c.eq_ignore_ascii_case(&target));
                    self.logger.system(format!(
                        "kicked from {} by {}",
                        crate::logging::redact_ident(&target),
                        crate::logging::redact_ident(&nick)
                    ));
                    if self.cfg.bot.auto_rejoin {
                        self.send_line(&format!("JOIN {target}")).await;
                    }
                }
            }
            "QUIT" => {
                for ch in self.channels.values_mut() {
                    ch.remove(&nick);
                }
            }
            "NICK" => {
                let new_nick = msg.params.first().cloned().unwrap_or_default();
                if nick.eq_ignore_ascii_case(&self.my_nick()) {
                    if let Some(c) = self.client.as_mut() {
                        c.nick = new_nick.clone();
                    }
                }
                for ch in self.channels.values_mut() {
                    if let Some(m) =
                        ch.members.iter_mut().find(|m| m.nick.eq_ignore_ascii_case(&nick))
                    {
                        m.nick = new_nick.clone();
                    }
                }
                self.logger.system(format!(
                    "nick change: {} -> {}",
                    crate::logging::redact_ident(&nick),
                    crate::logging::redact_ident(&new_nick)
                ));
            }
            "353" => {
                // :server 353 me = #chan :@op +voice nick
                if let Some(names) = msg.params.get(3) {
                    let chan = msg.params.get(2).cloned().unwrap_or_default();
                    let state = self.channels.entry(chan).or_default();
                    for raw in names.split_whitespace() {
                        let (op, voice, n) = if let Some(rest) = raw.strip_prefix('@') {
                            (true, false, rest)
                        } else if let Some(rest) = raw.strip_prefix('+') {
                            (false, true, rest)
                        } else {
                            (false, false, raw)
                        };
                        state.set_flag(n, Some(op), Some(voice));
                    }
                }
            }
            "MODE" => {
                if target.starts_with('#') || target.starts_with('&') {
                    let modes = msg.params.get(1).cloned().unwrap_or_default();
                    let arg = msg.params.get(2).cloned().unwrap_or_default();
                    if !arg.is_empty() {
                        if modes.contains("+o") {
                            self.channels.entry(target.clone()).or_default().set_flag(
                                &arg,
                                Some(true),
                                None,
                            );
                        } else if modes.contains("-o") {
                            self.channels.entry(target.clone()).or_default().set_flag(
                                &arg,
                                Some(false),
                                None,
                            );
                        } else if modes.contains("+v") {
                            self.channels.entry(target.clone()).or_default().set_flag(
                                &arg,
                                None,
                                Some(true),
                            );
                        } else if modes.contains("-v") {
                            self.channels.entry(target.clone()).or_default().set_flag(
                                &arg,
                                None,
                                Some(false),
                            );
                        }
                    }
                }
            }
            "PRIVMSG" | "NOTICE" => {
                self.handle_text(msg.command.as_str(), &full_prefix, &nick, &target, &text).await;
            }
            _ => {}
        }
    }

    fn remove_member(&mut self, chan: &str, nick: &str) {
        if let Some(state) = self.channels.get_mut(chan) {
            state.remove(nick);
        }
    }

    async fn mode(&mut self, target: &str, mode: &str, arg: &str) -> Result<(), String> {
        if let Some(c) = self.client.as_mut() {
            c.mode(target, mode, arg).await
        } else {
            Err("not connected".to_string())
        }
    }

    async fn on_self_join(&mut self, chan: &str) {
        self.logger.system(format!("joined {}", crate::logging::redact_ident(&chan)));
        if self.cfg.cluster.enabled {
            let my = self.my_nick();
            let frame = self.cluster.hello(&my).serialize();
            self.notice(chan, &frame).await;
        }
        if self.mls.is_some() {
            self.send_keypackage(chan).await;
        }
    }

    async fn send_keypackage(&mut self, chan: &str) {
        let kp = match self.mls.as_mut() {
            Some(m) => m.next_keypackage(),
            None => None,
        };
        if let Some(kp) = kp {
            // KeyPackages are ~420 chars: send the NOTICE raw (no text splitting).
            let line = format!("NOTICE {chan} :{KP_PREFIX}{kp}");
            self.send_line(&line).await;
        }
    }

    async fn handle_text(
        &mut self,
        command: &str,
        prefix: &str,
        nick: &str,
        target: &str,
        text: &str,
    ) {
        if nick.is_empty() || nick.eq_ignore_ascii_case(&self.my_nick()) {
            return;
        }
        let is_channel = target.starts_with('#') || target.starts_with('&');

        // Log channel traffic metadata (message content is never logged).
        if is_channel
            && command == "PRIVMSG"
            && !text.starts_with("+FCEP2 ")
            && !text.starts_with("+FISHBOT ")
        {
            self.logger.channel(
                target,
                format!("<{}> [message content redacted]", crate::logging::redact_ident(&nick)),
            );
        }

        // 1. Cluster frames.
        if text.starts_with(crate::cluster::PREFIX) {
            let my = self.my_nick();
            let actions = self.cluster.handle(nick, text, &my);
            for action in actions {
                match action {
                    ClusterAction::Send { target: dest, frame } => {
                        self.notice(&dest, &frame.serialize()).await;
                    }
                    ClusterAction::PeerVerified(peer) => {
                        self.logger.system(format!(
                            "cluster peer verified: {}",
                            crate::logging::redact_ident(&peer)
                        ));
                        if self.mls.is_some() {
                            let auto = self.cfg.fcep2.auto_channels.clone();
                            for ch in auto {
                                if self.joined.iter().any(|j| j.eq_ignore_ascii_case(&ch)) {
                                    let has_group = self
                                        .mls
                                        .as_ref()
                                        .map(|m| m.has_group(&ch))
                                        .unwrap_or(false);
                                    if !has_group {
                                        self.send_keypackage(&ch).await;
                                    }
                                }
                            }
                        }
                    }
                    ClusterAction::None => {}
                }
            }
            return;
        }

        // 2. KeyPackage announcement from another bot.
        if let Some(rest) = text.strip_prefix(KP_PREFIX) {
            if is_channel {
                let kp_b64 = rest.trim().to_string();
                if let Some(mls) = self.mls.as_mut() {
                    match mls.store_remote_keypackage(target, nick, &kp_b64) {
                        Ok(dev) => {
                            self.logger.system(format!(
                                "stored FCEP-2 KeyPackage for {} (device {}) in {}",
                                crate::logging::redact_ident(&nick),
                                crate::logging::redact_ident(&dev),
                                crate::logging::redact_ident(&target)
                            ));
                        }
                        Err(e) => {
                            self.logger.system(format!(
                                "invalid KeyPackage from {}: {e}",
                                crate::logging::redact_ident(&nick)
                            ));
                            return;
                        }
                    }
                }
                let auto =
                    self.cfg.fcep2.auto_channels.iter().any(|c| c.eq_ignore_ascii_case(target));
                let my = self.my_nick().to_lowercase();
                let peer = nick.to_lowercase();
                let has_group = self.mls.as_ref().map(|m| m.has_group(target)).unwrap_or(false);
                if auto && !has_group && my < peer {
                    if let Some(mls) = self.mls.as_mut() {
                        match mls.create_group_with_kps(target, &[kp_b64]) {
                            Ok((welcome_lines, _commit)) => {
                                self.logger.system(format!(
                                    "created FCEP-2 group for {} with {}",
                                    crate::logging::redact_ident(&target),
                                    crate::logging::redact_ident(&nick)
                                ));
                                for line in welcome_lines {
                                    self.notice(target, &line).await;
                                }
                            }
                            Err(e) => self.logger.system(format!("create group failed: {e}")),
                        }
                    }
                }
            }
            return;
        }

        // 3. FCEP-2 protocol lines.
        if text.starts_with("+FCEP2 ") {
            if !is_channel {
                return;
            }
            if let Some(mls) = self.mls.as_mut() {
                match mls.handle_line(nick, target, text) {
                    Ok(events) => {
                        for ev in events {
                            match ev {
                                MlsEvent::Decrypted { channel, sender, text } => {
                                    self.logger.channel(
                                        &channel,
                                        format!(
                                            "[{}] [message content redacted]",
                                            crate::logging::redact_ident(&sender)
                                        ),
                                    );
                                    // Allow owners to run commands sent encrypted.
                                    let cp = self.cmd_prefix().to_string();
                                    if !cp.is_empty() && text.starts_with(&cp) {
                                        let full_prefix = prefix.to_string();
                                        self.dispatch_command(
                                            &full_prefix,
                                            &sender,
                                            &channel,
                                            Some(&channel),
                                            &text[cp.len()..],
                                        )
                                        .await;
                                    }
                                }
                                MlsEvent::Joined { channel, group_id_hex } => {
                                    self.logger.system(format!(
                                        "joined FCEP-2 group in {} (gid {})",
                                        crate::logging::redact_ident(&channel),
                                        crate::logging::redact_ident(&group_id_hex)
                                    ));
                                }
                                MlsEvent::Commit { channel, epoch } => {
                                    self.logger.system(format!(
                                        "FCEP-2 commit applied in {}: epoch {epoch}",
                                        crate::logging::redact_ident(&channel)
                                    ));
                                }
                                MlsEvent::Proposal { channel, sender } => {
                                    self.logger.system(format!(
                                        "FCEP-2 proposal from {} in {}",
                                        crate::logging::redact_ident(&sender),
                                        crate::logging::redact_ident(&channel)
                                    ));
                                }
                                MlsEvent::FragmentWait { .. }
                                | MlsEvent::Control { .. }
                                | MlsEvent::Duplicate => {}
                            }
                        }
                    }
                    Err(e) => self.logger.system(format!(
                        "FCEP-2 error in {}: {e}",
                        crate::logging::redact_ident(&target)
                    )),
                }
            }
            return;
        }

        // 4. Simple commands.
        let cp = self.cmd_prefix().to_string();
        if !cp.is_empty() && text.starts_with(&cp) && command == "PRIVMSG" {
            let body = &text[cp.len()..];
            let chan_opt = if is_channel { Some(target) } else { None };
            self.dispatch_command(prefix, nick, target, chan_opt, body).await;
        }
    }

    async fn dispatch_command(
        &mut self,
        prefix: &str,
        nick: &str,
        reply_target: &str,
        channel: Option<&str>,
        body: &str,
    ) {
        let mut parts = body.trim().splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("").to_lowercase();
        let args = parts.next().unwrap_or("").trim().to_string();
        if cmd.is_empty() {
            return;
        }
        // Cluster coordination: channel commands are executed only by the
        // peer with the lexicographically smallest nickname (the leader).
        if channel.is_some() && self.cluster.enabled() {
            let me = self.my_nick().to_lowercase();
            let mut names = vec![me.clone()];
            for p in self.cluster.peer_nicks() {
                names.push(p.to_lowercase());
            }
            names.sort();
            if names.first().map(|s| s.as_str()) != Some(me.as_str()) {
                return;
            }
        }
        let owner = self.is_owner(prefix);
        let op = channel.and_then(|c| self.channels.get(c)).map(|s| s.is_op(nick)).unwrap_or(false);
        if !owner && !op {
            // Silent for non-privileged users in public channels, except harmless info.
            if cmd == "help" {
                self.notify(reply_target, "FiSH-11 bot: ask an operator for help").await;
            }
            return;
        }

        match cmd.as_str() {
            "help" => {
                let lines = [
                    ".help - this help",
                    ".status - bot status",
                    ".bots - cluster peers",
                    ".op <nick> / .deop <nick> / .voice <nick> / .devoice <nick>",
                    ".kick <nick> [reason] / .ban <mask> / .unban <mask>",
                    ".topic <text> / .say <text> / .join <#chan> / .part <#chan>",
                    ".fcep state [chan] / .fcep kp [chan] / .fcep sync [chan]",
                    ".fcep create [chan] [keypackage] / .fcep add <chan> <kp> / .fcep remove <chan> <device>",
                    ".logs [lines] - recent system log",
                    ".die - quit the bot",
                ];
                self.notify_many(reply_target, &lines).await;
            }
            "status" => {
                let chans =
                    if self.joined.is_empty() { "-".to_string() } else { self.joined.join(" ") };
                let peers = self.cluster.peer_nicks();
                let peer_txt = if peers.is_empty() { "-".to_string() } else { peers.join(" ") };
                let fcep = if self.mls.is_some() { "enabled" } else { "disabled" };
                let msg = format!(
                    "up={}s channels=[{}] cluster=[{}] peers=[{}] fcep2={}",
                    self.started.elapsed().as_secs(),
                    chans,
                    self.cfg.cluster.name,
                    peer_txt,
                    fcep
                );
                self.notify(reply_target, &msg).await;
            }
            "bots" => {
                let peers = self.cluster.peer_nicks();
                let msg = if peers.is_empty() {
                    "no cluster peers".to_string()
                } else {
                    format!("cluster peers: {}", peers.join(" "))
                };
                self.notify(reply_target, &msg).await;
            }
            "op" | "deop" | "voice" | "devoice" => {
                let Some(chan) = channel else {
                    self.notify(reply_target, "channel only").await;
                    return;
                };
                let who = args.split_whitespace().next().unwrap_or("");
                if who.is_empty() {
                    self.notify(reply_target, "usage: .op <nick>").await;
                    return;
                }
                let m = match cmd.as_str() {
                    "op" => "+o",
                    "deop" => "-o",
                    "voice" => "+v",
                    _ => "-v",
                };
                let _ = self.mode(chan, m, who).await;
            }
            "kick" | "ban" | "unban" | "topic" | "say" | "join" | "part" => {
                self.channel_command(&cmd, &args, reply_target, channel).await;
            }
            "fcep" | "fcep2" => {
                self.fcep_command(&args, reply_target, channel).await;
            }
            "logs" => {
                let n: usize = args.parse().unwrap_or(10).min(50);
                let day = chrono::Local::now().format("%Y%m%d").to_string();
                let path = self.logger.dir().join(format!("bot-{day}.log"));
                let lines = crate::logging::tail(&path, n);
                if lines.is_empty() {
                    self.notify(reply_target, "no log lines").await;
                } else {
                    let joined = lines.join(" | ");
                    self.notify(reply_target, &joined).await;
                }
            }
            "die" => {
                if !owner {
                    self.notify(reply_target, "only owners can die").await;
                    return;
                }
                if let Some(c) = self.client.as_mut() {
                    let _ = c.quit("FiSH-11 bot shutting down").await;
                }
                self.running = false;
            }
            _ => {
                self.notify(reply_target, &format!("unknown command: {cmd}")).await;
            }
        }
    }

    async fn channel_command(
        &mut self,
        cmd: &str,
        args: &str,
        reply_target: &str,
        channel: Option<&str>,
    ) {
        match cmd {
            "kick" => {
                let Some(chan) = channel else {
                    self.notify(reply_target, "channel only").await;
                    return;
                };
                let mut p = args.splitn(2, char::is_whitespace);
                let who = p.next().unwrap_or("");
                let reason = p.next().unwrap_or("requested").to_string();
                if who.is_empty() {
                    self.notify(reply_target, "usage: .kick <nick> [reason]").await;
                    return;
                }
                if let Some(c) = self.client.as_mut() {
                    let _ = c.kick(chan, who, &reason).await;
                }
            }
            "ban" | "unban" => {
                let Some(chan) = channel else {
                    self.notify(reply_target, "channel only").await;
                    return;
                };
                let mask = args.split_whitespace().next().unwrap_or("");
                if mask.is_empty() {
                    self.notify(reply_target, "usage: .ban <mask>").await;
                    return;
                }
                let m = if cmd == "ban" { "+b" } else { "-b" };
                let _ = self.mode(chan, m, mask).await;
            }
            "topic" => {
                let Some(chan) = channel else {
                    self.notify(reply_target, "channel only").await;
                    return;
                };
                if let Some(c) = self.client.as_mut() {
                    let _ = c.topic(chan, args).await;
                }
            }
            "say" => {
                let Some(chan) = channel else {
                    self.notify(reply_target, "channel only").await;
                    return;
                };
                self.say(chan, args).await;
            }
            "join" => {
                let chan = args.split_whitespace().next().unwrap_or("");
                if chan.is_empty() {
                    self.notify(reply_target, "usage: .join <#chan>").await;
                    return;
                }
                self.send_line(&format!("JOIN {chan}")).await;
            }
            "part" => {
                let mut p = args.splitn(2, char::is_whitespace);
                let chan = p.next().unwrap_or("");
                let reason = p.next().unwrap_or("requested");
                if chan.is_empty() {
                    self.notify(reply_target, "usage: .part <#chan> [reason]").await;
                    return;
                }
                if let Some(c) = self.client.as_mut() {
                    let _ = c.part(chan, reason).await;
                }
            }
            _ => {}
        }
    }

    /// Send a message to a channel, encrypting it with FCEP-2 when a group exists.
    async fn say(&mut self, chan: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        let has_group = self.mls.as_ref().map(|m| m.has_group(chan)).unwrap_or(false);
        if has_group {
            let lines = match self.mls.as_mut().map(|m| m.encrypt_message(chan, text)) {
                Some(Ok(l)) => l,
                Some(Err(e)) => {
                    self.logger.system(format!("FCEP-2 encrypt failed: {e}"));
                    self.notify(chan, "encryption failed").await;
                    return;
                }
                None => Vec::new(),
            };
            for line in lines {
                self.privmsg(chan, &line).await;
            }
            self.logger.channel(
                chan,
                format!(
                    "<{}> [message content redacted] (encrypted)",
                    crate::logging::redact_ident(&self.my_nick())
                ),
            );
        } else {
            self.privmsg(chan, text).await;
            self.logger.channel(
                chan,
                format!(
                    "<{}> [message content redacted]",
                    crate::logging::redact_ident(&self.my_nick())
                ),
            );
        }
    }

    fn resolve_chan<'a>(&self, args: &'a str, channel: Option<&'a str>) -> Option<String> {
        if let Some(first) = args.split_whitespace().next() {
            if first.starts_with('#') || first.starts_with('&') {
                return Some(first.to_string());
            }
        }
        channel.map(|c| c.to_string())
    }

    async fn fcep_command(&mut self, args: &str, reply_target: &str, channel: Option<&str>) {
        if self.mls.is_none() {
            self.notify(reply_target, "FCEP-2 is disabled in config").await;
            return;
        }
        let mut it = args.split_whitespace();
        let sub = it.next().unwrap_or("state").to_lowercase();
        let rest: Vec<&str> = it.collect();
        match sub.as_str() {
            "state" => {
                let chan = self.resolve_chan(&rest.join(" "), channel);
                let Some(chan) = chan else {
                    self.notify(reply_target, "usage: .fcep state <#chan>").await;
                    return;
                };
                let state = self.mls.as_ref().and_then(|m| m.group_state(&chan));
                let msg = match state {
                    Some((gid, epoch)) => {
                        format!("FCEP-2 group in {chan}: epoch={epoch} gid={gid}")
                    }
                    None => format!("no FCEP-2 group in {chan}"),
                };
                self.notify(reply_target, &msg).await;
            }
            "kp" => {
                let chan = self
                    .resolve_chan(&rest.join(" "), channel)
                    .unwrap_or_else(|| reply_target.to_string());
                if !chan.starts_with('#') && !chan.starts_with('&') {
                    self.notify(reply_target, "usage: .fcep kp <#chan>").await;
                    return;
                }
                self.send_keypackage(&chan).await;
            }
            "sync" => {
                let chan = self.resolve_chan(&rest.join(" "), channel);
                let Some(chan) = chan else {
                    self.notify(reply_target, "usage: .fcep sync <#chan>").await;
                    return;
                };
                match self.mls.as_mut().map(|m| m.sync_request(&chan)) {
                    Some(Ok(lines)) => {
                        for l in lines {
                            self.notice(&chan, &l).await;
                        }
                        self.notify(reply_target, "sync request sent").await;
                    }
                    Some(Err(e)) => self.notify(reply_target, &e).await,
                    None => {}
                }
            }
            "create" => {
                if rest.is_empty() {
                    let chan = channel.map(|c| c.to_string());
                    let Some(chan) = chan else {
                        self.notify(reply_target, "usage: .fcep create <#chan> [keypackage]").await;
                        return;
                    };
                    let res = self.mls.as_mut().unwrap().create_solo_group(&chan);
                    match res {
                        Ok(gid) => {
                            self.notify(reply_target, &format!("group created gid={gid}")).await
                        }
                        Err(e) => self.notify(reply_target, &e).await,
                    }
                    return;
                }
                let chan = rest[0].to_string();
                let kps: Vec<String> = rest[1..].iter().map(|s| s.to_string()).collect();
                match self.mls.as_mut().unwrap().create_group_with_kps(&chan, &kps) {
                    Ok((welcome, _commit)) => {
                        for l in welcome {
                            self.notice(&chan, &l).await;
                        }
                        self.notify(reply_target, &format!("group created for {chan}")).await;
                    }
                    Err(e) => self.notify(reply_target, &e).await,
                }
            }
            "add" => {
                if rest.len() < 2 {
                    self.notify(reply_target, "usage: .fcep add <#chan> <keypackage>").await;
                    return;
                }
                let chan = rest[0];
                let kp = rest[1..].join(" ");
                match self.mls.as_mut().unwrap().add_member(chan, &kp) {
                    Ok((welcome, commit)) => {
                        for l in welcome {
                            self.notice(chan, &l).await;
                        }
                        for l in commit {
                            self.privmsg(chan, &l).await;
                        }
                        self.notify(reply_target, "member added").await;
                    }
                    Err(e) => self.notify(reply_target, &e).await,
                }
            }
            "remove" => {
                if rest.len() < 2 {
                    self.notify(reply_target, "usage: .fcep remove <#chan> <device_hex>").await;
                    return;
                }
                let chan = rest[0];
                let dev = rest[1];
                match self.mls.as_mut().unwrap().remove_device(chan, dev) {
                    Ok(lines) => {
                        for l in lines {
                            self.privmsg(chan, &l).await;
                        }
                        self.notify(reply_target, "device removed").await;
                    }
                    Err(e) => self.notify(reply_target, &e).await,
                }
            }
            other => {
                self.notify(reply_target, &format!("unknown fcep subcommand: {other}")).await;
            }
        }
    }

    async fn notify(&mut self, target: &str, text: &str) {
        if let Some(c) = self.client.as_mut() {
            let _ = c.notice(target, text).await;
        }
    }

    async fn notify_many(&mut self, target: &str, lines: &[&str]) {
        for l in lines {
            self.notify(target, l).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cluster::Cluster;
    use crate::config::Config;
    use crate::hostmask::{matches_any, wildcard_match};

    #[test]
    fn owner_hostmask_check() {
        let cfg = Config::default();
        assert!(!matches_any(&cfg.owner.hosts, "alice!u@h"));
        let masks = vec!["*!*@admin.host".to_string()];
        assert!(matches_any(&masks, "bob!u@admin.host"));
        assert!(wildcard_match("*!*@localhost", "x!y@localhost"));
    }

    #[test]
    fn cluster_disabled_ignores_frames() {
        let mut c = Cluster::new(Config::default().cluster);
        assert!(!c.enabled());
        assert!(c.handle("botA", "+FISHBOT CLUSTER HELLO farm botA n m", "botB").is_empty());
    }
}
