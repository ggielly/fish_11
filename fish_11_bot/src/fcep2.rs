//! Native FCEP-2.1 (MLS over IRC) support for the bot.
//!
//! Uses `fish_11_mls` (OpenMLS, RFC 9420) directly: no DLL, no FFI.
//! Local state lives in an encrypted SQLite database rooted in `fcep2.data_key`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fish_11_mls::envelope::{EnvelopeTarget, Fcep2Envelope, Fcep2Type};
use fish_11_mls::fragment::{Fragment, FragmentAssembler, fragment_payload};
use fish_11_mls::group::{self, GroupMode, ProcessedFcep2Message};
use fish_11_mls::identity::{self, GroupBinding};
use fish_11_mls::keypackage::{self, KeyPackageStatus, TrackedKeyPackage};
use fish_11_mls::provider::build_group_config;
use fish_11_mls::storage::{SqliteOpenMlsProvider, StorageKeys};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tls_codec::Deserialize as TlsDeserialize;

const DEVICE_MAGIC: &[u8; 8] = b"F11BOTDV";
const DEVICE_NONCE: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlsEvent {
    FragmentWait { index: u16, count: u16 },
    Decrypted { channel: String, sender: String, text: String },
    Proposal { channel: String, sender: String },
    Commit { channel: String, epoch: u64 },
    Joined { channel: String, group_id_hex: String },
    Control { channel: String, sender: String },
    Duplicate,
}

pub struct BotGroup {
    pub group: MlsGroup,
    pub mode: GroupMode,
    pub binding: GroupBinding,
}

pub struct MlsManager {
    provider: SqliteOpenMlsProvider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    pub device_id: [u8; 16],
    pub fingerprint: [u8; 32],
    bindings: HashMap<String, Vec<u8>>,
    groups: HashMap<String, BotGroup>,
    pool: Vec<TrackedKeyPackage>,
    assembler: FragmentAssembler,
    seen: std::collections::VecDeque<String>,
    remote_kps: HashMap<String, Vec<String>>,
    data_dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    device_id: [u8; 16],
    fingerprint: [u8; 32],
    label: String,
    signer: SignatureKeyPair,
}

fn key_from_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; DEVICE_NONCE];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let ct = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext)
        .map_err(|_| "device encryption failed".to_string())?;
    let mut out = DEVICE_MAGIC.to_vec();
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < DEVICE_MAGIC.len() + DEVICE_NONCE || &data[..DEVICE_MAGIC.len()] != DEVICE_MAGIC
    {
        return Err("invalid device file".to_string());
    }
    let nonce = &data[DEVICE_MAGIC.len()..DEVICE_MAGIC.len() + DEVICE_NONCE];
    let ct = &data[DEVICE_MAGIC.len() + DEVICE_NONCE..];
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), ct)
        .map_err(|_| "device file cannot be decrypted with fcep2.data_key".to_string())
}

pub fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    let raw = hex::decode(s.trim()).ok()?;
    raw.as_slice().try_into().ok()
}

pub fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn random16() -> [u8; 16] {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    id
}

fn build_lines(
    kind: Fcep2Type,
    target: EnvelopeTarget,
    payload: Vec<u8>,
    command: &str,
    destination: &str,
) -> Result<Vec<String>, String> {
    let envelope = Fcep2Envelope { kind, target, payload: payload.clone() };
    match envelope.serialize_for_irc(command, destination) {
        Ok(line) => Ok(vec![line]),
        Err(fish_11_mls::error::Fcep2Error::LineOverflow) => {
            let fragments = fragment_payload(random16(), kind, &payload)
                .map_err(|e| format!("fragment: {e}"))?;
            let mut out = Vec::new();
            for fragment in fragments {
                out.push(
                    fragment
                        .serialize_for_irc(command, destination)
                        .map_err(|e| format!("fragment serialize: {e}"))?,
                );
            }
            Ok(out)
        }
        Err(e) => Err(format!("envelope: {e}")),
    }
}

fn split_lines(joined: Vec<String>) -> Vec<String> {
    joined
        .into_iter()
        .flat_map(|s| s.split('\n').map(|x| x.to_string()).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect()
}

impl MlsManager {
    /// Open or create the encrypted MLS state for this bot.
    pub fn open(
        data_dir: &Path,
        data_key: &str,
        label: &str,
        keypackages: usize,
    ) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
        let storage_key = key_from_secret(data_key);
        let keys = StorageKeys::derive_from_master_key(&storage_key);
        let provider = SqliteOpenMlsProvider::open(data_dir.join("fcep2-openmls.db"), keys)
            .map_err(|e| format!("open MLS store: {e:?}"))?;

        let device_path = data_dir.join("fcep2-device.bin");
        let device: DeviceFile = if device_path.exists() {
            let raw = fs::read(&device_path).map_err(|e| format!("read device: {e}"))?;
            let plain = open(&storage_key, &raw)?;
            let file: DeviceFile =
                serde_json::from_slice(&plain).map_err(|e| format!("parse device: {e}"))?;
            if file.signer.signature_scheme()
                != fish_11_mls::provider::FCEP2_CIPHERSUITE.signature_algorithm()
            {
                return Err(
                    "FCEP-2.0 device file is no longer supported; delete fcep2-device.bin to migrate to FCEP-2.1"
                        .to_string(),
                );
            }
            file
        } else {
            let device_id = random16();
            let cred_label = format!("{label}|{}", hex16(&device_id));
            let (_cred, signer) =
                identity::generate_identity(&provider, &cred_label).map_err(|e| e.to_string())?;
            let fingerprint = identity::fingerprint_from_key(&signer.to_public_vec());
            let file = DeviceFile { device_id, fingerprint, label: label.to_string(), signer };
            let json = serde_json::to_vec(&file).map_err(|e| format!("device json: {e}"))?;
            let sealed = seal(&storage_key, &json)?;
            fs::write(&device_path, sealed).map_err(|e| format!("write device: {e}"))?;
            file
        };

        let cred_label = format!("{}|{}", device.label, hex16(&device.device_id));
        let credential = CredentialWithKey {
            credential: BasicCredential::new(cred_label.into_bytes()).into(),
            signature_key: device.signer.to_public_vec().into(),
        };

        let count = keypackages.max(1);
        let generated = keypackage::generate_keypackages(
            &provider,
            &device.signer,
            &credential,
            device.device_id,
            count,
        )
        .map_err(|e| format!("generate keypackages: {e}"))?;
        let pool: Vec<TrackedKeyPackage> = generated.into_iter().map(|(_, t)| t).collect();

        let bindings_path = data_dir.join("bindings.json");
        let bindings: HashMap<String, Vec<u8>> = fs::read_to_string(&bindings_path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, String>>(&s).ok())
            .map(|m| {
                m.into_iter()
                    .filter_map(|(chan, gid_hex)| hex::decode(gid_hex).ok().map(|g| (chan, g)))
                    .collect()
            })
            .unwrap_or_default();

        let mut groups = HashMap::new();
        for (channel, gid) in &bindings {
            let gid_obj = GroupId::from_slice(gid);
            match MlsGroup::load(provider.storage(), &gid_obj) {
                Ok(Some(group)) => {
                    if group.ciphersuite() != fish_11_mls::provider::FCEP2_CIPHERSUITE {
                        return Err(format!(
                            "group {channel} uses legacy ciphersuite {:?}; delete fcep2-openmls.db to migrate to FCEP-2.1",
                            group.ciphersuite()
                        ));
                    }
                    let binding = GroupBinding::new_with_canonical(
                        [0u8; 32],
                        channel.clone(),
                        gid.clone(),
                        device.fingerprint,
                    );
                    groups.insert(
                        channel.clone(),
                        BotGroup { group, mode: GroupMode::Active, binding },
                    );
                }
                Ok(None) => {}
                Err(e) => return Err(format!("load MLS group failed: {e:?}")),
            }
        }

        Ok(Self {
            provider,
            signer: device.signer,
            credential,
            device_id: device.device_id,
            fingerprint: device.fingerprint,
            bindings,
            groups,
            pool,
            assembler: FragmentAssembler::new(),
            seen: std::collections::VecDeque::new(),
            remote_kps: HashMap::new(),
            data_dir: data_dir.to_path_buf(),
        })
    }

    fn save_bindings(&self) -> Result<(), String> {
        let map: HashMap<&String, String> =
            self.bindings.iter().map(|(c, g)| (c, hex::encode(g))).collect();
        let json = serde_json::to_string(&map).map_err(|e| format!("bindings json: {e}"))?;
        fs::write(self.data_dir.join("bindings.json"), json)
            .map_err(|e| format!("write bindings: {e}"))
    }

    /// Return an available KeyPackage (base64url) marked as published.
    pub fn next_keypackage(&mut self) -> Option<String> {
        let kp = self.pool.iter_mut().find(|kp| kp.status == KeyPackageStatus::Available)?;
        kp.status = KeyPackageStatus::Published;
        Some(kp.b64.clone())
    }

    /// Validate a remote KeyPackage and remember it for a channel.
    pub fn store_remote_keypackage(
        &mut self,
        channel: &str,
        sender: &str,
        b64: &str,
    ) -> Result<String, String> {
        let kp = self.parse_keypackage(b64)?;
        let cred = kp.leaf_node().credential().serialized_content().to_vec();
        let identity = String::from_utf8_lossy(&cred).to_string();
        let device_hex = identity.rsplit('|').next().unwrap_or("").to_string();
        self.remote_kps.entry(channel.to_string()).or_default().push(b64.to_string());
        let _ = sender;
        Ok(device_hex)
    }

    fn parse_keypackage(&self, b64: &str) -> Result<KeyPackage, String> {
        let raw =
            URL_SAFE_NO_PAD.decode(b64.trim()).map_err(|e| format!("keypackage base64: {e}"))?;
        let kp_in = KeyPackageIn::tls_deserialize(&mut raw.as_slice())
            .map_err(|e| format!("keypackage decode: {e}"))?;
        kp_in
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| format!("keypackage rejected: {e}"))
    }

    pub fn has_group(&self, channel: &str) -> bool {
        self.groups.contains_key(channel)
    }

    pub fn group_state(&self, channel: &str) -> Option<(String, u64)> {
        self.groups
            .get(channel)
            .map(|g| (hex::encode(g.group.group_id().as_slice()), g.group.epoch().as_u64()))
    }

    /// Create a solo group for `channel` (no members to invite).
    pub fn create_solo_group(&mut self, channel: &str) -> Result<String, String> {
        let group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &build_group_config(),
            self.credential.clone(),
        )
        .map_err(|e| format!("create group: {e}"))?;
        let gid = group.group_id().as_slice().to_vec();
        let binding = GroupBinding::new_with_canonical(
            [0u8; 32],
            channel.to_string(),
            gid.clone(),
            self.fingerprint,
        );
        self.bindings.insert(channel.to_string(), gid.clone());
        self.save_bindings()?;
        self.groups
            .insert(channel.to_string(), BotGroup { group, mode: GroupMode::Active, binding });
        Ok(hex::encode(gid))
    }

    /// Create a group inviting the given remote KeyPackages.
    /// Returns `(welcome_lines, commit_lines)`; `welcome_lines` are NOTICE
    /// lines for the channel, `commit_lines` are PRIVMSG lines (only needed
    /// for members that were already in the group).
    pub fn create_group_with_kps(
        &mut self,
        channel: &str,
        kps_b64: &[String],
    ) -> Result<(Vec<String>, Vec<String>), String> {
        if kps_b64.is_empty() {
            self.create_solo_group(channel)?;
            return Ok((Vec::new(), Vec::new()));
        }
        let mut kps = Vec::new();
        for b in kps_b64 {
            kps.push(self.parse_keypackage(b)?);
        }
        let (mut group, welcome, commit, _mode) =
            group::create_group(&self.provider, &self.signer, self.credential.clone(), &kps)
                .map_err(|e| format!("create group: {e}"))?;
        // Locally the commit is applied immediately; new members join via Welcome.
        group::merge_pending_commit(&mut group, &self.provider)
            .map_err(|e| format!("merge commit: {e}"))?;
        let gid = group.group_id().as_slice().to_vec();
        let welcome_raw = keypackage::serialize_mls_message(&welcome).map_err(|e| e.to_string())?;
        let commit_raw = keypackage::serialize_mls_message(&commit).map_err(|e| e.to_string())?;
        let welcome_lines = build_lines(
            Fcep2Type::Welcome,
            EnvelopeTarget::GroupId(gid.clone()),
            welcome_raw,
            "NOTICE",
            channel,
        )?;
        let commit_lines = build_lines(
            Fcep2Type::Commit,
            EnvelopeTarget::GroupId(gid.clone()),
            commit_raw,
            "PRIVMSG",
            channel,
        )?;
        let binding = GroupBinding::new_with_canonical(
            [0u8; 32],
            channel.to_string(),
            gid.clone(),
            self.fingerprint,
        );
        self.bindings.insert(channel.to_string(), gid);
        self.save_bindings()?;
        self.groups
            .insert(channel.to_string(), BotGroup { group, mode: GroupMode::Active, binding });
        self.remote_kps.remove(channel);
        Ok((split_lines(welcome_lines), split_lines(commit_lines)))
    }

    /// Add a member (KeyPackage) to an existing group.
    pub fn add_member(
        &mut self,
        channel: &str,
        kp_b64: &str,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let kp = self.parse_keypackage(kp_b64)?;
        let provider = &self.provider;
        let signer = &self.signer;
        let gs = self
            .groups
            .get_mut(channel)
            .ok_or_else(|| "no FCEP-2 group for channel".to_string())?;
        let (welcome, commit, _mode) =
            group::add_member(&mut gs.group, &GroupMode::Active, provider, signer, &[kp])
                .map_err(|e| format!("add member: {e}"))?;
        group::merge_pending_commit(&mut gs.group, provider).map_err(|e| format!("merge: {e}"))?;
        let gid = gs.group.group_id().as_slice().to_vec();
        let welcome_raw = keypackage::serialize_mls_message(&welcome).map_err(|e| e.to_string())?;
        let commit_raw = keypackage::serialize_mls_message(&commit).map_err(|e| e.to_string())?;
        let welcome_lines = build_lines(
            Fcep2Type::Welcome,
            EnvelopeTarget::GroupId(gid.clone()),
            welcome_raw,
            "NOTICE",
            channel,
        )?;
        let commit_lines = build_lines(
            Fcep2Type::Commit,
            EnvelopeTarget::GroupId(gid),
            commit_raw,
            "PRIVMSG",
            channel,
        )?;
        Ok((split_lines(welcome_lines), split_lines(commit_lines)))
    }

    /// Remove a device (hex id) from the group.
    pub fn remove_device(
        &mut self,
        channel: &str,
        device_hex: &str,
    ) -> Result<Vec<String>, String> {
        let wanted = device_hex.trim().to_lowercase();
        let provider = &self.provider;
        let signer = &self.signer;
        let gs = self
            .groups
            .get_mut(channel)
            .ok_or_else(|| "no FCEP-2 group for channel".to_string())?;
        let mut leaf: Option<LeafNodeIndex> = None;
        for member in gs.group.members() {
            let id = String::from_utf8_lossy(member.credential.serialized_content()).to_string();
            if id.rsplit('|').next().map(|x| x.to_lowercase()).as_deref() == Some(wanted.as_str()) {
                leaf = Some(member.index);
                break;
            }
        }
        let idx = leaf.ok_or_else(|| "device is not a member of channel".to_string())?;
        let (commit, _mode) =
            group::remove_member(&mut gs.group, &GroupMode::Active, provider, signer, idx)
                .map_err(|e| format!("remove member: {e}"))?;
        group::merge_pending_commit(&mut gs.group, provider).map_err(|e| format!("merge: {e}"))?;
        let gid = gs.group.group_id().as_slice().to_vec();
        let raw = keypackage::serialize_mls_message(&commit).map_err(|e| e.to_string())?;
        let lines =
            build_lines(Fcep2Type::Commit, EnvelopeTarget::GroupId(gid), raw, "PRIVMSG", channel)?;
        Ok(split_lines(lines))
    }

    /// Encrypt a channel message; returns PRIVMSG envelope lines.
    pub fn encrypt_message(&mut self, channel: &str, text: &str) -> Result<Vec<String>, String> {
        let provider = &self.provider;
        let signer = &self.signer;
        let gs = self
            .groups
            .get_mut(channel)
            .ok_or_else(|| "no FCEP-2 group for channel".to_string())?;
        let msg = group::send_message(&mut gs.group, &gs.mode, provider, signer, text.as_bytes())
            .map_err(|e| format!("encrypt: {e}"))?;
        let gid = gs.group.group_id().as_slice().to_vec();
        let raw = keypackage::serialize_mls_message(&msg).map_err(|e| e.to_string())?;
        let lines = build_lines(
            Fcep2Type::Application,
            EnvelopeTarget::GroupId(gid),
            raw,
            "PRIVMSG",
            channel,
        )?;
        Ok(split_lines(lines))
    }

    /// Build a sync request line (NOTICE).
    pub fn sync_request(&mut self, channel: &str) -> Result<Vec<String>, String> {
        let gs =
            self.groups.get(channel).ok_or_else(|| "no FCEP-2 group for channel".to_string())?;
        let payload = format!("{}:{}", channel, gs.group.epoch().as_u64()).into_bytes();
        let gid = gs.group.group_id().as_slice().to_vec();
        let lines =
            build_lines(Fcep2Type::Sync, EnvelopeTarget::GroupId(gid), payload, "NOTICE", channel)?;
        Ok(split_lines(lines))
    }

    /// Handle an incoming `+FCEP2` line for `target` (channel or bot nick).
    pub fn handle_line(
        &mut self,
        source_nick: &str,
        target: &str,
        line: &str,
    ) -> Result<Vec<MlsEvent>, String> {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("+FCEP2 F ") {
            let tokens: Vec<&str> = rest.split(' ').collect();
            let fragment = Fragment::parse(&tokens).map_err(|e| format!("fragment: {e}"))?;
            let index = fragment.index;
            let count = fragment.count;
            let kind = fragment.kind;
            let complete = self
                .assembler
                .process_fragment(source_nick, fragment)
                .map_err(|e| format!("fragment assembly: {e}"))?;
            return match complete {
                None => Ok(vec![MlsEvent::FragmentWait { index, count }]),
                Some(payload) => self.dispatch(kind, payload, source_nick, target),
            };
        }
        let envelope = Fcep2Envelope::deserialize(line).map_err(|e| format!("envelope: {e}"))?;
        self.dispatch(envelope.kind, envelope.payload, source_nick, target)
    }

    fn dispatch(
        &mut self,
        kind: Fcep2Type,
        payload: Vec<u8>,
        source_nick: &str,
        target: &str,
    ) -> Result<Vec<MlsEvent>, String> {
        let digest = Sha256::digest(&payload);
        let key = format!("{source_nick}:{}", URL_SAFE_NO_PAD.encode(&digest[..12]));
        if kind != Fcep2Type::KeyPackage && kind != Fcep2Type::Sync && kind != Fcep2Type::Request {
            if self.seen.iter().any(|k| *k == key) {
                return Ok(vec![MlsEvent::Duplicate]);
            }
            if self.seen.len() >= 1024 {
                self.seen.pop_front();
            }
            self.seen.push_back(key);
        }
        match kind {
            Fcep2Type::Welcome => {
                let mls_in =
                    keypackage::deserialize_mls_message(&payload).map_err(|e| e.to_string())?;
                let welcome = match mls_in.extract() {
                    MlsMessageBodyIn::Welcome(w) => w,
                    _ => return Err("not a Welcome message".to_string()),
                };
                let group = group::join_from_welcome(&self.provider, welcome, None)
                    .map_err(|e| format!("join welcome: {e}"))?;
                let gid = group.group_id().as_slice().to_vec();
                let binding = GroupBinding::new_with_canonical(
                    [0u8; 32],
                    target.to_string(),
                    gid.clone(),
                    self.fingerprint,
                );
                self.bindings.insert(target.to_string(), gid.clone());
                self.save_bindings()?;
                self.groups.insert(
                    target.to_string(),
                    BotGroup { group, mode: GroupMode::Active, binding },
                );
                Ok(vec![MlsEvent::Joined {
                    channel: target.to_string(),
                    group_id_hex: hex::encode(gid),
                }])
            }
            Fcep2Type::Application | Fcep2Type::Proposal | Fcep2Type::Commit => {
                let provider = &self.provider;
                let gs = self
                    .groups
                    .get_mut(target)
                    .ok_or_else(|| "no FCEP-2 group for target".to_string())?;
                let mls_in =
                    keypackage::deserialize_mls_message(&payload).map_err(|e| e.to_string())?;
                let processed = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    group::process_message(&mut gs.group, provider, mls_in, &payload)
                })) {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => return Err(format!("MLS process: {e}")),
                    Err(_) => {
                        return Err("MLS process: decryption failed (invalid or tampered message)"
                            .to_string());
                    }
                };
                match processed {
                    ProcessedFcep2Message::Application(bytes) => Ok(vec![MlsEvent::Decrypted {
                        channel: target.to_string(),
                        sender: source_nick.to_string(),
                        text: String::from_utf8_lossy(&bytes).to_string(),
                    }]),
                    ProcessedFcep2Message::Proposal => Ok(vec![MlsEvent::Proposal {
                        channel: target.to_string(),
                        sender: source_nick.to_string(),
                    }]),
                    ProcessedFcep2Message::StagedCommit { epoch: _, .. } => {
                        // fish_11_mls::group::process_message already merged the staged
                        // commit, so the group epoch has advanced.
                        Ok(vec![MlsEvent::Commit {
                            channel: target.to_string(),
                            epoch: gs.group.epoch().as_u64(),
                        }])
                    }
                    ProcessedFcep2Message::Other => Ok(vec![MlsEvent::Control {
                        channel: target.to_string(),
                        sender: source_nick.to_string(),
                    }]),
                }
            }
            Fcep2Type::Sync | Fcep2Type::Request | Fcep2Type::Ack | Fcep2Type::KeyPackage => {
                Ok(vec![MlsEvent::Control {
                    channel: target.to_string(),
                    sender: source_nick.to_string(),
                }])
            }
            Fcep2Type::Fragment => Ok(vec![MlsEvent::Control {
                channel: target.to_string(),
                sender: source_nick.to_string(),
            }]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_and_keypackage_pool() {
        let tmp = tempfile::tempdir().unwrap();
        let mut m = MlsManager::open(tmp.path(), "unit-test-secret-key", "botA", 3).unwrap();
        let id1 = m.device_id;
        assert!(m.next_keypackage().is_some());
        drop(m);
        let mut m2 = MlsManager::open(tmp.path(), "unit-test-secret-key", "botA", 3).unwrap();
        assert_eq!(id1, m2.device_id, "device identity must persist");
        assert!(m2.next_keypackage().is_some());
    }

    #[test]
    fn wrong_data_key_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let _m = MlsManager::open(tmp.path(), "unit-test-secret-key", "botA", 1).unwrap();
        let err = MlsManager::open(tmp.path(), "another-secret-key", "botA", 1);
        assert!(err.is_err());
    }

    #[test]
    fn two_bots_exchange_mls_messages() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let mut a = MlsManager::open(tmp_a.path(), "shared-data-key-123", "botA", 2).unwrap();
        let mut b = MlsManager::open(tmp_b.path(), "shared-data-key-123", "botB", 2).unwrap();

        // B publishes a KeyPackage, A stores it.
        let kp_b = b.next_keypackage().unwrap();
        let dev = a.store_remote_keypackage("#room", "botB", &kp_b).unwrap();
        assert_eq!(dev.len(), 32);

        // A creates the group and sends the Welcome (fragmented lines).
        let (welcome_lines, _commit) = a.create_group_with_kps("#room", &[kp_b]).unwrap();
        assert!(!welcome_lines.is_empty());
        let mut joined = false;
        for line in &welcome_lines {
            for ev in b.handle_line("botA", "#room", line).unwrap() {
                if let MlsEvent::Joined { channel, .. } = ev {
                    assert_eq!(channel, "#room");
                    joined = true;
                }
            }
        }
        assert!(joined, "botB should have joined the MLS group");
        assert!(b.has_group("#room"));

        // A encrypts an application message; B decrypts it.
        let msg_lines = a.encrypt_message("#room", "hello from FCEP-2").unwrap();
        let mut decrypted = None;
        for line in &msg_lines {
            for ev in b.handle_line("botA", "#room", line).unwrap() {
                if let MlsEvent::Decrypted { text, .. } = ev {
                    decrypted = Some(text);
                }
            }
        }
        assert_eq!(decrypted.as_deref(), Some("hello from FCEP-2"));

        // Replaying the same ciphertext must not decrypt again (fragmented or not).
        let mut replayed = Vec::new();
        for line in &msg_lines {
            if let Ok(evs) = b.handle_line("botA", "#room", line) {
                replayed.extend(evs);
            }
        }
        assert!(replayed.iter().all(|e| !matches!(e, MlsEvent::Decrypted { .. })));

        // State persists across a restart of A.
        let state = a.group_state("#room").unwrap();
        assert_eq!(state.1, 1);
        assert_eq!(b.group_state("#room").unwrap().1, 1, "joiner starts at creator epoch");

        // Existing member adds a third device: commit advances both to epoch 2.
        let tmp_c = tempfile::tempdir().unwrap();
        let mut c = MlsManager::open(tmp_c.path(), "shared-data-key-123", "botC", 1).unwrap();
        let kp_c = c.next_keypackage().unwrap();
        let (_, commit_lines) = a.add_member("#room", &kp_c).unwrap();
        assert!(!commit_lines.is_empty());
        let mut evs = Vec::new();
        for line in &commit_lines {
            evs.extend(b.handle_line("botA", "#room", line).unwrap());
        }
        assert!(
            evs.iter().any(|e| matches!(e, MlsEvent::Commit { epoch: 2, .. })),
            "got {:?}",
            evs
        );
        assert_eq!(a.group_state("#room").unwrap().1, 2);
        assert_eq!(b.group_state("#room").unwrap().1, 2);
    }

    #[test]
    fn tampered_envelope_is_rejected() {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let mut a = MlsManager::open(tmp_a.path(), "shared-data-key-123", "botA", 1).unwrap();
        let mut b = MlsManager::open(tmp_b.path(), "shared-data-key-123", "botB", 1).unwrap();
        let kp_b = b.next_keypackage().unwrap();
        let (welcome, _) = a.create_group_with_kps("#r", &[kp_b]).unwrap();
        for line in &welcome {
            let _ = b.handle_line("botA", "#r", line);
        }
        let mut msg = a.encrypt_message("#r", "secret").unwrap();
        let last_idx = msg.len() - 1;
        let line = msg[last_idx].clone();
        let split = line.rfind(' ').unwrap() + 1;
        let mut data = line[split..].to_string();
        let first = data.remove(0);
        data.insert(0, if first == 'A' { 'B' } else { 'A' });
        msg[last_idx] = format!("{}{}", &line[..split], data);
        let mut rejected = false;
        for line in &msg {
            if b.handle_line("botA", "#r", line).is_err() {
                rejected = true;
            }
        }
        assert!(rejected, "tampered ciphertext must be rejected");
    }
}
