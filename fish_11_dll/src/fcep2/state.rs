//! FCEP-2 session state: MLS provider, local device and groups.
//!
//! All cryptographic group operations are delegated to `fish_11_mls`
//! (OpenMLS, RFC 9420). This module only owns the mIRC-side state and the
//! encrypted local persistence.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use fish_11_mls::group::GroupMode;
use fish_11_mls::identity::{self, Casemapping, DeviceIdentity, GroupBinding, TrustState};
use fish_11_mls::keypackage::TrackedKeyPackage;
use fish_11_mls::persistence::CommitConflictData;
use fish_11_mls::storage::{SqliteOpenMlsProvider, StorageKeys};
use once_cell::sync::Lazy;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::unified_error::DllError;

/// Local MLS device: identity, credential and signing keys.
pub struct DeviceSession {
    pub identity: DeviceIdentity,
    pub credential: CredentialWithKey,
    pub signer: SignatureKeyPair,
    pub network_id: [u8; 32],
}

/// A local MLS group bound to an IRC channel.
pub struct GroupSession {
    pub group: MlsGroup,
    pub mode: GroupMode,
    pub binding: GroupBinding,
    pub conflict: Option<CommitConflictData>,
    pub policy: String,
    pub diagnostics: VecDeque<String>,
    pub pending_add: Vec<KeyPackage>,
    pub pending_remove: Vec<LeafNodeIndex>,
    pub pending_update: bool,
}

impl GroupSession {
    pub fn diag(&mut self, msg: impl Into<String>) {
        let msg = format!("{} {}", chrono::Utc::now().format("%H:%M:%S"), msg.into());
        if self.diagnostics.len() >= 256 {
            self.diagnostics.pop_front();
        }
        self.diagnostics.push_back(msg);
    }

    pub fn group_id(&self) -> Vec<u8> {
        self.binding.mls_group_id.clone()
    }
}

/// OpenMLS provider backed by the master-key-encrypted SQLite store.
pub static PROVIDER: Lazy<Mutex<Option<SqliteOpenMlsProvider>>> = Lazy::new(|| Mutex::new(None));
pub static DEVICE: Lazy<Mutex<Option<DeviceSession>>> = Lazy::new(|| Mutex::new(None));
pub static GROUPS: Lazy<Mutex<HashMap<String, GroupSession>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
pub static TRUST: Lazy<Mutex<HashMap<[u8; 16], TrustState>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
pub static KEYPOOL: Lazy<Mutex<Vec<TrackedKeyPackage>>> = Lazy::new(|| Mutex::new(Vec::new()));
pub static REMOTE_KEYPACKAGES: Lazy<Mutex<Vec<String>>> = Lazy::new(|| Mutex::new(Vec::new()));

pub fn mirc_dir() -> Result<PathBuf, DllError> {
    std::env::var_os("MIRCDIR").map(PathBuf::from).ok_or_else(|| {
        DllError::ConfigError(
            "MIRCDIR not set (FiSH11_SetMircDir must be called first)".to_string(),
        )
    })
}

pub fn master_key() -> Result<zeroize::Zeroizing<[u8; 32]>, DllError> {
    crate::dll_interface::fish11_masterkey::get_master_key_from_memory()
        .ok_or(DllError::MasterKeyLocked)
}

/// Run `f` with the process-wide MLS provider, initializing it on first use.
pub fn with_provider<R>(
    f: impl FnOnce(&SqliteOpenMlsProvider) -> Result<R, DllError>,
) -> Result<R, DllError> {
    let mut guard = PROVIDER.lock();
    if guard.is_none() {
        let mk = master_key()?;
        let keys = StorageKeys::derive_from_master_key(&mk);
        let path = mirc_dir()?.join("fcep2-openmls.db");
        let provider = SqliteOpenMlsProvider::open(path, keys)
            .map_err(|e| DllError::ConfigError(format!("FCEP-2 storage: {e}")))?;
        *guard = Some(provider);
    }
    f(guard.as_ref().expect("provider initialized"))
}

/// Run `f` with the local device, loading or creating it on first use.
pub fn with_device<R>(
    label: &str,
    f: impl FnOnce(&SqliteOpenMlsProvider, &DeviceSession) -> Result<R, DllError>,
) -> Result<R, DllError> {
    with_provider(|provider| {
        let mut guard = DEVICE.lock();
        if guard.is_none() {
            *guard = Some(load_or_create_device(provider, label)?);
        }
        f(provider, guard.as_ref().expect("device initialized"))
    })
}

/// Run `f` with the group bound to `channel`.
pub fn with_group<R>(
    channel: &str,
    f: impl FnOnce(&SqliteOpenMlsProvider, &DeviceSession, &mut GroupSession) -> Result<R, DllError>,
) -> Result<R, DllError> {
    with_device("mIRC_User", |provider, device| {
        let mut groups = GROUPS.lock();
        let group = groups.get_mut(channel).ok_or_else(|| {
            DllError::KeyNotFound(format!("no FCEP-2 group for channel {channel}"))
        })?;
        f(provider, device, group)
    })
}

// ============================================================
// Device identity persistence (encrypted with the master key)
// ============================================================

#[derive(Serialize, Deserialize)]
struct DeviceFile {
    device_id: [u8; 16],
    fingerprint: [u8; 32],
    label: String,
    network_id: [u8; 32],
    signer: SignatureKeyPair,
}

const DEVICE_MAGIC: &[u8; 6] = b"F11DEV";
const DEVICE_NONCE: usize = 12;

fn device_path() -> Result<PathBuf, DllError> {
    Ok(mirc_dir()?.join("fcep2-device.bin"))
}

fn seal(master: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, DllError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    let nonce_bytes = crate::utils::generate_random_bytes(DEVICE_NONCE);
    let cipher = ChaCha20Poly1305::new(&Key::from(*master));
    let ciphertext = cipher.encrypt(&Nonce::try_from(nonce_bytes.as_slice()).expect("12-byte nonce"), plaintext).map_err(|_| {
        DllError::EncryptionFailed {
            context: "FCEP-2 device file".to_string(),
            cause: "AEAD encryption failed".to_string(),
        }
    })?;
    let mut out = DEVICE_MAGIC.to_vec();
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_sealed(master: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, DllError> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    if data.len() < DEVICE_MAGIC.len() + DEVICE_NONCE || &data[..DEVICE_MAGIC.len()] != DEVICE_MAGIC
    {
        return Err(DllError::ConfigMalformed("invalid FCEP-2 device file".to_string()));
    }
    let nonce = &data[DEVICE_MAGIC.len()..DEVICE_MAGIC.len() + DEVICE_NONCE];
    let ct = &data[DEVICE_MAGIC.len() + DEVICE_NONCE..];
    let cipher = ChaCha20Poly1305::new(&Key::from(*master));
    cipher.decrypt(&Nonce::try_from(nonce).expect("12-byte nonce"), ct).map_err(|_| {
        DllError::ConfigMalformed(
            "FCEP-2 device file cannot be decrypted with the current master key".to_string(),
        )
    })
}

fn load_or_create_device(
    provider: &SqliteOpenMlsProvider,
    label: &str,
) -> Result<DeviceSession, DllError> {
    let master = master_key()?;
    let path = device_path()?;

    let (device_id, fingerprint, label, network_id, signer) = if path.exists() {
        let data = std::fs::read(&path)?;
        let plain = open_sealed(&master, &data)?;
        let file: DeviceFile = serde_json::from_slice(&plain)
            .map_err(|e| DllError::ConfigMalformed(format!("FCEP-2 device file: {e}")))?;
        if file.signer.signature_scheme()
            != fish_11_mls::provider::FCEP2_CIPHERSUITE.signature_algorithm()
        {
            return Err(DllError::ConfigMalformed(
                "FCEP-2.0 device file is no longer supported; delete fcep2-device.bin to migrate to FCEP-2.1"
                    .to_string(),
            ));
        }
        (file.device_id, file.fingerprint, file.label, file.network_id, file.signer)
    } else {
        let device_id = identity::generate_device_id();
        let network_id = identity::generate_network_id();
        let cred_label = format!("{}|{}", label, hex16(&device_id));
        let (_cred, signer) = identity::generate_identity(provider, &cred_label).map_err(to_dll)?;
        let fingerprint = identity::fingerprint_from_key(&signer.to_public_vec());
        let file =
            DeviceFile { device_id, fingerprint, label: label.to_string(), network_id, signer };
        let json = serde_json::to_vec(&file)
            .map_err(|e| DllError::ProcessingError(format!("device serialize: {e}")))?;
        let sealed = seal(&master, &json)?;
        std::fs::write(&path, sealed)?;
        (device_id, fingerprint, label.to_string(), network_id, file.signer)
    };

    let credential_identity = format!("{}|{}", label, hex16(&device_id));
    let credential = CredentialWithKey {
        credential: BasicCredential::new(credential_identity.into_bytes()).into(),
        signature_key: signer.to_public_vec().into(),
    };

    Ok(DeviceSession {
        identity: DeviceIdentity::new(device_id, fingerprint, label),
        credential,
        signer,
        network_id,
    })
}

pub fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn parse_hex16(s: &str) -> Result<[u8; 16], DllError> {
    let raw = hex::decode(s.trim()).map_err(|e| DllError::InvalidInput {
        param: "device_id".to_string(),
        reason: e.to_string(),
    })?;
    raw.as_slice().try_into().map_err(|_| DllError::InvalidInput {
        param: "device_id".to_string(),
        reason: "expected 16 bytes (32 hex chars)".to_string(),
    })
}

pub fn to_dll(e: fish_11_mls::error::Fcep2Error) -> DllError {
    DllError::ProcessingError(e.to_string())
}

pub fn casemapping() -> Casemapping {
    Casemapping::Rfc1459
}

/// Find a member leaf by the 128-bit device id embedded in its credential.
pub fn find_member_by_device(group: &MlsGroup, device_id: &[u8; 16]) -> Option<LeafNodeIndex> {
    let wanted = hex16(device_id);
    for member in group.members() {
        let identity = member.credential.serialized_content();
        let label = String::from_utf8_lossy(identity);
        if label.ends_with(&wanted) {
            return Some(member.index);
        }
    }
    None
}

/// Device ids of all current members, as (device_id, leaf index).
pub fn member_devices(group: &MlsGroup) -> Vec<([u8; 16], LeafNodeIndex)> {
    let mut out = Vec::new();
    for member in group.members() {
        let identity = String::from_utf8_lossy(member.credential.serialized_content()).to_string();
        if let Some(hex) = identity.rsplit('|').next() {
            if let Ok(id) = parse_hex16(hex) {
                out.push((id, member.index));
            }
        }
    }
    out
}
