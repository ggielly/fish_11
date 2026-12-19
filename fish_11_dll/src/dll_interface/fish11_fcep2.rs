//! FCEP-2 DLL interface for mIRC (MLS over IRC, RFC 9420).
//!
//! The cryptographic core is `fish_11_mls` (OpenMLS). This module only
//! translates the mIRC `$dll()` string contracts into calls on that core and
//! owns the per-process session state.

#![allow(unused_doc_comments)]

use std::collections::VecDeque;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use fish_11_mls::envelope::{EnvelopeTarget, Fcep2Envelope, Fcep2Type};
use fish_11_mls::fragment::{Fragment, FragmentAssembler, fragment_payload};
use fish_11_mls::group::{self, GroupMode, ProcessedFcep2Message};
use fish_11_mls::identity::{self, GroupBinding, TrustState};
use fish_11_mls::keypackage::{self, KeyPackageStatus};
use fish_11_mls::persistence::CommitConflictData;
use fish_11_mls::provider::build_group_config;
use once_cell::sync::Lazy;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tls_codec::Deserialize as TlsDeserialize;

use crate::fcep2::state::{
    GROUPS, GroupSession, KEYPOOL, PROVIDER, REMOTE_KEYPACKAGES, TRUST, casemapping,
    find_member_by_device, hex16, member_devices, parse_hex16, to_dll, with_device, with_group,
    with_provider,
};
use crate::platform_types::{BOOL, HWND};
use crate::unified_error::DllError;
use crate::{buffer_utils, dll_function_identifier};

static ASSEMBLER: Lazy<Mutex<FragmentAssembler>> =
    Lazy::new(|| Mutex::new(FragmentAssembler::new()));
static DEDUP: Lazy<Mutex<VecDeque<String>>> = Lazy::new(|| Mutex::new(VecDeque::new()));

// ============================================================
// Helpers
// ============================================================

fn b64e(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn random16() -> [u8; 16] {
    let mut id = [0u8; 16];
    let bytes = crate::utils::generate_random_bytes(16);
    id.copy_from_slice(&bytes[..16]);
    id
}

/// True if this object was already seen (and records it otherwise).
fn seen(key: &str) -> bool {
    let mut dedup = DEDUP.lock();
    if dedup.iter().any(|k| k == key) {
        return true;
    }
    if dedup.len() >= 512 {
        dedup.pop_front();
    }
    dedup.push_back(key.to_string());
    false
}

fn parse_keypackage(provider: &impl OpenMlsProvider, b64: &str) -> Result<KeyPackage, DllError> {
    let raw = URL_SAFE_NO_PAD.decode(b64.trim()).map_err(|e| DllError::InvalidInput {
        param: "keypackage".into(),
        reason: e.to_string(),
    })?;
    let kp_in = KeyPackageIn::tls_deserialize(&mut raw.as_slice())
        .map_err(|e| DllError::TlsCodec(format!("KeyPackage: {e}")))?;
    kp_in
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| DllError::KeyInvalid { reason: format!("KeyPackage rejected: {e}") })
}

/// Build one or more IRC lines for an MLS payload, fragmenting if needed.
fn build_lines(
    kind: Fcep2Type,
    target: EnvelopeTarget,
    payload: Vec<u8>,
    command: &str,
    destination: &str,
) -> Result<String, DllError> {
    let envelope = Fcep2Envelope { kind, target, payload: payload.clone() };
    match envelope.serialize_for_irc(command, destination) {
        Ok(line) => Ok(line),
        Err(fish_11_mls::error::Fcep2Error::LineOverflow) => {
            let fragments = fragment_payload(random16(), kind, &payload).map_err(to_dll)?;
            let mut lines = Vec::new();
            for fragment in fragments {
                lines.push(fragment.serialize_for_irc(command, destination).map_err(to_dll)?);
            }
            Ok(lines.join("\n"))
        }
        Err(e) => Err(to_dll(e)),
    }
}

fn group_target(group: &MlsGroup) -> EnvelopeTarget {
    EnvelopeTarget::GroupId(group.group_id().as_slice().to_vec())
}

fn find_channel_by_group_id(gid: &[u8]) -> Option<String> {
    GROUPS
        .lock()
        .iter()
        .find(|(_, gs)| gs.binding.mls_group_id.as_slice() == gid)
        .map(|(chan, _)| chan.clone())
}

// ============================================================
// Device / KeyPackage
// ============================================================

/// Input: `[display_label]`
/// Output: `OK <device_id_hex> <credential_fingerprint_hex>`
dll_function_identifier!(FiSH11_FCEP2_InitDevice, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let label = if input.trim().is_empty() { "mIRC_User" } else { input.trim() };
    with_device(label, |_provider, device| {
        Ok(format!(
            "OK {} {}",
            hex16(&device.identity.device_id),
            hex32(&device.identity.fingerprint)
        ))
    })
});

/// Input: `[display_label]`
/// Output: `KEYPACKAGE <base64_keypackage>`
dll_function_identifier!(FiSH11_FCEP2_GenKeyPackage, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let label = if input.trim().is_empty() { "mIRC_User" } else { input.trim() };
    with_device(label, |provider, device| {
        let generated = keypackage::generate_keypackages(
            provider,
            &device.signer,
            &device.credential,
            device.identity.device_id,
            1,
        )
        .map_err(to_dll)?;
        let (_, tracked) = generated.into_iter().next().ok_or_else(|| {
            DllError::ProcessingError("keypackage generation returned nothing".to_string())
        })?;
        let out = tracked.b64.clone();
        KEYPOOL.lock().push(tracked);
        Ok(format!("KEYPACKAGE {}", out))
    })
});

/// Input: `<count>`
/// Output: `POOL_FILLED count=<n> ready=<ready_count>`
dll_function_identifier!(FiSH11_FCEP2_FillKeyPackagePool, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let count: usize = input.trim().parse().unwrap_or(10).min(50);
    with_device("mIRC_User", |provider, device| {
        let generated = keypackage::generate_keypackages(
            provider,
            &device.signer,
            &device.credential,
            device.identity.device_id,
            count,
        )
        .map_err(to_dll)?;
        let mut pool = KEYPOOL.lock();
        let n = generated.len();
        for (_, tracked) in generated {
            pool.push(tracked);
        }
        let ready = pool.iter().filter(|kp| kp.status == KeyPackageStatus::Available).count();
        Ok(format!("POOL_FILLED count={} ready={}", n, ready))
    })
});

/// Input: `<#channel> <device_id_hex|ALL>`
/// Output: `KEYPACKAGE_RESPONSE <b64_kp> ...`
dll_function_identifier!(FiSH11_FCEP2_RequestKeyPackage, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("device_id".to_string()));
    }
    let mut out: Vec<String> = Vec::new();
    {
        let pool = KEYPOOL.lock();
        for kp in pool.iter().filter(|kp| kp.status == KeyPackageStatus::Available) {
            if parts[1] == "ALL" || hex16(&kp.device_id) == parts[1] {
                out.push(kp.b64.clone());
            }
        }
    }
    out.extend(REMOTE_KEYPACKAGES.lock().iter().cloned());
    if out.is_empty() {
        return Ok("KEYPACKAGE_RESPONSE NONE".to_string());
    }
    out.truncate(10);
    Ok(format!("KEYPACKAGE_RESPONSE {}", out.join(" ")))
});

// ============================================================
// Group lifecycle
// ============================================================

/// Input: `<#channel> [<b64_keypackage> ...]`
/// Output: `GROUP_CREATED<SOH><gid_b64><SOH><welcome line|NONE><SOH><commit line|NONE>`
dll_function_identifier!(FiSH11_FCEP2_CreateGroup, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let mut parts = input.splitn(2, ' ');
    let channel = parts.next().unwrap_or("").trim();
    if channel.is_empty() {
        return Err(DllError::MissingParameter("channel".to_string()));
    }
    let kp_text = parts.next().unwrap_or("").trim().to_string();

    with_device("mIRC_User", |provider, device| {
        let keypackages: Vec<KeyPackage> = if kp_text.is_empty() {
            Vec::new()
        } else {
            let mut v = Vec::new();
            for token in kp_text.split_whitespace() {
                v.push(parse_keypackage(provider, token)?);
            }
            v
        };

        let (mut group, welcome_raw, commit_raw) = if keypackages.is_empty() {
            let group = MlsGroup::new(
                provider,
                &device.signer,
                &build_group_config(),
                device.credential.clone(),
            )
            .map_err(|e| DllError::ProcessingError(format!("create group: {e}")))?;
            (group, None, None)
        } else {
            let (mut group, welcome, commit, _mode) = group::create_group(
                provider,
                &device.signer,
                device.credential.clone(),
                &keypackages,
            )
            .map_err(to_dll)?;
            group::merge_pending_commit(&mut group, provider).map_err(to_dll)?;
            (
                group,
                Some(keypackage::serialize_mls_message(&welcome).map_err(to_dll)?),
                Some(keypackage::serialize_mls_message(&commit).map_err(to_dll)?),
            )
        };

        let gid = group.group_id().as_slice().to_vec();
        // Ready-to-send transport lines (Welcome => NOTICE, Commit => PRIVMSG).
        let welcome_line = match welcome_raw {
            Some(raw) => build_lines(
                Fcep2Type::Welcome,
                EnvelopeTarget::GroupId(gid.clone()),
                raw,
                "NOTICE",
                channel,
            )?,
            None => "NONE".to_string(),
        };
        let commit_line = match commit_raw {
            Some(raw) => build_lines(
                Fcep2Type::Commit,
                EnvelopeTarget::GroupId(gid.clone()),
                raw,
                "PRIVMSG",
                channel,
            )?,
            None => "NONE".to_string(),
        };
        let binding = GroupBinding::new(
            device.network_id,
            casemapping(),
            channel,
            gid.clone(),
            device.identity.fingerprint,
        );
        let mut session = GroupSession {
            group,
            mode: GroupMode::Active,
            binding,
            conflict: None,
            policy: "BEST_EFFORT".to_string(),
            diagnostics: VecDeque::new(),
            pending_add: Vec::new(),
            pending_remove: Vec::new(),
            pending_update: false,
        };
        session.diag("group created");
        GROUPS.lock().insert(channel.to_string(), session);

        Ok(format!(
            "GROUP_CREATED{0}{1}{0}{2}{0}{3}",
            '\u{1}',
            b64e(&gid),
            welcome_line,
            commit_line
        ))
    })
});

/// Input: `<#channel>`
/// Output: `STATE channel=<#channel> group_id=<hex> epoch=<n> in_conflict=<0|1>`
dll_function_identifier!(FiSH11_FCEP2_GetGroupState, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let channel = input.trim();
    let groups = GROUPS.lock();
    let gs = match groups.get(channel) {
        Some(g) => g,
        None => return Ok(format!("NO_GROUP {}", channel)),
    };
    let gid: String = gs.binding.mls_group_id.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(format!(
        "STATE channel={} group_id={} epoch={} in_conflict={}",
        channel,
        gid,
        gs.group.epoch().as_u64(),
        if gs.conflict.is_some() { 1 } else { 0 }
    ))
});

/// Input: `<#channel>`
/// Output: `OK conflict resolved for <#channel>`
dll_function_identifier!(FiSH11_FCEP2_ResolveConflict, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let channel = input.trim();
    with_group(channel, |_provider, _device, gs| {
        if gs.conflict.is_some() {
            gs.conflict = None;
            gs.mode = GroupMode::Active;
            gs.diag("conflict resolved by user (local branch kept)");
            Ok(format!("OK conflict resolved for {}", channel))
        } else {
            Ok(format!("OK no conflict for {}", channel))
        }
    })
});

// ============================================================
// Trust
// ============================================================

/// Input: `<device_id_hex> <UNKNOWN|TOFU|VERIFIED|CHANGED|REVOKED>`
/// Output: `OK trust updated for <device_id_hex>`
dll_function_identifier!(FiSH11_FCEP2_SetTrust, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("trust_state".to_string()));
    }
    let device_id = parse_hex16(parts[0])?;
    let trust = match parts[1].trim().to_uppercase().as_str() {
        "UNKNOWN" => TrustState::Unknown,
        "TOFU" => TrustState::Tofu,
        "VERIFIED" => TrustState::Verified,
        "CHANGED" => TrustState::Changed,
        "REVOKED" => TrustState::Revoked,
        other => {
            return Err(DllError::InvalidInput {
                param: "trust_state".to_string(),
                reason: format!("unknown trust state {other}"),
            });
        }
    };
    TRUST.lock().insert(device_id, trust);
    Ok(format!("OK trust updated for {}", hex16(&device_id)))
});

// ============================================================
// Proposals / commits
// ============================================================

/// Input: `<#channel> <ADD|REMOVE|UPDATE> <keypackage_b64|device_id_hex>`
/// Output: `PROPOSAL_CACHED <id_hex> pending=<count>`
dll_function_identifier!(FiSH11_FCEP2_SubmitProposal, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("op".to_string()));
    }
    let channel = parts[0];
    let op = parts[1].to_uppercase();
    let arg = parts.get(2).copied().unwrap_or("").trim().to_string();
    let pid = random16();

    with_group(channel, |provider, _device, gs| {
        match op.as_str() {
            "ADD" => {
                let kp = parse_keypackage(provider, &arg)?;
                gs.pending_add.push(kp);
            }
            "REMOVE" => {
                let device_id = parse_hex16(&arg)?;
                let index = find_member_by_device(&gs.group, &device_id).ok_or_else(|| {
                    DllError::KeyNotFound(format!("device {} not in group", hex16(&device_id)))
                })?;
                gs.pending_remove.push(index);
            }
            "UPDATE" => {
                gs.pending_update = true;
            }
            other => {
                return Err(DllError::InvalidInput {
                    param: "op".to_string(),
                    reason: format!("expected ADD, REMOVE or UPDATE, got {other}"),
                });
            }
        }
        Ok(())
    })?;

    let pending = {
        let groups = GROUPS.lock();
        let gs = groups.get(channel).expect("group exists");
        gs.pending_add.len() + gs.pending_remove.len()
    };
    Ok(format!("PROPOSAL_CACHED {} pending={}", hex16(&pid), pending))
});

/// Input: `<#channel>`
/// Output: `COMMIT_SENT epoch=<n> <envelope lines>`
dll_function_identifier!(FiSH11_FCEP2_SendCommit, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let channel = input.trim();
    with_group(channel, |provider, device, gs| {
        let commit = if !gs.pending_add.is_empty() || !gs.pending_remove.is_empty() {
            if !gs.pending_remove.is_empty() {
                let index = gs.pending_remove.remove(0);
                let (commit, _mode) = group::remove_member(
                    &mut gs.group,
                    &GroupMode::Active,
                    provider,
                    &device.signer,
                    index,
                )
                .map_err(to_dll)?;
                commit
            } else {
                let kps = std::mem::take(&mut gs.pending_add);
                let (welcome, commit, _mode) = group::add_member(
                    &mut gs.group,
                    &GroupMode::Active,
                    provider,
                    &device.signer,
                    &kps,
                )
                .map_err(to_dll)?;
                let _ = welcome;
                commit
            }
        } else if gs.pending_update {
            gs.pending_update = false;
            let (proposal, _) = group::propose_self_update(
                &mut gs.group,
                &GroupMode::Active,
                provider,
                &device.signer,
            )
            .map_err(to_dll)?;
            let _ = proposal;
            let (commit, _mode) = group::commit_pending_proposals(
                &mut gs.group,
                &GroupMode::Active,
                provider,
                &device.signer,
            )
            .map_err(to_dll)?;
            commit
        } else {
            let (commit, _mode) = group::commit_pending_proposals(
                &mut gs.group,
                &GroupMode::Active,
                provider,
                &device.signer,
            )
            .map_err(to_dll)?;
            commit
        };

        group::merge_pending_commit(&mut gs.group, provider).map_err(to_dll)?;
        gs.mode = GroupMode::Active;
        let epoch = gs.group.epoch().as_u64();
        let raw = keypackage::serialize_mls_message(&commit).map_err(to_dll)?;
        let lines =
            build_lines(Fcep2Type::Commit, group_target(&gs.group), raw, "PRIVMSG", channel)?;
        gs.diag(format!("commit sent epoch={}", epoch));
        Ok(format!("COMMIT_SENT epoch={} {}", epoch, lines))
    })
});

/// Input: `<#channel> <device_id_hex>`
/// Output: `REMOVAL_COMMITTED epoch=<n> <envelope lines>`
dll_function_identifier!(FiSH11_FCEP2_RemoveDevice, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("device_id".to_string()));
    }
    let channel = parts[0];
    let device_id = parse_hex16(parts[1])?;
    with_group(channel, |provider, device, gs| {
        let index = find_member_by_device(&gs.group, &device_id).ok_or_else(|| {
            DllError::KeyNotFound(format!("device {} not in group", hex16(&device_id)))
        })?;
        let (commit, _mode) = group::remove_member(
            &mut gs.group,
            &GroupMode::Active,
            provider,
            &device.signer,
            index,
        )
        .map_err(to_dll)?;
        group::merge_pending_commit(&mut gs.group, provider).map_err(to_dll)?;
        let epoch = gs.group.epoch().as_u64();
        let raw = keypackage::serialize_mls_message(&commit).map_err(to_dll)?;
        let lines =
            build_lines(Fcep2Type::Commit, group_target(&gs.group), raw, "PRIVMSG", channel)?;
        gs.diag(format!("device removed epoch={}", epoch));
        Ok(format!("REMOVAL_COMMITTED epoch={} {}", epoch, lines))
    })
});

// ============================================================
// Message processing
// ============================================================

/// Input: `<source_nick> <target_channel_or_nick> <full_fcep2_line>`
/// Output: `DECRYPTED <nick> <channel> <plaintext>` | `JOINED ...` |
///         `FRAGMENT_WAIT n/total` | `CONTROL ...` | `DUPLICATE_SKIPPED`
dll_function_identifier!(FiSH11_FCEP2_ProcessMessage, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return Err(DllError::InvalidInput {
            param: "input".to_string(),
            reason: "expected <source> <target> <fcep2 line>".to_string(),
        });
    }
    let source = parts[0];
    let target = parts[1];
    let line = parts[2].trim();

    // Fragment reassembly.
    if let Some(rest) = line.strip_prefix("+FCEP2 F ") {
        let tokens: Vec<&str> = rest.split(' ').collect();
        let fragment = Fragment::parse(&tokens).map_err(to_dll)?;
        let index = fragment.index;
        let count = fragment.count;
        let kind = fragment.kind;
        let complete = ASSEMBLER.lock().process_fragment(source, fragment).map_err(to_dll)?;
        return match complete {
            None => Ok(format!("FRAGMENT_WAIT {}/{}", index + 1, count)),
            Some(payload) => dispatch_payload(kind, payload, source, target),
        };
    }

    let envelope = Fcep2Envelope::deserialize(line).map_err(to_dll)?;
    let dedup_key = format!("{}:{}", target, URL_SAFE_NO_PAD.encode(&envelope.payload));
    if seen(&dedup_key) {
        return Ok("DUPLICATE_SKIPPED".to_string());
    }
    dispatch_payload(envelope.kind, envelope.payload, source, target)
});

fn dispatch_payload(
    kind: Fcep2Type,
    payload: Vec<u8>,
    source: &str,
    target: &str,
) -> Result<String, DllError> {
    match kind {
        Fcep2Type::Application | Fcep2Type::Proposal | Fcep2Type::Commit => {
            with_group(target, |provider, _device, gs| {
                let mls_in = keypackage::deserialize_mls_message(&payload).map_err(to_dll)?;
                match group::process_message(&mut gs.group, provider, mls_in, &payload)
                    .map_err(to_dll)?
                {
                    ProcessedFcep2Message::Application(text) => {
                        let text = String::from_utf8_lossy(&text).to_string();
                        Ok(format!("DECRYPTED {} {} {}", source, target, text))
                    }
                    ProcessedFcep2Message::Proposal => {
                        gs.diag(format!("proposal from {}", source));
                        Ok(format!("PROPOSAL_RECEIVED from {}", source))
                    }
                    ProcessedFcep2Message::StagedCommit { epoch, commit_hash, commit_bytes } => {
                        let new_mode = group::classify_staged_commit(
                            &gs.group,
                            &gs.mode,
                            epoch,
                            &commit_hash,
                            &commit_bytes,
                        );
                        match new_mode {
                            GroupMode::CommitConflict(conflict) => {
                                gs.conflict = Some(conflict);
                                gs.mode = GroupMode::CommitConflict(
                                    gs.conflict.clone().expect("conflict stored"),
                                );
                                gs.diag(format!("commit conflict at epoch {}", epoch));
                                Ok(format!("CONFLICT_DETECTED epoch={}", epoch))
                            }
                            _ => {
                                group::merge_pending_commit(&mut gs.group, provider)
                                    .map_err(to_dll)?;
                                gs.mode = GroupMode::Active;
                                let new_epoch = gs.group.epoch().as_u64();
                                gs.diag(format!("commit applied epoch={}", new_epoch));
                                Ok(format!("COMMIT_APPLIED epoch={}", new_epoch))
                            }
                        }
                    }
                    ProcessedFcep2Message::Other => Ok("CONTROL other MLS message".to_string()),
                }
            })
        }
        Fcep2Type::Welcome => with_device("mIRC_User", |provider, device| {
            let mls_in = keypackage::deserialize_mls_message(&payload).map_err(to_dll)?;
            let welcome = match mls_in.extract() {
                MlsMessageBodyIn::Welcome(welcome) => welcome,
                _ => return Err(DllError::ProcessingError("not a Welcome message".to_string())),
            };
            let group = group::join_from_welcome(provider, welcome, None).map_err(to_dll)?;
            let gid = group.group_id().as_slice().to_vec();
            let binding = GroupBinding::new(
                device.network_id,
                casemapping(),
                target,
                gid.clone(),
                device.identity.fingerprint,
            );
            let mut session = GroupSession {
                group,
                mode: GroupMode::Active,
                binding,
                conflict: None,
                policy: "BEST_EFFORT".to_string(),
                diagnostics: VecDeque::new(),
                pending_add: Vec::new(),
                pending_remove: Vec::new(),
                pending_update: false,
            };
            session.diag(format!("joined from Welcome ({})", source));
            GROUPS.lock().insert(target.to_string(), session);
            Ok(format!("JOINED {} {}", target, b64e(&gid)))
        }),
        Fcep2Type::KeyPackage => {
            REMOTE_KEYPACKAGES.lock().push(URL_SAFE_NO_PAD.encode(&payload));
            Ok(format!("CONTROL KEYPACKAGE_RECEIVED from {}", source))
        }
        Fcep2Type::Sync | Fcep2Type::Request => Ok("SYNC_NO_CHANGE".to_string()),
        Fcep2Type::Ack => Ok(format!("CONTROL Ack from {}", source)),
        Fcep2Type::Fragment => Ok("CONTROL unexpected fragment".to_string()),
    }
}

/// Input: `<#channel> <plaintext>`
/// Output: transmittable envelope lines (`+FCEP2 A ...` or fragments)
dll_function_identifier!(FiSH11_FCEP2_EncryptMsg, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("plaintext".to_string()));
    }
    let channel = parts[0];
    let plaintext = parts[1];
    with_group(channel, |provider, device, gs| {
        let msg = group::send_message(
            &mut gs.group,
            &gs.mode,
            provider,
            &device.signer,
            plaintext.as_bytes(),
        )
        .map_err(to_dll)?;
        let raw = keypackage::serialize_mls_message(&msg).map_err(to_dll)?;
        let lines =
            build_lines(Fcep2Type::Application, group_target(&gs.group), raw, "PRIVMSG", channel)?;
        gs.diag(format!("encrypted {} bytes", plaintext.len()));
        Ok(lines)
    })
});

/// Input: `<#channel> <+FCEP2... line>`
/// Output: `<plaintext>`
dll_function_identifier!(FiSH11_FCEP2_DecryptMsg, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("line".to_string()));
    }
    let channel = parts[0];
    let line = parts[1].trim();
    let envelope = Fcep2Envelope::deserialize(line).map_err(to_dll)?;
    if envelope.kind != Fcep2Type::Application {
        return Err(DllError::InvalidInput {
            param: "line".to_string(),
            reason: "not an application message".to_string(),
        });
    }
    with_group(channel, |provider, _device, gs| {
        let mls_in = keypackage::deserialize_mls_message(&envelope.payload).map_err(to_dll)?;
        match group::process_message(&mut gs.group, provider, mls_in, &envelope.payload)
            .map_err(to_dll)?
        {
            ProcessedFcep2Message::Application(text) => {
                Ok(String::from_utf8_lossy(&text).to_string())
            }
            _ => Err(DllError::ProcessingError("unexpected MLS message type".to_string())),
        }
    })
});

// ============================================================
// Synchronization
// ============================================================

/// Input: `<#channel>`
/// Output: `SYNC_REQUEST <+FCEP2 S ... envelope>`
dll_function_identifier!(FiSH11_FCEP2_SyncGroup, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let channel = input.trim();
    with_group(channel, |_provider, _device, gs| {
        let request_id = random16();
        let payload = format!("{}:{}", channel, gs.group.epoch().as_u64()).into_bytes();
        let line = build_lines(
            Fcep2Type::Sync,
            EnvelopeTarget::RequestId(request_id),
            payload,
            "NOTICE",
            channel,
        )?;
        gs.diag("sync request generated");
        Ok(format!("SYNC_REQUEST {}", line))
    })
});

/// Input: `<source_nick> <target> <+FCEP2 S|R ... line>`
/// Output: `SYNC_RESPONSE <b64>` | `SYNC_NO_CHANGE` | `SYNC_APPLIED epoch=<n>`
dll_function_identifier!(FiSH11_FCEP2_ProcessSync, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(3, ' ').collect();
    if parts.len() < 3 {
        return Err(DllError::MissingParameter("sync line".to_string()));
    }
    let target = parts[1];
    let envelope = Fcep2Envelope::deserialize(parts[2].trim()).map_err(to_dll)?;
    match envelope.kind {
        Fcep2Type::Sync => {
            // A sync object MUST NOT mutate group state (draft §18).
            let response = b64e(&envelope.payload);
            Ok(format!("SYNC_RESPONSE {}", response))
        }
        Fcep2Type::Request => {
            let groups = GROUPS.lock();
            if let Some(gs) = groups.get(target) {
                let summary = format!("{}:{}", target, gs.group.epoch().as_u64());
                Ok(format!("SYNC_RESPONSE {}", b64e(summary.as_bytes())))
            } else {
                Ok("SYNC_NO_CHANGE".to_string())
            }
        }
        _ => Ok("SYNC_NO_CHANGE".to_string()),
    }
});

// ============================================================
// State export / import (non-secret metadata only)
// ============================================================

#[derive(Serialize, Deserialize)]
struct ExportData {
    channel: String,
    group_id_hex: String,
    epoch: u64,
    members: Vec<String>,
    devices: Vec<String>,
    policy: String,
}

/// Input: `<#channel>`
/// Output: `EXPORT <base64_json>`
dll_function_identifier!(FiSH11_FCEP2_ExportState, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let channel = input.trim();
    let groups = GROUPS.lock();
    let gs = groups
        .get(channel)
        .ok_or_else(|| DllError::KeyNotFound(format!("no group for {channel}")))?;
    let devices = member_devices(&gs.group).iter().map(|(id, _)| hex16(id)).collect::<Vec<_>>();
    let data = ExportData {
        channel: channel.to_string(),
        group_id_hex: gs.binding.mls_group_id.iter().map(|b| format!("{:02x}", b)).collect(),
        epoch: gs.group.epoch().as_u64(),
        members: gs
            .group
            .members()
            .map(|m| String::from_utf8_lossy(m.credential.serialized_content()).to_string())
            .collect(),
        devices,
        policy: gs.policy.clone(),
    };
    let json =
        serde_json::to_vec(&data).map_err(|e| DllError::ProcessingError(format!("export: {e}")))?;
    Ok(format!("EXPORT {}", b64e(&json)))
});

/// Input: `<#channel> <base64_json>`
/// Output: `IMPORTED epoch=<n> members=<count>`
dll_function_identifier!(FiSH11_FCEP2_ImportState, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("data".to_string()));
    }
    let channel = parts[0];
    let raw = STANDARD
        .decode(parts[1].trim())
        .map_err(|e| DllError::InvalidInput { param: "data".to_string(), reason: e.to_string() })?;
    let imported: ExportData = serde_json::from_slice(&raw)
        .map_err(|e| DllError::InvalidInput { param: "data".to_string(), reason: e.to_string() })?;
    let mut groups = GROUPS.lock();
    let gs = groups
        .get_mut(channel)
        .ok_or_else(|| DllError::KeyNotFound(format!("no group for {channel}")))?;
    let local_gid: String = gs.binding.mls_group_id.iter().map(|b| format!("{:02x}", b)).collect();
    if local_gid != imported.group_id_hex {
        return Err(DllError::ProtocolMismatch { expected: local_gid, got: imported.group_id_hex });
    }
    gs.policy = imported.policy;
    Ok(format!("IMPORTED epoch={} members={}", gs.group.epoch().as_u64(), imported.members.len()))
});

// ============================================================
// Diagnostics / policy
// ============================================================

/// Input: `<#channel> [last_n]`
/// Output: `DIAGNOSTICS <count> | <severity> <timestamp> <event_type> <detail>`
dll_function_identifier!(FiSH11_FCEP2_GetDiagnostics, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    let channel = parts[0].trim();
    let last_n: usize = parts.get(1).and_then(|n| n.trim().parse().ok()).unwrap_or(10);
    let groups = GROUPS.lock();
    let gs = groups
        .get(channel)
        .ok_or_else(|| DllError::KeyNotFound(format!("no group for {channel}")))?;
    let lines: Vec<String> = gs.diagnostics.iter().rev().take(last_n).cloned().collect();
    Ok(format!("DIAGNOSTICS {} | {}", lines.len(), lines.join(" | ")))
});

/// Input: `<#channel> <ALWAYS|REQUIRE_ALL|BEST_EFFORT|DISABLED>`
/// Output: `POLICY_SET <#channel> <policy>`
dll_function_identifier!(FiSH11_FCEP2_SetEncryptionPolicy, data, {
    let input = unsafe { buffer_utils::parse_buffer_input(data)? };
    let parts: Vec<&str> = input.splitn(2, ' ').collect();
    if parts.len() < 2 {
        return Err(DllError::MissingParameter("policy".to_string()));
    }
    let channel = parts[0];
    let policy = parts[1].trim().to_uppercase();
    if !["ALWAYS", "REQUIRE_ALL", "BEST_EFFORT", "DISABLED"].contains(&policy.as_str()) {
        return Err(DllError::InvalidInput {
            param: "policy".to_string(),
            reason: format!("unknown policy {policy}"),
        });
    }
    with_group(channel, |_provider, _device, gs| {
        gs.policy = policy.clone();
        gs.diag(format!("policy set to {}", policy));
        Ok(format!("POLICY_SET {} {}", channel, policy))
    })
});
