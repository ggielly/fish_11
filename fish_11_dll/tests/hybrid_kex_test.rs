//! End-to-end HKX-1 (X25519 + ML-KEM-768) exchange test.
//!
//! Both peers run in the same process: the session state machine is global
//! and keyed by `nick@network`, and the configuration is a single process-wide
//! store, so one process can play alice and bob at the same time. Each side
//! stores the derived key under the *peer's* `nick@network`, which lets us
//! assert that both sides derived exactly the same 32-byte key.
//!
//! All exchanges run in one test function on purpose: the session and config
//! state are global, and cargo runs test functions in parallel threads.

use fish_11::config;
use fish_11::kex::session::{self, Outcome};

const NETWORK: &str = "hybridkxtest";
const ALICE: &str = "hkxalice";
const BOB: &str = "hkxbob";

/// Remove every trace of a peer from config and session state.
fn cleanup(nick: &str) {
    let _ = config::delete_key(nick, Some(NETWORK));
    let _ = config::remove_network_for_nick(nick);
    session::cancel(nick, NETWORK);
}

/// Exact stored entry for a peer on the test network (no `@default` fallback).
///
/// The value is the base64 key; it is only ever compared, never printed.
fn stored_key(nick: &str) -> Option<String> {
    let entry = format!("{}@{}", nick, NETWORK);
    config::with_config(|cfg| Ok(cfg.entries.get(&entry).and_then(|e| e.key.clone())))
        .expect("config read")
}

/// Pop every queued outgoing line for `peer` (the mIRC script does this with
/// `FiSH11_KexNext`, because one $dll result is capped at 900 bytes).
fn drain(peer: &str, mut lines: Vec<String>) -> Vec<String> {
    while let Some(line) = session::next_outgoing(peer, NETWORK) {
        lines.push(line);
    }
    lines
}

/// Extract wire lines from an outcome and drain the rest for `peer`.
fn lines(peer: &str, outcome: Outcome) -> Vec<String> {
    let lines = match outcome {
        Outcome::Lines(lines) => lines,
        other => panic!("expected wire lines, got {:?}", other),
    };
    drain(peer, lines)
}

/// Feed all fragments received from `from` and return the lines produced by
/// the completing one.
fn feed_all(from: &str, fragments: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    for line in fragments {
        match session::handle_line(from, NETWORK, line).expect("fragment rejected") {
            Outcome::Incomplete | Outcome::Nothing => {}
            Outcome::Lines(lines) => result.extend(lines),
            Outcome::Status(_) => {}
        }
        result = drain(from, result);
    }
    result
}

/// Run probe -> accept -> INIT (alice initiates towards bob) and return the
/// INIT fragments alice must send.
fn exchange_to_init() -> Vec<String> {
    // Alice probes bob.
    let probe = drain(BOB, session::start_exchange(BOB, NETWORK).expect("probe"));
    assert_eq!(probe.len(), 1, "a probe is a single fragment");

    // Bob receives the probe from alice and accepts.
    let accept = lines(ALICE, session::handle_line(ALICE, NETWORK, &probe[0]).expect("accept"));
    assert!(!accept.is_empty(), "the peer must accept the probe");

    // Alice receives the accept from bob and sends her INIT.
    let init = lines(BOB, session::handle_line(BOB, NETWORK, &accept[0]).expect("init"));
    assert!(init.len() > 1, "the INIT payload must be fragmented");
    init
}

/// Flip one base64url character of the first fragment's data.
///
/// The first payload byte is the HKX-1 version (1), whose leading base64url
/// character is always `A`; changing it makes the version byte invalid.
fn tamper_first_fragment(line: &str) -> String {
    let (head, data) = line.rsplit_once(' ').expect("fragment has a data field");
    let mut chars: Vec<char> = data.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    format!("{} {}", head, chars.into_iter().collect::<String>())
}

#[test]
fn hybrid_exchange_end_to_end() {
    cleanup(ALICE);
    cleanup(BOB);

    // --- Successful exchange, with the INIT reassembled out of order ---
    let init = exchange_to_init();

    let mut reversed = init.clone();
    reversed.reverse();
    assert_ne!(reversed, init, "fragments must actually be reordered");

    // Bob reassembles alice's INIT in reverse order and answers.
    let response = feed_all(ALICE, &reversed);
    assert!(!response.is_empty(), "the responder must send RESPONSE fragments");

    // Alice consumes bob's RESPONSE.
    let mut final_status = None;
    for line in &response {
        match session::handle_line(BOB, NETWORK, line).expect("response rejected") {
            Outcome::Status(status) => final_status = Some(status),
            Outcome::Incomplete | Outcome::Nothing | Outcome::Lines(_) => {}
        }
    }
    let status = final_status.expect("the initiator must finish the exchange");
    assert!(status.contains("complete"), "unexpected status: {}", status);

    let alice_view = stored_key(BOB).expect("alice stored bob's key");
    let bob_view = stored_key(ALICE).expect("bob stored alice's key");
    assert_eq!(alice_view, bob_view, "both sides must derive the same key");

    // --- A tampered RESPONSE must be rejected ---
    cleanup(ALICE);
    cleanup(BOB);
    assert!(stored_key(BOB).is_none(), "cleanup must remove stored keys");

    let init = exchange_to_init();
    let response = feed_all(ALICE, &init);

    let mut tampered = response.clone();
    tampered[0] = tamper_first_fragment(&tampered[0]);

    let mut rejected = false;
    for line in &tampered {
        if session::handle_line(BOB, NETWORK, line).is_err() {
            rejected = true;
        }
    }
    assert!(rejected, "a tampered RESPONSE must be rejected");
    assert!(stored_key(BOB).is_none(), "no key may be stored after a rejected RESPONSE");

    // --- Unsupported peer: status asks for the X25519 fallback ---
    cleanup(ALICE);
    cleanup(BOB);

    let _probe = session::start_exchange(BOB, NETWORK).expect("probe");
    let (_id, unsupported) =
        fish_11::kex::fragment::fragment_object('U', &[], 280).expect("unsupported object");

    let mut fallback = None;
    for line in &unsupported {
        if let Outcome::Status(status) =
            session::handle_line(BOB, NETWORK, line).expect("unsupported")
        {
            fallback = Some(status);
        }
    }
    let fallback = fallback.expect("an unsupported peer must produce a status");
    assert!(fallback.contains("X25519"), "unexpected status: {}", fallback);
    // The pending probe was cleared: a new exchange can start immediately.
    assert!(session::start_exchange(BOB, NETWORK).is_ok());

    cleanup(ALICE);
    cleanup(BOB);
}
