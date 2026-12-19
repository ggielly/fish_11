#![no_main]

use std::time::Instant;

use fish_11::crypto::hybrid::parse_payload;
use fish_11::kex::fragment::{Reassembler, parse_envelope};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The envelope/reassembly layer works on UTF-8 IRC notice text. Only
    // exercise it when the input is valid UTF-8; arbitrary bytes are still
    // covered by the raw K payload parser below.
    if let Ok(text) = std::str::from_utf8(data) {
        // Envelope parsing must never panic on arbitrary (UTF-8) input.
        let _ = parse_envelope(text);

        // Reassembly: feed the same line to a fresh assembler several times.
        // This exercises duplicate-fragment handling as well as the
        // per-object / per-source limit paths without unbounded work.
        let mut reassembler = Reassembler::new();
        for _ in 0..8 {
            let _ = reassembler.ingest("fuzz", text, Instant::now());
        }
    }

    // The K payload parser takes raw bytes and must reject wrong versions,
    // bad roles and truncated lengths without panicking or over-allocating.
    let _ = parse_payload(data);
});
