// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Uses the debug output and the addition of the host: prints a line, a
//! text longer than one debug call carries, and a formatted line with what
//! the host added to 42. Sends that sum, and exits with code 0.

#![no_std]
#![no_main]

use core::fmt::Write;

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

/// 1 600 bytes: 40 lines of 39 characters and a line feed.
const LONG: &str = {
    const LINE: &[u8; 40] = b"0123456789abcdefghijklmnopqrstuvwxyz +!\n";
    const BYTES: [u8; 1600] = {
        let mut bytes = [0; 1600];
        let mut i = 0;
        while i < bytes.len() {
            bytes[i] = LINE[i % LINE.len()];
            i += 1;
        }
        bytes
    };
    match core::str::from_utf8(&BYTES) {
        Ok(text) => text,
        Err(_) => panic!("the line is ASCII"),
    }
};

fn main() {
    sdk::debug("debug: a line\n");
    sdk::debug(LONG);
    let sum = sdk::host_add(42);
    // The writer does not fail.
    let _ = writeln!(sdk::DebugWriter, "debug: 42 + 100 = {sum}");
    sdk::send(&sum.to_le_bytes());
}
