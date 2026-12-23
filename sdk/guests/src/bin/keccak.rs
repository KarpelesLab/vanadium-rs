// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Hashes a message with Keccak-256, and sends the digest.
//!
//! The message comes as upstream's test VM gives a data file: its length
//! on 4 bytes, big-endian, then its bytes. It is received and hashed 100
//! bytes at a time, which is not a divisor of the 136 bytes of a block of
//! the hash. Exits with 0, or with 1 if the host does not give the whole
//! message.

#![no_std]
#![no_main]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() -> u32 {
    let mut len = [0; 4];
    if !sdk::recv_exact(&mut len) {
        return 1;
    }
    let mut left = u32::from_be_bytes(len) as usize;

    let mut hasher = sdk::Keccak256::new();
    let mut buf = [0; 100];
    while left > 0 {
        let size = left.min(buf.len());
        let Some(part) = buf.get_mut(..size) else {
            return 1;
        };
        if !sdk::recv_exact(part) {
            return 1;
        }
        hasher.update(part);
        left -= size;
    }

    sdk::send(&hasher.finalize());
    0
}
