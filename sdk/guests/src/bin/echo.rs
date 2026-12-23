// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Receives a message, has the machine reverse it, and sends it back.
//!
//! The message comes as upstream's test VM gives a data file: its length
//! on 4 bytes, big-endian, then its bytes. Exits with 0, with 1 if the
//! host does not give the whole message, with 2 if the message is longer
//! than the buffer.

#![no_std]
#![no_main]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() -> u32 {
    let mut len = [0; 4];
    if !sdk::recv_exact(&mut len) {
        return 1;
    }
    let len = u32::from_be_bytes(len) as usize;

    let mut buf = [0; sdk::IO_MAX_SIZE];
    let Some(message) = buf.get_mut(..len) else {
        return 2;
    };
    if !sdk::recv_exact(message) {
        return 1;
    }

    if !sdk::reverse(message) {
        return 2;
    }
    sdk::send(message);
    0
}
