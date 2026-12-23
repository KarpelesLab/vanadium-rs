// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Sends a fixed message to the host, and exits with code 0.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() {
    sdk::send(b"Hello from the guest!");
}
