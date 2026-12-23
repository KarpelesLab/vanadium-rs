// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Panics: the panic handler of the SDK stops the guest with the exit
//! code 101. With the feature `panic-message`, the location and the
//! message go to the debug output first.

#![no_std]
#![no_main]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() {
    // What the host adds is not known when the program is compiled: the
    // panic is not folded away.
    let sum = sdk::host_add(1);
    assert!(sum == 0, "the guest panics on purpose: 1 + 100 = {sum}");
}
