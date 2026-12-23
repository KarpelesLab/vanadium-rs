// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Loads a word from an address where the guest has no memory: the
//! machine stops the guest. If it did not, the guest would exit with
//! code 0.

#![no_std]
#![no_main]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

/// An address in no section of a guest: far above the code and the data,
/// far below the stack of any of the machines.
const UNMAPPED: *const u32 = 0x4000_0000 as *const u32;

fn main() {
    // SAFETY: none in general: nothing is known to be at this address.
    // The machine refuses the load and stops the guest, which is what
    // this program is for. The read is volatile, so that it is done as
    // written.
    let _ = unsafe { UNMAPPED.read_volatile() };
}
