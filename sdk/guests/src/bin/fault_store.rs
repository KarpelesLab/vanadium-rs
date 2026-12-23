// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Stores a word to its own code: the machine stops the guest, whose code
//! is read-only. If it did not, the guest would exit with code 0.

#![no_std]
#![no_main]

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() {
    let code = main as fn() as *mut u32;
    // SAFETY: none in general: this writes to the code of the program.
    // The machine refuses the store and stops the guest, which is what
    // this program is for. The write is volatile, so that it is done as
    // written.
    unsafe { code.write_volatile(0) };
}
