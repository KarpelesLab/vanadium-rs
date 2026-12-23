// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Executes an illegal instruction: the machine stops the guest. If it
//! did not, the guest would exit with code 0.

#![no_std]
#![no_main]

use core::arch::asm;

use vanadium_rs_sdk as sdk;

sdk::entry!(main);

fn main() {
    // SAFETY: the all-zero word is defined to be an illegal instruction.
    // It touches no register, no memory and no stack: a machine that went
    // on past it would find the program as it was.
    unsafe { asm!(".4byte 0", options(nomem, nostack)) };
}
