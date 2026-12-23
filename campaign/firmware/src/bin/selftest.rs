// From glitchshield's campaign firmware (KarpelesLab, Apache-2.0), campaign/firmware/src/bin/selftest.rs: the name of the firmware crate
// Copyright the glitchshield (Rust) contributors.
// SPDX-License-Identifier: Apache-2.0

//! Simulator self-test: runs `selftest_algo` on the simulated CPU. The
//! runner executes the same source natively and compares the outputs.
#![no_std]
#![no_main]

use vanadium_campaign_firmware::{debug_word, exit, pin_byte, selftest_algo};

#[unsafe(no_mangle)]
pub extern "C" fn main() -> ! {
    // the seed comes from the device so nothing is folded at compile time
    let seed = u32::from_le_bytes([pin_byte(0), pin_byte(1), pin_byte(2), pin_byte(3)]);
    selftest_algo::run(seed, debug_word);
    exit()
}
