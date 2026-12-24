// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the machine as a whole on an honest host.
//!
//! Property: a guest that runs on the streaming VM, with its system
//! calls, does what a plain model of the machine does: the same verdict,
//! the same registers, the same bytes sent, the same debug text, and the
//! exit request with its code exactly when the verdict says exited. So
//! does the flat machine of the crate, as far as the two are documented
//! to agree. A run in slices, after a reset, is the same run. Nothing
//! panics and the glitch handler is not called.
//!
//! The input describes the guest: four bytes, then records of six bytes,
//! each of which is one thing that a guest does (an address near the
//! bound of a section, a load, a store, a system call with arguments near
//! its limits, a branch). The format is in `vanadium_rs_fuzz::guest`, the
//! model in `vanadium_rs_fuzz::model` and the checks in
//! `vanadium_rs_fuzz::vm`.
//!
//! ```sh
//! cargo +nightly fuzz run vm corpus/vm seeds/vm -- -max_len=964
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::vm::run(data);
    }
);
