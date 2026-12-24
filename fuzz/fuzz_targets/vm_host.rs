// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the machine as a whole on a host that lies.
//!
//! Property: whatever the host answers while a guest runs on the
//! streaming VM, the run ends as the honest one does, or the guest is
//! stopped with the documented cause and no exit request reaches the
//! host: never another exit code, never other bytes sent than the start
//! of what the honest run sends. Nothing panics and the glitch handler is
//! not called.
//!
//! The input is that of the target `vm`, with three lies of six bytes
//! after its first four bytes: which exchange of the session the host
//! spoils, and how. The format and the checks are in
//! `vanadium_rs_fuzz::vm_host`.
//!
//! ```sh
//! cargo +nightly fuzz run vm_host corpus/vm_host seeds/vm_host -- -max_len=982
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::vm_host::run(data);
    }
);
