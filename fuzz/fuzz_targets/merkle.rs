// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the Merkle tree of the device.
//!
//! Property: the device, which keeps a root, a size and the last entry,
//! accepts a proof, an insertion or an update exactly when the full tree
//! of the host agrees, and is then at the same root, size and last entry
//! as the full tree; a refusal leaves it as it was; the flow signature has
//! the documented steps. Nothing panics and the glitch handler is not
//! called.
//!
//! The input is a list of operations, each with an honest proof from the
//! full tree or with one that the input spoils. The format and the checks
//! are in `vanadium_rs_fuzz::merkle`.
//!
//! ```sh
//! cargo +nightly fuzz run merkle -- -max_len=1024
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::merkle::run(data);
    }
);
