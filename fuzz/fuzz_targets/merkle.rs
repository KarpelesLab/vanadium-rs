// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the Merkle tree of the device.
//!
//! Property: the device, which keeps a root, a size and the last entry,
//! accepts a proof, an insertion or an update exactly when the full tree
//! of the host agrees (an update that changes nothing is refused), and is
//! then at the same root, size and last entry as the full tree; a refusal
//! leaves it as it was; the flow signature has the documented steps.
//! Nothing panics and the glitch handler is not called.
//!
//! The input is a list of operations, each with an honest proof from the
//! full tree or with one that the input spoils. In a second mode the tree
//! has up to `u32::MAX` equal entries and is kept by the hashes of its
//! subtrees: the device is checked at the sizes where it must refuse an
//! insertion, with proofs of 31 nodes. The format and the checks are in
//! `vanadium_rs_fuzz::merkle`.
//!
//! ```sh
//! cargo +nightly fuzz run merkle corpus/merkle seeds/merkle -- -max_len=1024
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::merkle::run(data);
    }
);
