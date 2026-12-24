// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the start of the pager.
//!
//! Property: a start succeeds exactly when the manifest that the host
//! sent has the signature that the caller gave and passes the documented
//! checks, which the target does again on its own; it fails with the
//! documented error otherwise, and leaves a pager that an honest host can
//! still start. Nothing panics and the glitch handler is not called.
//!
//! The input is a manifest, as changes to a valid one or as raw bytes,
//! a signature, and what the host does once the pager runs. The format
//! and the checks are in `vanadium_rs_fuzz::pager_start`.
//!
//! ```sh
//! cargo +nightly fuzz run pager_start corpus/pager_start seeds/pager_start -- -max_len=512
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::pager_start::run(data);
    }
);
