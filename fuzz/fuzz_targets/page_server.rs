// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the page server of the host crate.
//!
//! Property: the server answers or refuses any request as its
//! documentation says, never panics, never writes more than the buffer
//! holds, changes nothing when it refuses, and serves proofs that the
//! tree of a device accepts.
//!
//! The input is a list of requests, built from fields or given as raw
//! bytes. The format and the checks are in `vanadium_rs_fuzz::page_server`.
//!
//! ```sh
//! cargo +nightly fuzz run page_server corpus/page_server seeds/page_server -- -max_len=1300
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::page_server::run(data);
    }
);
