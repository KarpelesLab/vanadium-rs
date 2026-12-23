// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the wire format.
//!
//! Property: no parser of `wire` and `proof` panics; each accepts exactly
//! what its documentation says; what parses is written again to the same
//! bytes, or, for the side of a proof node, to bytes that parse to the
//! same value; the host-side parser of requests and the device-side
//! builders agree.
//!
//! The input is given as it is to every parser, and its first bytes are
//! the fields that the builders take. The checks are in
//! `vanadium_rs_fuzz::wire`.
//!
//! ```sh
//! cargo +nightly fuzz run wire -- -max_len=1500
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::wire::run(data);
    }
);
