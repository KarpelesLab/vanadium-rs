// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the pager against a dishonest host.
//!
//! Property: whatever the host answers, an access of the guest that
//! succeeds gives the bytes that the package provided or that the guest
//! wrote, and an access that the host makes fail fails with the documented
//! error and leaves the pager in the documented state. Nothing panics and
//! the glitch handler is not called.
//!
//! The input is a list of operations of the guest, of ten bytes each, and
//! for each of them the reply that the host tampers with and how: a random
//! reply is refused at its MAC, so the fuzzer chooses among the replies
//! that are close to an honest one. The format and the checks are in
//! `vanadium_rs_fuzz::pager_host`.
//!
//! ```sh
//! cargo +nightly fuzz run pager_host corpus/pager_host seeds/pager_host -- -max_len=1602
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::pager_host::run(data);
    }
);
