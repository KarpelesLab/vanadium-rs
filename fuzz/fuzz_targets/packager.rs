// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the packager, and for the pager on its packages.
//!
//! Property: the packager refuses exactly the specifications that its
//! documentation refuses, with the documented error, and what it builds
//! is the package of the specification: manifest, signature, pages, MACs
//! and tree. A device starts that package exactly when its manifest
//! passes the documented checks, and then, with the page server of the
//! package as an honest host, the guest reads what the package provided
//! and what it wrote. Nothing panics and the glitch handler is not
//! called.
//!
//! The input is a specification, where each section is in one of four
//! regions so that sections often touch or overlap, then operations of
//! the guest. The format and the checks are in
//! `vanadium_rs_fuzz::packager`.
//!
//! ```sh
//! cargo +nightly fuzz run packager corpus/packager seeds/packager -- -max_len=512
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::packager::run(data);
    }
);
