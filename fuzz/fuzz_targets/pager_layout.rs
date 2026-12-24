// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the pager on any layout of the sections.
//!
//! Property: on any manifest that passes the documented checks, with an
//! honest host, the guest reads what the package provided and what it
//! wrote, whatever the sections are: next to each other, one inside
//! another, cut in the middle of a page, at the ends of the address
//! space. A manifest that does not pass the checks is refused at the
//! start. Nothing panics and the glitch handler is not called.
//!
//! The input is a manifest, where each section is in one of four regions
//! so that sections often touch or overlap, then operations of the
//! guest. The host is one of the fuzz crate, which serves any manifest:
//! the packager only makes sections that start and end at a page. The
//! format and the checks are in `vanadium_rs_fuzz::pager_layout`.
//!
//! ```sh
//! cargo +nightly fuzz run pager_layout corpus/pager_layout seeds/pager_layout -- -max_len=512
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: vanadium_rs_fuzz::abort_on_glitch(),
    |data: &[u8]| {
        vanadium_rs_fuzz::pager_layout::run(data);
    }
);
