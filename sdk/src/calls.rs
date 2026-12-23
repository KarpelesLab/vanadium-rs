// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The system calls. So far: exit.

use crate::arch;

/// Stops the guest with the exit code `code`. Returning `code` from the
/// main function does the same.
pub fn exit(code: u32) -> ! {
    arch::exit(code)
}
