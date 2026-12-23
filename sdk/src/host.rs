// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What stands for the machine on a target that is not the guest: nothing
//! serves a system call there, so every call panics. The crate still
//! compiles, for its documentation and for `cargo check`.

/// Panics: there is no machine to serve the system call `nr`.
///
/// # Safety
///
/// None is needed here. The function is `unsafe` because the one it
/// stands for is.
pub(crate) unsafe fn ecall(nr: u32, _a0: usize, _a1: usize, _a2: usize) -> usize {
    panic!("system call {nr}: this target is not the guest of the VM")
}

/// Panics: there is no machine to stop.
pub(crate) fn exit(code: u32) -> ! {
    panic!("exit with code {code}: this target is not the guest of the VM")
}
