// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest side of the machine: the entry point, the exit call and the
//! panic handler. Compiled for the guest only.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

use crate::nr;

// The entry point, as upstream's `start.S`: set the global pointer, call
// `main`, and exit with what it returned.
//
// The machine has set the stack pointer, and gives zeroed memory for
// `.bss`: neither is done here. `main` is the C function that
// `entry!` defines, `u32 main(void)`: its result is in `a0`, where the
// exit call takes its code. The exit call does not return; the loop is
// there in case a machine ever did.
//
// The global pointer is loaded without relaxation: relaxed, the
// instruction would be relative to the register it sets.
global_asm!(
    ".pushsection .text._start, \"ax\", @progbits",
    ".globl _start",
    ".type _start, @function",
    "_start:",
    ".option push",
    ".option norelax",
    "la gp, __global_pointer$",
    ".option pop",
    "call main",
    "li t0, {exit}",
    "ecall",
    "1:",
    "j 1b",
    ".size _start, . - _start",
    ".popsection",
    exit = const nr::EXIT,
);

/// Stops the guest with the exit code `code`.
#[inline]
pub(crate) fn exit(code: u32) -> ! {
    // SAFETY: the exit call takes a value and touches no guest memory.
    // The machine does not resume a guest that exited; the loop after the
    // call keeps this block from ever ending, as `noreturn` promises.
    unsafe {
        asm!(
            "ecall",
            "2:",
            "j 2b",
            in("t0") nr::EXIT,
            in("a0") code,
            options(noreturn, nostack),
        )
    }
}

/// Stops the guest with [`PANIC_EXIT_CODE`](crate::PANIC_EXIT_CODE).
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(crate::PANIC_EXIT_CODE)
}
