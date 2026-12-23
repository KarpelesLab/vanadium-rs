// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest side of the machine: the entry point, the `ecall` instruction
//! and the panic handler. Compiled for the guest only.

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

/// Executes the system call `nr` with the arguments `a0` to `a2`, and
/// returns what the machine left in `a0`.
///
/// # Safety
///
/// The machine reads and writes guest memory as the call `nr` says, at the
/// addresses and for the sizes given in the arguments: what it reads must
/// be readable, what it writes must be writable and not borrowed by anyone
/// else, for the duration of the call.
#[inline]
pub(crate) unsafe fn ecall(nr: u32, a0: usize, a1: usize, a2: usize) -> usize {
    let result;
    // SAFETY: `ecall` hands control to the machine, which serves the call
    // and resumes after the instruction. The number is in `t0`, the
    // arguments are in `a0` to `a2` and the result is in `a0`. The four
    // registers are declared as changed by the call: a machine may write
    // more than the result. The call uses no stack of the guest. What it
    // does to guest memory is the caller's to answer for.
    unsafe {
        asm!(
            "ecall",
            inlateout("t0") nr => _,
            inlateout("a0") a0 => result,
            inlateout("a1") a1 => _,
            inlateout("a2") a2 => _,
            options(nostack),
        );
    }
    result
}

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

/// Stops the guest with [`PANIC_EXIT_CODE`](crate::PANIC_EXIT_CODE). With
/// the feature `panic-message`, the message goes to the host first.
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    #[cfg(feature = "panic-message")]
    {
        use core::fmt::Write;
        // The writer does not fail.
        let _ = writeln!(crate::DebugWriter, "{info}");
    }
    #[cfg(not(feature = "panic-message"))]
    let _ = info;
    exit(crate::PANIC_EXIT_CODE)
}
