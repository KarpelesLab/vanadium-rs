// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest SDK of vanadium-rs: what a program that runs inside the VM
//! links against. It is the port of upstream's `mini-c-sdk`.
//!
//! A guest is a bare-metal program for `riscv32imc-unknown-none-elf`. The
//! SDK gives it an entry point, which calls the main function that
//! [`entry!`] names and exits with what it returns, a linker script,
//! `vanadium.ld`, and a panic handler, which stops the guest with the
//! exit code [`PANIC_EXIT_CODE`]. With the feature `panic-message`, the
//! handler first sends the message of the panic to the host, with
//! [`debug`].
//!
//! The system calls of the machine are safe functions: [`debug`],
//! [`exit`], [`send`], [`recv`], and the two demonstration calls,
//! [`host_add`] and [`reverse`]. [`Keccak256`] hashes with the three
//! Keccak-256 calls.
//!
//! On a target that is not the guest, the crate compiles, without entry
//! point nor panic handler, and every system call panics.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(target_arch = "riscv32", target_os = "none"))]
#[path = "riscv.rs"]
mod arch;
#[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
#[path = "host.rs"]
mod arch;

mod calls;
mod keccak;

pub use calls::{
    DEBUG_MAX_SIZE, DebugWriter, IO_MAX_SIZE, SEND_MAX_SIZE, debug, exit, host_add, recv,
    recv_exact, reverse, send,
};
pub use keccak::{Keccak256, keccak256};

/// The numbers of the system calls: upstream's `api/ecall-nr.h`.
pub mod nr {
    /// Debug output: text in `a0`, size in `a1`.
    pub const DEBUG: u32 = 1;
    /// Exit: code in `a0`.
    pub const EXIT: u32 = 2;
    /// Keccak-256, start of a hash: context in `a0`.
    pub const KECCAK256_INIT: u32 = 10;
    /// Keccak-256, more of the message: context in `a0`, bytes in `a1`,
    /// size in `a2`.
    pub const KECCAK256_UPDATE: u32 = 11;
    /// Keccak-256, end of a hash: context in `a0`, digest in `a1`.
    pub const KECCAK256_FINAL: u32 = 12;
    /// Send to the host: bytes in `a0`, size in `a1`.
    pub const SEND: u32 = 20;
    /// Receive from the host: buffer in `a0`, size in `a1`; the number of
    /// bytes received comes back in `a0`.
    pub const RECV: u32 = 21;
    /// Demonstration: `a0` comes back increased by 100.
    pub const HOST_ADD: u32 = 30;
    /// Demonstration: the machine reverses the `a1` bytes at `a0`.
    pub const REVERSE: u32 = 31;
}

/// The exit code of a guest that panicked: 101, the status of a Rust
/// program that panics on a hosted target.
pub const PANIC_EXIT_CODE: u32 = 101;

/// What the main function of a guest returns: nothing, or an exit code.
pub trait Termination {
    /// The exit code of the guest.
    fn exit_code(self) -> u32;
}

/// A main function that returns nothing: the guest exits with code 0.
impl Termination for () {
    fn exit_code(self) -> u32 {
        0
    }
}

/// The exit code itself.
impl Termination for u32 {
    fn exit_code(self) -> u32 {
        self
    }
}

/// As the `int` that the `main` of a C guest returns.
impl Termination for i32 {
    fn exit_code(self) -> u32 {
        self.cast_unsigned()
    }
}

/// Names the main function of a guest: a function without argument that
/// returns a [`Termination`].
///
/// The entry point of the SDK calls it, and exits with what it returns.
/// The macro defines the C symbol `main` that the entry point calls, as
/// that of upstream's SDK does: a program has one `entry!`.
///
/// ```ignore
/// #![no_std]
/// #![no_main]
///
/// vanadium_rs_sdk::entry!(main);
///
/// fn main() -> u32 {
///     42
/// }
/// ```
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        const _: () = {
            #[unsafe(export_name = "main")]
            extern "C" fn vanadium_main() -> u32 {
                $crate::Termination::exit_code($main())
            }
        };
    };
}
