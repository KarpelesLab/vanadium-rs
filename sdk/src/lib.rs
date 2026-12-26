// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest SDK of vanadium-rs: what a program that runs inside the VM
//! links against. It is the port of upstream's `mini-c-sdk`.
//!
//! A guest is a bare-metal program for `riscv32imc-unknown-none-elf`. The
//! SDK gives it an entry point, a linker script, the system calls of the
//! machine as safe functions, and a panic handler. It has no dependency.
//!
//! # A guest program
//!
//! This is `guests/src/bin/hello.rs`, complete:
//!
//! ```ignore
#![doc = include_str!("../guests/src/bin/hello.rs")]
//! ```
//!
//! [`entry!`] names the main function, which returns nothing, or the exit
//! code of the guest: see [`Termination`].
//!
//! The crate of the program depends on this one, and has a build script
//! that asks for the linker script of the SDK:
//!
//! ```
//! fn main() {
//!     println!("cargo::rustc-link-arg-bins=-Tvanadium.ld");
//! }
//! ```
//!
//! It is built with
//! `cargo build --release --target riscv32imc-unknown-none-elf`, and the
//! result is an ELF file. `guests/` is such a crate, with one program per
//! file of `src/bin`: `cargo build --release`, in `guests/`, builds them
//! all. `runner/` runs them on the interpreter: `cargo test --workspace`,
//! in the directory of the SDK.
//!
//! # System calls
//!
//! | Number | Call | Here |
//! |---|---|---|
//! | 1 | debug | [`debug`], [`DebugWriter`] |
//! | 2 | exit | [`exit`], or the return of the main function |
//! | 10, 11, 12 | Keccak-256 init, update, final | [`Keccak256`], [`keccak256`] |
//! | 20 | send | [`send`] |
//! | 21 | receive | [`recv`], [`recv_exact`] |
//! | 30 | host add (demonstration) | [`host_add`] |
//! | 31 | reverse (demonstration) | [`reverse`] |
//!
//! A system call is an `ecall` with its number in `t0`, its arguments in
//! `a0` to `a2` and its result in `a0`.
//!
//! The SDK takes these four registers as changed by a call, and every
//! other register as kept. A machine may write more than the result:
//! upstream's, built for a 64-bit host, returns a size as 64 bits, of
//! which the high half goes to `a1`.
//!
//! A size or a number is read from the whole of `a0`. The calls that
//! answer yes or no (send, and the three of Keccak-256) are not read: a
//! machine that refuses a call stops the guest, so the answer is always
//! yes, and upstream's machine writes it to the low byte of `a0` only.
//!
//! The functions of the SDK pass buffers that the guest owns, and split
//! or refuse what is larger than a machine accepts: a safe call does not
//! get the guest stopped for the size of its buffer.
//!
//! # Memory
//!
//! The linker script, `vanadium.ld`, makes an image of two segments, each
//! a whole number of the machine's 256-byte pages:
//!
//! * the code, read-only, from `0x10000`: `.text`, then `.rodata`;
//! * the data, writable, from `0x20000`: `.data`, then `.bss`.
//!
//! These are the code section and the data section of an application, at
//! the addresses of upstream's test applications. The bytes of the data
//! segment that are in the file are its initialized data. What follows,
//! up to its size in memory, is memory that the machine gives zeroed: the
//! entry point does not clear `.bss`. That memory is what upstream's
//! packaging calls the heap. There is no allocator: a program reserves
//! memory with a `static`.
//!
//! The stack is not in the image. The machine places it and sets the
//! stack pointer before the first instruction, as it does for a guest of
//! upstream's SDK. Its size is the machine's: 8 KiB on the smallest of
//! upstream's.
//!
//! # Panics
//!
//! A panic stops the guest with the exit code [`PANIC_EXIT_CODE`]. With
//! the feature `panic-message`, the handler first sends the location and
//! the message of the panic to the host, with [`debug`]; this links the
//! formatting code of `core::fmt` into a guest that can panic. A program
//! that cannot panic links neither the handler nor that code, with or
//! without the feature.
//!
//! # Other targets
//!
//! On a target that is not the guest (any other than RISC-V 32 without an
//! operating system), the crate compiles, so that `cargo check` and
//! `cargo doc` work on the host. There is no entry point and no panic
//! handler there, and every system call panics: no machine serves it.
//!
//! # `unsafe`
//!
//! The crate needs `unsafe` for the `ecall` instruction, and at each call
//! that hands a buffer to the machine. The entry point is assembly. A
//! guest itself needs none, and may forbid it, as the program above
//! does: the `unsafe` attribute that exports its C symbol `main` is in
//! [`entry!`].

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
// The build script of a guest is shown above as the file that it is,
// with its `main`.
#![allow(clippy::needless_doctest_main)]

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
            // SAFETY: `main` is the symbol that the entry point of the
            // SDK calls, as a C function without argument that returns
            // 32 bits, which this is. Nothing else defines it: a guest
            // links no C library, and a program has one `entry!`.
            #[unsafe(export_name = "main")]
            extern "C" fn vanadium_main() -> u32 {
                $crate::Termination::exit_code($main())
            }
        };
    };
}
