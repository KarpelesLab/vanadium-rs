// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Runs a guest of the SDK, or of upstream's C SDK, on the interpreter of
//! `vanadium_rs`: a loader of ELF files and a machine on flat memory, with
//! the system calls served here.
//!
//! This is test equipment. The machine is that of upstream's test VM,
//! `vm/tests/vm.c`: same memory map, same system calls, same rules for
//! the segments of an image. The machines of `vanadium_rs` are to replace
//! it.
//!
//! The tests of this crate, in `tests/guests.rs`, build the example guests
//! of `../guests` for `riscv32imc-unknown-none-elf` and run them here. The
//! binary of this crate runs one ELF file, with the command line and the
//! output of upstream's test VM: `../tools/compare-upstream.sh` compares
//! the two.

pub mod elf;
pub mod keccak;
pub mod machine;

pub use elf::{ElfError, Image, Segment};
pub use machine::{End, LoadError, Machine, Output, Results};
