// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Runs a guest of the SDK, or of upstream's C SDK, on the interpreter of
//! `vanadium_rs`. So far: a loader of ELF files, and the Keccak-256 of the
//! system calls.

pub mod elf;
pub mod keccak;

pub use elf::{ElfError, Image, Segment};
