// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(test)]
extern crate std;

mod bytes;
pub mod cpu;
pub mod ecall;
pub mod flat;
pub mod halt;
pub mod merkle;
pub mod pager;
pub mod platform;
pub mod proof;
// The run loop of the two machines, `flat` and `vm`: not public.
mod run;
pub mod vm;
pub mod wire;

#[cfg(test)]
pub(crate) mod testutil;

/// Size of a page of guest memory, in bytes.
pub const PAGE_SIZE: usize = 256;
