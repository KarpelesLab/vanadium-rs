// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![no_std]
// Every public type can be printed. Those that hold keys or guest memory
// have a `Debug` of their own, which shows neither.
#![warn(missing_debug_implementations)]
// The public API is what the modules export, and nothing else: an item
// that is `pub` and that no path leads to from outside is reported. Not
// in the tests of the crate, whose helpers are `pub` in private modules.
#![cfg_attr(not(test), warn(unreachable_pub))]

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
