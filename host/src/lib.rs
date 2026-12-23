// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The host side of vanadium-rs, for tests and simulation: everything
//! around the virtual machine that is not the virtual machine.
//!
//! **The keys are public.** See [`test_keys`].

pub mod package;
pub mod platform;
pub mod test_keys;
pub mod tree;
