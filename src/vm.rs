// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The streaming VM: the interpreter on the paged memory, with the system
//! calls and the halt state of the perimeter. Not ported yet (roadmap,
//! milestone 5).

// Open to the crate: the flat machine runs with the same loop.
pub(crate) mod run;
