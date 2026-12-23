// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Links every program of this crate with the linker script of the SDK.
//! This is all the build script of a guest has to do.

fn main() {
    println!("cargo::rustc-link-arg-bins=-Tvanadium.ld");
}
