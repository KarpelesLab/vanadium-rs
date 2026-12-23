// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Puts the linker script of a guest, `vanadium.ld`, on the search path of
//! the linker, for every crate that depends on this one. A guest then
//! links with `-Tvanadium.ld`.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    fs::copy("vanadium.ld", out.join("vanadium.ld")).expect("vanadium.ld is copied");
    println!("cargo::rustc-link-search={}", out.display());
    println!("cargo::rerun-if-changed=vanadium.ld");
    println!("cargo::rerun-if-changed=build.rs");
}
