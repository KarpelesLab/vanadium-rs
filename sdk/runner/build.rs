// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tells the tests whether the guests can be built on this machine: sets
//! the cfg `guest_target` if the Rust target of a guest is installed for
//! the toolchain that builds this crate. Without it, the tests that need
//! a guest are ignored, and the test harness says why.

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

/// The target of a guest.
const TARGET: &str = "riscv32imc-unknown-none-elf";

fn main() {
    println!("cargo::rustc-check-cfg=cfg(guest_target)");
    println!("cargo::rerun-if-changed=build.rs");

    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let output = Command::new(rustc)
        .args(["--print", "target-libdir", "--target", TARGET])
        .output();
    let Ok(output) = output else {
        return;
    };
    if !output.status.success() {
        return;
    }
    // Where the libraries of the target are, installed or not. As long as
    // the directory is missing, cargo runs this script again at each
    // build: the tests start to run once the target is installed.
    let libdir = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    println!("cargo::rerun-if-changed={libdir}");
    if Path::new(&libdir).is_dir() {
        println!("cargo::rustc-cfg=guest_target");
    }
}
