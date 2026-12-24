// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the tests of the guests share: the build of the example guests,
//! their ELF files, their packages, and in [`machines`] the machines that
//! run them.
//!
//! The first test that needs a guest builds them all, with cargo, into the
//! directory that cargo gives integration tests inside the build
//! directory. A build that fails is a failure of the test, not a skip.

// Each test binary uses a part of this module.
#![allow(dead_code)]

pub mod machines;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock, PoisonError};

use vanadium_rs_host::elf::Options;
use vanadium_rs_host::package::Package;
use vanadium_rs_sdk_runner::Image;

/// The target of a guest.
pub const TARGET: &str = "riscv32imc-unknown-none-elf";

/// Every example guest.
pub const GUESTS: [&str; 9] = [
    "hello",
    "echo",
    "keccak",
    "alloc",
    "debug",
    "fault_panic",
    "fault_illegal",
    "fault_store",
    "fault_load",
];

/// A build of the guests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// With the default features.
    Default,
    /// With the feature `panic-message`.
    PanicMessage,
}

/// Builds the guests with cargo, and returns the directory of the ELF
/// files.
fn build(build: Build) -> PathBuf {
    let guests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../guests");
    let (name, features): (&str, &[&str]) = match build {
        Build::Default => ("default", &[]),
        Build::PanicMessage => ("panic-message", &["--features", "panic-message"]),
    };
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("guests")
        .join(name);

    let cargo = env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let mut command = Command::new(cargo);
    command
        .current_dir(&guests)
        .args(["build", "--release", "--target", TARGET])
        .arg("--target-dir")
        .arg(&target_dir)
        .args(features)
        // The guests are built as their own project says, not with the
        // flags of the host build that runs this test.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTFLAGS");
    let output = command.output().expect("cargo runs");
    assert!(
        output.status.success(),
        "the build of the guests failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    target_dir.join(TARGET).join("release")
}

/// The directory of the ELF files of a build, which is made once, and
/// one build at a time.
fn built(which: Build) -> &'static Path {
    static BUILDING: Mutex<()> = Mutex::new(());
    static DEFAULT: OnceLock<PathBuf> = OnceLock::new();
    static PANIC_MESSAGE: OnceLock<PathBuf> = OnceLock::new();
    let cell = match which {
        Build::Default => &DEFAULT,
        Build::PanicMessage => &PANIC_MESSAGE,
    };
    cell.get_or_init(|| {
        let _one_at_a_time = BUILDING.lock().unwrap_or_else(PoisonError::into_inner);
        build(which)
    })
}

/// The ELF file of a guest. It is read once and kept to the end of the
/// tests, so that an image can borrow it wherever it goes.
pub fn elf_of(which: Build, guest: &str) -> &'static [u8] {
    /// The files that were read: the build, the guest, the bytes.
    type Read = (Build, String, &'static [u8]);
    static FILES: Mutex<Vec<Read>> = Mutex::new(Vec::new());

    let path = built(which).join(guest);
    let mut files = FILES.lock().unwrap_or_else(PoisonError::into_inner);
    let known = files
        .iter()
        .find(|(build, name, _)| *build == which && name == guest);
    if let Some((_, _, file)) = known {
        return file;
    }
    let file = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: &'static [u8] = Box::leak(file.into_boxed_slice());
    files.push((which, guest.to_owned(), file));
    file
}

/// The image of a guest.
pub fn image_of(which: Build, guest: &str) -> Image<'static> {
    Image::parse(elf_of(which, guest)).unwrap_or_else(|e| panic!("{guest}: {e}"))
}

/// The image of a guest of the default build.
pub fn image(guest: &str) -> Image<'static> {
    image_of(Build::Default, guest)
}

/// The package of an image, with the options that `vanadium-host` has
/// when it is given none.
pub fn package_of(image: &Image<'_>) -> Package {
    let layout = image
        .layout(&Options::default())
        .expect("the image is an application");
    Package::build(&layout.spec()).expect("the application is packaged")
}

/// A message of `len` bytes that does not repeat with a page or a block.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}
