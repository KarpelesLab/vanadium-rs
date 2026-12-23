// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Runs inputs through a target without the fuzzer.
//!
//! ```sh
//! cargo run --release --example replay -- pager_host seeds/pager_host
//! ```
//!
//! The first argument is a target of the library, the others are files
//! and directories of inputs. Every input is run with the glitch handler
//! that the targets install. An input that fails ends the process, after
//! its path is printed: this is how a seed is checked, how a crash is
//! looked at in a debugger, and how the coverage of a corpus is measured
//! on a toolchain that has the coverage tools.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use vanadium_rs_fuzz::{TARGETS, abort_on_glitch};

/// The input that is running, for the message of a panic.
static RUNNING: Mutex<Option<PathBuf>> = Mutex::new(None);

/// The files of `path`: itself, or what its directory holds, in order.
fn inputs(path: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if !path.is_dir() {
        files.push(path.to_path_buf());
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    entries.iter().try_for_each(|entry| inputs(entry, files))
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let name = arguments.next().unwrap_or_default();
    let Some((_, run)) = TARGETS.iter().find(|(target, _)| *target == name) else {
        let names: Vec<&str> = TARGETS.iter().map(|(target, _)| *target).collect();
        eprintln!("usage: replay <target> <file or directory>...");
        eprintln!("targets: {}", names.join(", "));
        return ExitCode::FAILURE;
    };

    let mut files = Vec::new();
    for path in arguments {
        if let Err(error) = inputs(Path::new(&path), &mut files) {
            eprintln!("{path}: {error}");
            return ExitCode::FAILURE;
        }
    }

    abort_on_glitch();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Ok(running) = RUNNING.lock()
            && let Some(path) = running.as_ref()
        {
            eprintln!("{name}: {} fails", path.display());
        }
        hook(info);
    }));
    for file in &files {
        let data = match std::fs::read(file) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("{}: {error}", file.display());
                return ExitCode::FAILURE;
            }
        };
        *RUNNING.lock().expect("no panic so far") = Some(file.clone());
        run(&data);
    }
    println!("{} inputs, no failure", files.len());
    ExitCode::SUCCESS
}
