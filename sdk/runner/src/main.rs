// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Runs an ELF file on the machine of this crate, with the command line
//! and the standard output of upstream's test VM, `vm/tests/vm.c`:
//!
//! ```text
//! vanadium-rs-sdk-runner <program> [<data 1> [<data 2>]]
//! ```
//!
//! Each data file is given to the guest, through the receive call, as its
//! length on 4 bytes, big-endian, then its bytes. The standard output has
//! the text of the debug calls as it is, `Send <size>` and a line of
//! hexadecimal for each send call, and `Exit <code>` when the guest
//! exits.
//!
//! The status is 0 if the guest exited, whatever its code, 1 if the
//! machine stopped it, and 2 if it could not be loaded.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use vanadium_rs_sdk_runner::{End, Image, Machine, Output};

/// More instructions than any of the example guests runs.
const FUEL: u64 = 1_000_000_000;

/// Runs the program of the command line, prints what it gave, and returns
/// how it ended and after how many instructions.
fn run(args: &[String]) -> Result<(End, u64), Box<dyn std::error::Error>> {
    let [program, data @ ..] = args else {
        return Err("usage: vanadium-rs-sdk-runner <program> [<data 1> [<data 2>]]".into());
    };
    if data.len() > 2 {
        return Err("at most two data files".into());
    }
    let file = fs::read(program)?;
    let image = Image::parse(&file)?;
    let mut machine = Machine::new(&image)?;
    for path in data {
        machine.feed_message(&fs::read(path)?);
    }

    let end = machine.run(FUEL);

    let mut out = io::stdout().lock();
    for output in &machine.output {
        match output {
            Output::Debug(text) => out.write_all(text)?,
            Output::Send(bytes) => {
                writeln!(out, "Send {} ", bytes.len())?;
                for byte in bytes {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out)?;
            }
        }
    }
    if let End::Exit(code) = end {
        // Upstream prints the code as a signed number.
        writeln!(out, "Exit {}", code.cast_signed())?;
    }
    Ok((end, machine.instructions))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok((End::Exit(_), instructions)) => {
            eprintln!("vanadium-rs-sdk-runner: {instructions} instructions");
            ExitCode::SUCCESS
        }
        Ok((end, instructions)) => {
            eprintln!("vanadium-rs-sdk-runner: {end:x?} after {instructions} instructions");
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("vanadium-rs-sdk-runner: {error}");
            ExitCode::from(2)
        }
    }
}
