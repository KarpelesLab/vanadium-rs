// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Counts what a guest asks of its host, for several sizes of the page
//! caches of the VM: the other side of the table of `docs/ram-budget.md`.
//!
//! ```text
//! traffic <directory of the example guests of sdk/guests, built>
//! ```
//!
//! Each guest is packaged from its ELF file and served in this process by
//! the page server of `vanadium_rs_host`, with the public test keys. The
//! guests that read a message are given 3 000 bytes.

use std::path::Path;
use std::process::ExitCode;

use glitchshield::FlowSig;
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::Outcome;
use vanadium_rs::vm::Vm;
use vanadium_rs_host::elf::{self, Options};
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::server::PageServer;

/// The guests, and whether each reads a message.
const GUESTS: [(&str, bool); 5] = [
    ("hello", false),
    ("debug", false),
    ("keccak", true),
    ("echo", true),
    ("alloc", false),
];

/// The message, as the guests read one: its length on 4 bytes, big-endian,
/// then its bytes.
fn message() -> Vec<u8> {
    let bytes: Vec<u8> = (0..3000_u32).map(|at| (at * 7) as u8).collect();
    let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
    framed.extend(bytes);
    framed
}

/// Runs the guest of `file` to its end on a VM with `CODE`, `STACK` and
/// `DATA` slots, and prints what it asked of its host.
fn run<const CODE: usize, const STACK: usize, const DATA: usize>(
    guest: &str,
    file: &[u8],
    feed: &[u8],
) -> Result<(), String> {
    let package = elf::package(file, &Options::default()).map_err(|error| error.to_string())?;
    let signature = *package.signature();
    let mut server = PageServer::new(package);
    server.feed(feed);

    let platform = SoftwarePlatform::with_test_keys(server);
    let mut vm: Box<Vm<_, CODE, STACK, DATA>> = Box::new(Vm::new(platform));
    let mut flow = FlowSig::new();
    vm.start(&signature, &mut flow)
        .map_err(|error| format!("the start is refused: {error:?}"))?;
    let outcome = vm.run(&Syscall::UPSTREAM, None, &mut flow).outcome();
    if outcome != Outcome::Exit(0) {
        return Err(format!("the guest ended with {outcome:?}"));
    }

    let server = vm.platform().transport();
    println!(
        "{guest:<8} {CODE:>2}/{STACK}/{DATA:<3} {:>8} {:>8} {:>10}",
        server.page_requests(),
        server.page_commits(),
        vm.platform().exchanges(),
    );
    Ok(())
}

/// Runs every guest of `dir` on every size.
fn all(dir: &Path) -> Result<(), String> {
    println!("guest    caches   requests  commits  exchanges");
    for (guest, reads) in GUESTS {
        let path = dir.join(guest);
        let file = std::fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let feed = if reads { message() } else { Vec::new() };
        run::<1, 1, 1>(guest, &file, &feed)?;
        run::<2, 2, 2>(guest, &file, &feed)?;
        run::<2, 2, 4>(guest, &file, &feed)?;
        run::<4, 4, 4>(guest, &file, &feed)?;
        run::<4, 4, 8>(guest, &file, &feed)?;
        run::<8, 8, 8>(guest, &file, &feed)?;
        run::<8, 4, 16>(guest, &file, &feed)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    // Nothing faults this process: a detection is a bug to see.
    glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("usage: traffic <directory of the example guests, built>");
        return ExitCode::from(2);
    };
    match all(Path::new(&dir)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("traffic: {error}");
            ExitCode::FAILURE
        }
    }
}
