// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The device as a process of its own: the streaming VM of `vanadium-rs`
//! on the software platform, with the host at the other end of its
//! standard output and input.
//!
//! ```text
//! vanadium-device <signature of the manifest, in hexadecimal>
//! ```
//!
//! It is started by a host that speaks the framing of
//! [`vanadium_rs_host::pipe`], as `vanadium-host run` does:
//!
//! ```text
//! vanadium-host run guest.elf --message input.bin -- vanadium-device
//! ```
//!
//! This is the counterpart of `host/tools/upstream/vm.c`, which is
//! upstream's C VM behind the same frames: the same host serves either.
//!
//! **The device has the public test keys of the simulator**
//! ([`vanadium_rs_host::test_keys`]): it accepts what anyone signed with
//! them. It is for tests and simulation.
//!
//! What the guest prints with the debug call is written to the standard
//! error as it is, when the run has ended. The standard output carries
//! the frames and nothing else. The exit
//! status is 0 when the session was served to its last frame, whatever
//! became of the guest: the host reads that from the last frame. It is 2
//! for a wrong command line, 1 if the pipes failed, and 3 if the
//! `glitchshield` crate reported a corrupted value, which on a real
//! device is the sign of an injected fault.

use std::io::Write;
use std::process::ExitCode;

use glitchshield::FlowSig;
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::Outcome;
use vanadium_rs::vm::Vm;
use vanadium_rs_host::pipe::{End, Remote};
use vanadium_rs_host::platform::SoftwarePlatform;

/// The bytes that `text` spells in hexadecimal, two digits a byte.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// What the device does when a protected value is found corrupted: it
/// stops, and says so. Nothing of the kind happens without a fault.
fn on_glitch(reason: glitchshield::Reason) {
    // The message is best effort: the process stops either way.
    let _ = writeln!(std::io::stderr(), "vanadium-device: glitch: {reason:?}");
    std::process::exit(3);
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let signature = match (arguments.next(), arguments.next()) {
        (Some(text), None) => unhex(&text),
        _ => None,
    };
    let Some(signature) = signature else {
        eprintln!("usage: vanadium-device <signature of the manifest, in hexadecimal>");
        return ExitCode::from(2);
    };

    glitchshield::set_glitch_handler(on_glitch);

    let host = Remote::new(std::io::stdin().lock(), std::io::stdout().lock());
    let mut vm: Vm<_> = Vm::new(SoftwarePlatform::with_test_keys(host));

    let mut flow = FlowSig::new();
    let end = match vm.start(&signature, &mut flow) {
        // Which application it is does not matter to this device: it runs
        // every application that is signed.
        Ok(_) => {
            let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
            // Best effort: the run is over either way.
            let _ = std::io::stderr().write_all(vm.platform().debug_text());
            // As upstream's `stream_run_app`: the exit code of the guest,
            // or a negative number when the VM stopped it.
            let verdict = match verdict.outcome() {
                Outcome::Exit(code) => code as i32,
                outcome => {
                    eprintln!("vanadium-device: the guest was stopped: {outcome:?}");
                    if let Some(refusal) = vm.refusal() {
                        eprintln!("vanadium-device: the pager refused: {refusal:?}");
                    }
                    -1
                }
            };
            End {
                started: true,
                verdict,
            }
        }
        Err(refusal) => {
            eprintln!("vanadium-device: the application was not started: {refusal:?}");
            End {
                started: false,
                verdict: 0,
            }
        }
    };

    // The keys are not needed any more.
    vm.reset();
    match vm.into_platform().into_transport().end(end) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vanadium-device: {error}");
            ExitCode::from(1)
        }
    }
}
