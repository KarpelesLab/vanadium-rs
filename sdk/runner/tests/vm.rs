// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The example guests on the streaming VM of `vanadium_rs`, through the
//! whole host side of this repository: the ELF file of a guest, its
//! package, the page server, and the VM as the device, in one process.
//! No C code is involved. Each guest has to send what it sends on the
//! flat machine of this crate, and to end as it ends there.
//!
//! Without the Rust target `riscv32imc-unknown-none-elf`, these tests
//! are ignored, as those of `guests`.
//!
//! # The calls that the VM serves
//!
//! The VM serves the system calls of `Syscall::UPSTREAM`, and stops a
//! guest at the first call that is not among them. A guest that makes
//! such a call cannot be compared with the flat machine, which serves
//! it: its test then asserts that the VM stopped it at that call, and
//! says on the standard error that the guest was not compared. The test
//! looks the call up in the table each time it runs: from the day the
//! table has the call, the guest is compared.
//!
//! This is the case of the keccak calls and of the debug call wherever
//! the tests below ask [`same_as_flat_if_served`].
//!
//! # The echo guest
//!
//! The echo guest receives into a buffer of 4 096 bytes on its stack, 16
//! pages for a cache of 4, and has the machine reverse it. This VM
//! receives into pages that are not in its cache, and reverses a buffer
//! of several pages: the guest runs here on messages of every size.

mod common;

use common::machines::{
    Case, Outcome, debug_text_on_flat_machine, on_rust_vm, run_on_rust_vm, rust_vm_serves,
};
use common::{Build, package_of, pattern};
use vanadium_rs::cpu::Trap;
use vanadium_rs::ecall::number;
use vanadium_rs::halt;
use vanadium_rs::pager::PagerError;

/// A guest that the machine stopped: no exit code, and nothing sent.
fn stopped() -> Outcome {
    Outcome {
        exit: None,
        sent: Vec::new(),
    }
}

/// Runs each case on the flat machine and on the VM, and fails if they
/// differ. Returns the outcomes.
fn same_as_flat(cases: &[Case]) -> Vec<Outcome> {
    let run = |case: &Case| case.same_as_flat(on_rust_vm);
    cases.iter().map(run).collect()
}

/// The same, for cases of which each makes the system call `call` before
/// it sends anything, if the VM serves that call.
///
/// If it does not, the cases are not compared: each has to be stopped at
/// that call, for that call, with nothing sent and nothing refused by
/// the pager. A line on the standard error then says so, and the answer
/// is `None`.
fn same_as_flat_if_served(test: &str, call: u32, cases: &[Case]) -> Option<Vec<Outcome>> {
    if rust_vm_serves(call) {
        return Some(same_as_flat(cases));
    }
    for case in cases {
        let run = run_on_rust_vm(&package_of(&case.image()), &case.input);
        let context = format!("{} ({:?})", case.guest, case.build);
        assert_eq!(
            run.end,
            halt::Outcome::Trap(Trap::Syscall, call),
            "{context}"
        );
        assert_eq!(run.outcome, stopped(), "{context}");
        assert_eq!(run.refusal, None, "{context}");
    }
    {
        use std::io::Write;
        // Not `eprintln!`: the harness would keep it for itself.
        let note = format!(
            "not compared: {test}: the VM does not serve the system call {call}, \
             and stops the guest there\n"
        );
        std::io::stderr().write_all(note.as_bytes()).unwrap();
    }
    None
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn hello() {
    assert_eq!(
        same_as_flat(&[Case::of("hello")]),
        [Outcome {
            exit: Some(0),
            sent: b"Hello from the guest!".to_vec()
        }]
    );
}

/// The echo guest sends back its message, reversed: a message inside one
/// page, messages that end around the end of a page, of a send and of
/// the reply to a receive, and one that fills the buffer of the guest.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn echo() {
    let lengths = [
        1, 2, 3, 100, 255, 256, 257, 511, 512, 513, 1348, 1349, 1350, 4095, 4096,
    ];
    let cases: Vec<Case> = lengths
        .iter()
        .map(|&len| Case::of("echo").message(&pattern(len)))
        .collect();
    let outcomes = same_as_flat(&cases);
    for (outcome, len) in outcomes.iter().zip(lengths) {
        let mut reversed = pattern(len);
        reversed.reverse();
        assert_eq!(outcome.exit, Some(0), "{len} bytes");
        assert_eq!(outcome.sent, reversed, "{len} bytes");
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn echo_without_a_message_to_reverse() {
    let cases = [
        // An empty message, a message one byte longer than the buffer,
        // no message, half a length, and a message that stops short.
        Case::of("echo").message(&[]),
        Case::of("echo").message(&pattern(4097)),
        Case::of("echo"),
        Case::of("echo").feed(&[0, 0]),
        Case::of("echo")
            .feed(&300u32.to_be_bytes())
            .feed(&pattern(299)),
    ];
    let outcomes = same_as_flat(&cases);
    let exits: Vec<Option<u32>> = outcomes.iter().map(|outcome| outcome.exit).collect();
    assert_eq!(exits, [Some(0), Some(2), Some(1), Some(1), Some(1)]);
    assert!(outcomes.iter().all(|outcome| outcome.sent.is_empty()));
}

/// The keccak guest, which makes the first of the keccak calls once it
/// has the length of its message.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak() {
    // Around the 100 bytes of a receive, the 136 of a block of the hash
    // and the 256 of a page; then as much as the host keeps.
    let lengths = [
        0, 1, 3, 99, 100, 101, 135, 136, 137, 255, 256, 257, 1300, 4096, 65_532,
    ];
    let cases: Vec<Case> = lengths
        .iter()
        .map(|&len| Case::of("keccak").message(&pattern(len)))
        .collect();
    let Some(outcomes) = same_as_flat_if_served("keccak", number::KECCAK256_INIT, &cases) else {
        return;
    };
    for (outcome, len) in outcomes.iter().zip(lengths) {
        assert_eq!(outcome.exit, Some(0), "{len} bytes");
        assert_eq!(outcome.sent.len(), 32, "{len} bytes");
    }
    // The digests are of the messages: no two are the same.
    for (i, outcome) in outcomes.iter().enumerate() {
        assert!(outcomes[..i].iter().all(|other| other.sent != outcome.sent));
    }
}

/// Without the length of a message, the keccak guest exits before it
/// makes any keccak call.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_stops_without_a_length() {
    // No message, and half a length.
    let cases = [Case::of("keccak"), Case::of("keccak").feed(&[0, 0])];
    for outcome in same_as_flat(&cases) {
        assert_eq!(
            outcome,
            Outcome {
                exit: Some(1),
                sent: Vec::new()
            }
        );
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_stops_on_a_short_message() {
    // Messages that stop short of their length.
    let cases = [
        Case::of("keccak").feed(&[0, 0, 0, 5, 1, 2, 3, 4]),
        Case::of("keccak")
            .feed(&300u32.to_be_bytes())
            .feed(&pattern(299)),
    ];
    let test = "keccak_stops_on_a_short_message";
    let Some(outcomes) = same_as_flat_if_served(test, number::KECCAK256_INIT, &cases) else {
        return;
    };
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Outcome {
                exit: Some(1),
                sent: Vec::new()
            }
        );
    }
}

/// The allocation guest: 100 KiB of zeroed memory that the device
/// creates, page by page, and commits as it goes.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn alloc() {
    // What the guest sends: the sum of the addresses of the words of the
    // 100 KiB, each of which it wrote and read back.
    let sum = (0x2_0100u32..0x3_9100)
        .step_by(4)
        .fold(0u32, |sum, addr| sum.wrapping_add(addr));
    assert_eq!(
        same_as_flat(&[Case::of("alloc")]),
        [Outcome {
            exit: Some(0),
            sent: sum.to_le_bytes().to_vec()
        }]
    );
}

/// The debug guest, which starts with a debug call: what it sends is the
/// sum that the machine computed, and what it prints is the same text on
/// both machines, a text longer than one call carries included.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn debug() {
    let cases = [Case::of("debug")];
    let Some(outcomes) = same_as_flat_if_served("debug", number::DEBUG, &cases) else {
        return;
    };
    assert_eq!(
        outcomes,
        [Outcome {
            exit: Some(0),
            sent: 142u32.to_le_bytes().to_vec()
        }]
    );

    let image = cases[0].image();
    let printed = run_on_rust_vm(&package_of(&image), &[]).debug;
    assert_eq!(printed, debug_text_on_flat_machine(&image, &[]));
    // A line, 1 600 bytes in more than one call, and a formatted line.
    assert!(printed.starts_with(b"debug: a line\n0123456789"));
    assert!(printed.ends_with(b" +!\ndebug: 42 + 100 = 142\n"));
    assert_eq!(printed.len(), 14 + 1600 + 22);
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_exits_with_101() {
    assert_eq!(
        same_as_flat(&[Case::of("fault_panic")]),
        [Outcome {
            exit: Some(101),
            sent: Vec::new()
        }]
    );
}

/// With the panic message, the guest gives the message to the debug
/// call before it exits.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_with_its_message_exits_with_101() {
    let cases = [Case::of("fault_panic").build(Build::PanicMessage)];
    let test = "panic_with_its_message_exits_with_101";
    let Some(outcomes) = same_as_flat_if_served(test, number::DEBUG, &cases) else {
        return;
    };
    assert_eq!(
        outcomes,
        [Outcome {
            exit: Some(101),
            sent: Vec::new()
        }]
    );
}

/// An illegal instruction, a store to the code, a load from an address
/// in no section: both machines stop the guest, which does not exit.
/// The VM says why: the instruction that it refused, and for the two
/// accesses what its pager refused.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn faults_stop_the_guest() {
    let faults = [
        ("fault_illegal", Trap::IllegalInstruction, None),
        ("fault_store", Trap::Store, Some(PagerError::ReadOnly)),
        ("fault_load", Trap::Load, Some(PagerError::OutOfSection)),
    ];
    for (guest, cause, refusal) in faults {
        let case = Case::of(guest);
        assert_eq!(case.same_as_flat(on_rust_vm), stopped(), "{guest}");

        let run = run_on_rust_vm(&package_of(&case.image()), &case.input);
        let halt::Outcome::Trap(trap, detail) = run.end else {
            panic!("{guest}: {:?}", run.end);
        };
        assert_eq!(trap, cause, "{guest}");
        assert_eq!(run.refusal, refusal, "{guest}");
        if trap == Trap::IllegalInstruction {
            // The instruction of the guest: the word of zeros.
            assert_eq!(detail, 0, "{guest}");
        }
    }
}

/// The guests that do not panic are the same program in the build with
/// the panic message, and run the same.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_build_with_the_panic_message() {
    let cases = [
        Case::of("hello").build(Build::PanicMessage),
        Case::of("echo")
            .build(Build::PanicMessage)
            .message(&pattern(1300)),
        Case::of("alloc").build(Build::PanicMessage),
    ];
    let outcomes = same_as_flat(&cases);
    assert!(outcomes.iter().all(|outcome| outcome.exit == Some(0)));

    let test = "the_build_with_the_panic_message";
    let keccak = [Case::of("keccak")
        .build(Build::PanicMessage)
        .message(&pattern(1300))];
    if let Some(outcomes) = same_as_flat_if_served(test, number::KECCAK256_INIT, &keccak) {
        assert!(outcomes.iter().all(|outcome| outcome.exit == Some(0)));
    }
    let debug = [Case::of("debug").build(Build::PanicMessage)];
    if let Some(outcomes) = same_as_flat_if_served(test, number::DEBUG, &debug) {
        assert!(outcomes.iter().all(|outcome| outcome.exit == Some(0)));
    }
}
