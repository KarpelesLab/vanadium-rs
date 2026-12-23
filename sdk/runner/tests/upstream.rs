// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The example guests on upstream's C VM, through the whole host side
//! of this repository: the ELF file of a guest, its package, the page
//! server, and upstream's VM as the device. Each guest has to send what
//! it sends on the flat machine of this crate, and to end as it ends
//! there.
//!
//! These tests need a checkout of ph-vanadium at the commit of
//! `tools/upstream-commit`, a POSIX shell and a C compiler:
//!
//! ```text
//! VANADIUM_UPSTREAM_DIR=<checkout> cargo test --test upstream
//! ```
//!
//! Without the variable each of them passes, and says on the standard
//! error that it was skipped. `tools/check-upstream.sh` runs them.
//!
//! # What is left out
//!
//! Upstream's streaming VM serves two calls for less than the flat
//! machine does:
//!
//! * the reverse call, for a buffer inside one page of 256 bytes;
//! * the receive call, into pages that are in its cache when the call is
//!   made.
//!
//! The echo guest receives into a buffer of 4 096 bytes on its stack,
//! 16 pages for a cache of 4, and has the machine reverse it: it runs
//! here only where it does neither, on a message that is empty, absent
//! or too long. The keccak guest receives 100 bytes at a time into a
//! frame that it works in: all its cases run. Its messages stop at
//! 65 532 bytes, with which the 64 KiB that the host keeps for a guest
//! are full.

mod common;

use common::machines::{Case, Outcome, on_upstream_vm, upstream_programs};
use common::{Build, pattern};

/// Runs each case on the flat machine and on upstream's VM, and fails if
/// they differ. Returns the outcomes, or `None` if the test is skipped.
fn same_as_flat(test: &str, cases: &[Case]) -> Option<Vec<Outcome>> {
    let programs = upstream_programs(test)?;
    let run =
        |case: &Case| case.same_as_flat(|package, input| on_upstream_vm(programs, package, input));
    Some(cases.iter().map(run).collect())
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn hello() {
    let Some(outcomes) = same_as_flat("hello", &[Case::of("hello")]) else {
        return;
    };
    assert_eq!(
        outcomes,
        [Outcome {
            exit: Some(0),
            sent: b"Hello from the guest!".to_vec()
        }]
    );
}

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
    let Some(outcomes) = same_as_flat("keccak", &cases) else {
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

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn keccak_stops_on_a_short_message() {
    let cases = [
        // No message, half a length, and messages that stop short.
        Case::of("keccak"),
        Case::of("keccak").feed(&[0, 0]),
        Case::of("keccak").feed(&[0, 0, 0, 5, 1, 2, 3, 4]),
        Case::of("keccak")
            .feed(&300u32.to_be_bytes())
            .feed(&pattern(299)),
    ];
    let Some(outcomes) = same_as_flat("keccak_stops_on_a_short_message", &cases) else {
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

/// The echo guest, where it neither receives into its buffer nor has it
/// reversed.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn echo_without_a_message_to_reverse() {
    let cases = [
        // An empty message, a message one byte longer than the buffer,
        // no message, and half a length.
        Case::of("echo").message(&[]),
        Case::of("echo").message(&pattern(4097)),
        Case::of("echo"),
        Case::of("echo").feed(&[0, 0]),
    ];
    let Some(outcomes) = same_as_flat("echo_without_a_message_to_reverse", &cases) else {
        return;
    };
    let exits: Vec<Option<u32>> = outcomes.iter().map(|outcome| outcome.exit).collect();
    assert_eq!(exits, [Some(0), Some(2), Some(1), Some(1)]);
    assert!(outcomes.iter().all(|outcome| outcome.sent.is_empty()));
}

/// The allocation guest: 100 KiB of zeroed memory that the device
/// creates, page by page, and commits as it goes.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn alloc() {
    let Some(outcomes) = same_as_flat("alloc", &[Case::of("alloc")]) else {
        return;
    };
    // What the guest sends: the sum of the addresses of the words of the
    // 100 KiB, each of which it wrote and read back.
    let sum = (0x2_0100u32..0x3_9100)
        .step_by(4)
        .fold(0u32, |sum, addr| sum.wrapping_add(addr));
    assert_eq!(
        outcomes,
        [Outcome {
            exit: Some(0),
            sent: sum.to_le_bytes().to_vec()
        }]
    );
}

/// The debug guest: the text of its debug calls is not compared, what
/// it sends is, which is the sum that the machine computed.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn debug() {
    let Some(outcomes) = same_as_flat("debug", &[Case::of("debug")]) else {
        return;
    };
    assert_eq!(
        outcomes,
        [Outcome {
            exit: Some(0),
            sent: 142u32.to_le_bytes().to_vec()
        }]
    );
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn panic_exits_with_101() {
    let cases = [
        Case::of("fault_panic"),
        Case::of("fault_panic").build(Build::PanicMessage),
    ];
    let Some(outcomes) = same_as_flat("panic_exits_with_101", &cases) else {
        return;
    };
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Outcome {
                exit: Some(101),
                sent: Vec::new()
            }
        );
    }
}

/// An illegal instruction, a store to the code, a load from an address
/// in no section: both machines stop the guest, which does not exit.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn faults_stop_the_guest() {
    let cases = ["fault_illegal", "fault_store", "fault_load"].map(Case::of);
    let Some(outcomes) = same_as_flat("faults_stop_the_guest", &cases) else {
        return;
    };
    for outcome in outcomes {
        assert_eq!(
            outcome,
            Outcome {
                exit: None,
                sent: Vec::new()
            }
        );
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
        Case::of("keccak")
            .build(Build::PanicMessage)
            .message(&pattern(1300)),
        Case::of("alloc").build(Build::PanicMessage),
        Case::of("debug").build(Build::PanicMessage),
    ];
    let Some(outcomes) = same_as_flat("the_build_with_the_panic_message", &cases) else {
        return;
    };
    assert!(outcomes.iter().all(|outcome| outcome.exit == Some(0)));
}
