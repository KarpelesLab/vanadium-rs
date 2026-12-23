// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the debug call, on a flat machine: with the `debug` feature,
//! where the machine is handed the text, and without it, where the call
//! does nothing.

#[cfg(feature = "debug")]
use std::vec::Vec;

use super::DEBUG_MAX_SIZE;
#[cfg(feature = "debug")]
use crate::cpu::Trap;
use crate::ecall::number::DEBUG;
#[cfg(feature = "debug")]
use crate::ecall::on_flat::Called;
#[cfg(not(feature = "debug"))]
use crate::ecall::on_flat::PROGRAM_SIZE;
use crate::ecall::on_flat::{Arena, CODE, DATA, HEAP, Layout, Rng, STACK};
#[cfg(feature = "debug")]
use crate::halt::Outcome;

/// An arena whose memory is not zeroes.
fn busy(layout: Layout) -> Arena {
    let mut rng = Rng(0xdeb6);
    let mut arena = Arena::new(layout);
    for index in [CODE, DATA, STACK, HEAP] {
        let len = arena.section(index).len();
        arena.section_mut(index).copy_from_slice(&rng.bytes(len));
    }
    arena
}

/// Sizes that a debug call takes, and sizes that it does not.
const SIZES: [u32; 6] = [0, 1, 2, 100, 1022, 1023];
const TOO_LONG: [u32; 8] = [
    1024,
    1025,
    2048,
    4096,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    u32::MAX,
];

#[test]
fn the_limit_is_the_one_of_upstream() {
    assert_eq!(DEBUG_MAX_SIZE, 1023);
}

/// The debug call on a copy of `base`, with the guest that makes it.
/// Returns what the call left, and guest memory, which the call must
/// leave as it found it: a debug call writes nothing.
#[cfg(feature = "debug")]
fn asked(base: &Arena, addr: u32, size: u32) -> (Called, Arena) {
    let mut arena = base.clone();
    arena.program(DEBUG, [addr, size, 0x0a2a_2a2a]);
    let before = arena.clone();
    let called = arena.call(DEBUG, [addr, size, 0x0a2a_2a2a]);
    assert_eq!(arena.first_difference(&before), None);
    (called, arena)
}

#[cfg(feature = "debug")]
fn debug(base: &Arena, addr: u32, size: u32) -> Called {
    asked(base, addr, size).0
}

/// The text that the machine is handed: the bytes of guest memory.
#[cfg(feature = "debug")]
#[test]
fn the_machine_is_handed_the_text() {
    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout);
        // From any section, the code too.
        for section in [CODE, DATA, STACK, HEAP] {
            let (start, end) = (layout.base(section), layout.end(section));
            for size in SIZES {
                for addr in [start, start + 1, end.wrapping_sub(size)] {
                    let (called, memory) = asked(&base, addr, size);
                    // The registers are those of the call.
                    assert!(called.answered(addr), "{size} bytes at {addr:#x}");
                    assert_eq!(called.debug, memory.read(addr, size as usize));
                }
            }
        }
    }
}

/// All the bytes, whatever they are: a zero does not end the text.
#[cfg(feature = "debug")]
#[test]
fn a_zero_byte_does_not_end_the_text() {
    let mut arena = Arena::new(Layout::UPSTREAM);
    let addr = Layout::UPSTREAM.base(DATA) + 5;
    let text = b"one\0two\0\0\xff\x80 three\n";
    arena.write(addr, text);
    let called = debug(&arena, addr, text.len() as u32);
    assert!(called.answered(addr));
    assert_eq!(called.debug, text);
}

/// A text that is longer than the limit is a refused call: the guest is
/// stopped with the number of the call, and the machine is handed
/// nothing.
#[cfg(feature = "debug")]
#[test]
fn a_text_that_is_too_long_is_refused() {
    let layout = Layout::UPSTREAM;
    let base = busy(layout);
    // One bit away from sizes that are taken.
    let flipped = [0u32, 1, 1023]
        .into_iter()
        .flat_map(|size| (0..32).map(move |bit| size ^ (1 << bit)))
        .filter(|size| *size > DEBUG_MAX_SIZE);
    let sizes: Vec<u32> = TOO_LONG.into_iter().chain(flipped).collect();
    assert_eq!(sizes.len(), 8 + 22 + 22 + 22);

    for size in sizes {
        // Where the text would be in memory, and where it would not.
        for addr in [layout.base(STACK), layout.base(DATA), 0x7000_0000] {
            let called = debug(&base, addr, size);
            assert_eq!(called.outcome, Outcome::Trap(Trap::Syscall, DEBUG));
            assert_eq!(called.a0, addr);
            assert_eq!(called.debug, []);
        }
    }
}

/// A text that is not all in guest memory stops the guest, and the
/// machine is handed nothing.
#[cfg(feature = "debug")]
#[test]
fn a_text_outside_of_memory_stops_the_guest() {
    let stopped = |base: &Arena, addr: u32, size: u32| {
        let called = debug(base, addr, size);
        assert_eq!(called.outcome, Outcome::Trap(Trap::Buffer, called.after));
        assert_eq!(called.a0, addr);
        assert_eq!(called.debug, []);
    };

    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout);
        for section in [CODE, DATA, STACK, HEAP] {
            let (start, end) = (layout.base(section), layout.end(section));
            // One byte more than the section has, at either end.
            stopped(&base, end.wrapping_sub(10), 11);
            stopped(&base, end.wrapping_sub(1022), 1023);
            stopped(&base, start.wrapping_sub(1), 2);
            if layout.find(end, 1, false).is_none() {
                stopped(&base, end, 1);
            }
        }
        // Nowhere: a text of no byte too, which the machine judges by its
        // address.
        for size in [0, 1, 1023] {
            stopped(&base, 0x7000_0000, size);
        }
    }

    // Where the address space ends, in a layout with nothing there and
    // in one whose heap goes up to the last address.
    let base = busy(Layout::UPSTREAM);
    stopped(&base, u32::MAX, 1);
    stopped(&base, 0xffff_fff0, 0x20);
    let base = busy(Layout::EDGE);
    assert!(debug(&base, 0xffff_fff0, 16).answered(0xffff_fff0));
    stopped(&base, 0xffff_fff0, 17);
    stopped(&base, u32::MAX, 2);
}

/// What the flat machine keeps of the texts that it is handed: one after
/// the other, as far as its buffer goes. The machine is handed them here
/// as the debug call does it in a build with the feature.
#[test]
fn the_flat_machine_collects_the_texts() {
    use crate::ecall::{Machine, Syscall};
    use crate::flat::{Flat, Section, Sections};

    let (code, mut data, mut stack, mut heap) = ([0u8; 16], [0u8; 16], [0u8; 16], [0u8; 16]);
    let mut output = [0u8; 4];
    let table = Syscall::UPSTREAM;
    let mut first = [0x55u8; 10];
    let mut second = [0x55u8; 4];
    {
        let mut machine = Flat::new(
            Sections {
                code: Section::new(0x1000, &code[..]),
                data: Section::new(0x2000, &mut data[..]),
                stack: Section::new(0x3000, &mut stack[..]),
                heap: Section::new(0x4000, &mut heap[..]),
            },
            b"",
            &mut output,
            &table,
        );

        // Without a buffer, a text is dropped.
        machine.debug(b"dropped");
        assert_eq!(machine.debug_text(), b"");

        machine.collect_debug(&mut first);
        assert_eq!(machine.debug_text(), b"");
        machine.debug(b"one ");
        assert_eq!(machine.debug_text(), b"one ");
        machine.debug(b"");
        machine.debug(b"two ");
        assert_eq!(machine.debug_text(), b"one two ");
        // What does not fit is cut, and what comes after is dropped.
        machine.debug(b"three");
        assert_eq!(machine.debug_text(), b"one two th");
        machine.debug(b"four");
        assert_eq!(machine.debug_text(), b"one two th");

        // Another buffer starts again.
        machine.collect_debug(&mut second);
        assert_eq!(machine.debug_text(), b"");
        machine.debug(b"five six");
        assert_eq!(machine.debug_text(), b"five");
        // Nothing of it went to the host.
        assert_eq!(machine.output(), b"");
    }
    assert_eq!(&first, b"one two th");
    assert_eq!(&second, b"five");
}

/// Without the feature, the call is served and does nothing: whatever the
/// size and wherever the text, the guest goes on, the machine is handed
/// nothing, and neither the registers nor memory change.
#[cfg(not(feature = "debug"))]
#[test]
fn without_the_feature_the_call_does_nothing() {
    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout);
        let addresses = [
            layout.base(CODE) + PROGRAM_SIZE as u32,
            layout.base(DATA),
            layout.end(STACK).wrapping_sub(1),
            layout.end(HEAP),
            0x7000_0000,
            u32::MAX,
        ];
        for addr in addresses {
            for size in SIZES.into_iter().chain(TOO_LONG) {
                let mut arena = base.clone();
                arena.program(DEBUG, [addr, size, 0x0a2a_2a2a]);
                let before = arena.clone();
                let called = arena.call(DEBUG, [addr, size, 0x0a2a_2a2a]);
                assert!(called.answered(addr), "{size} bytes at {addr:#x}");
                assert_eq!(called.debug, []);
                assert_eq!(arena.first_difference(&before), None);
            }
        }
    }
}
