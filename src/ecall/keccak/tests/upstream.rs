// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The calls against upstream's: the sessions of
//! [`vectors`](crate::ecall::keccak::vectors), call after call.
//!
//! After each call, guest memory is what upstream's call left on a mapper
//! that hands out less than a block at a time: the context, byte for
//! byte, the digest, and every other byte, which no call wrote.

use std::vec::Vec;

use super::{End, context, digest, finish, hex, init, update};
use crate::ecall::keccak::vectors::{CASES, GUEST_ADDR, GUEST_SIZE, INITIAL_MEMORY, Left, Step};
use crate::ecall::on_flat::{Arena, DATA, Layout};

/// FNV-1a, on 32 bits.
fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// Bytes in hex whose last zeroes were left out.
fn padded(text: &str, size: usize) -> Vec<u8> {
    let mut bytes = hex(text);
    assert!(bytes.len() <= size);
    bytes.resize(size, 0);
    bytes
}

/// What upstream leaves in `a0`, which held the address of the context:
/// its result is one byte of the register. The port answers in the whole
/// register.
fn one_byte(at: u32) -> u32 {
    at & !0xff | 1
}

/// How many of the calls left other bytes on upstream's other mappers.
#[derive(Debug, Default, PartialEq, Eq)]
struct Count {
    calls: usize,
    /// Where a buffer of any size is one piece.
    whole: usize,
    /// Where memory is pages of 256 bytes.
    pages: usize,
}

/// Compares the context at `at` and the memory with what upstream left.
fn compare(arena: &Arena, at: u32, left: &Left, count: &mut Count, name: &str) {
    let message = padded(left.message, 136);
    let expected = [
        padded(left.hash, 200),
        padded(left.message, 192),
        left.rest.to_le_bytes().to_vec(),
        136u32.to_le_bytes().to_vec(),
    ]
    .concat();
    assert!(context(arena, at)[..] == expected[..], "{name}");
    assert_eq!(fnv1a(arena.section(DATA)), left.memory, "{name}");
    assert_eq!(left.a0, one_byte(at));
    count.calls += 1;

    // Where upstream absorbs a block without a copy, the bytes that wait
    // are the same, and the others are not: bytes that no call reads.
    let waiting = left.rest as usize;
    for (other, differing) in [
        (left.whole, &mut count.whole),
        (left.pages, &mut count.pages),
    ] {
        if let Some(other) = other {
            let other = padded(other, 136);
            assert_eq!(other[..waiting], message[..waiting], "{name}");
            assert_ne!(other[waiting..], message[waiting..], "{name}");
            *differing += 1;
        }
    }
}

#[test]
fn the_calls_leave_what_upstream_leaves() {
    // The memory of a session is the data section.
    let layout = Layout::UPSTREAM;
    assert_eq!((GUEST_ADDR, GUEST_SIZE), layout.0[DATA]);
    let initial: Vec<u8> = (0..GUEST_SIZE as u32)
        .map(|i| (i * 37 + (i >> 8) * 101 + 11) as u8)
        .collect();
    assert_eq!(fnv1a(&initial), INITIAL_MEMORY);

    let mut count = Count::default();
    for case in CASES {
        let name = case.name;
        let mut arena = Arena::new(layout);
        arena.section_mut(DATA).copy_from_slice(&initial);

        for step in case.steps {
            match *step {
                Step::Write { at, bytes } => arena.write(at, &hex(bytes)),
                Step::Copy { to, from, size } => {
                    let bytes = arena.read(from, size as usize).to_vec();
                    arena.write(to, &bytes);
                }
                Step::Init { at, ref left } => {
                    assert_eq!(init(&mut arena, at), End::Done, "{name}");
                    compare(&arena, at, left, &mut count, name);
                }
                Step::Update {
                    at,
                    from,
                    size,
                    ref left,
                } => {
                    assert_eq!(update(&mut arena, at, from, size), End::Done, "{name}");
                    compare(&arena, at, left, &mut count, name);
                }
                Step::Final {
                    at,
                    to,
                    a0,
                    memory,
                    digest: expected,
                } => {
                    assert_eq!(finish(&mut arena, at, to), End::Done, "{name}");
                    assert_eq!(digest(&arena, to)[..], hex(expected), "{name}");
                    assert_eq!(fnv1a(arena.section(DATA)), memory, "{name}");
                    assert_eq!(a0, one_byte(at));
                    count.calls += 1;
                }
            }
        }
    }

    assert_eq!(CASES.len(), 35);
    assert_eq!(
        count,
        Count {
            calls: 149,
            whole: 12,
            pages: 4
        }
    );
}
