// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the Keccak-256 calls, on a flat machine.
//!
//! Every call of these tests goes through [`call`], which makes it twice:
//! on the machine, and on a plain model of the calls that hashes with
//! another implementation ([`reference`](super::reference)). All of guest
//! memory has to be the same after both, which is how a test knows that a
//! call wrote its context or its digest, and nothing else.

use std::vec;
use std::vec::Vec;

use purecrypto::hash::keccak256;

use super::kat::{ABC, KECCAK_TEAM, Known};
use super::reference::{BLOCK_SIZE, Context};
use super::{KECCAK256_CONTEXT_SIZE, KECCAK256_DIGEST_SIZE};
use crate::cpu::Trap;
use crate::ecall::number::{KECCAK256_FINAL, KECCAK256_INIT, KECCAK256_UPDATE};
use crate::ecall::on_flat::{Arena, CODE, DATA, HEAP, Layout, PROGRAM_SIZE, Rng, STACK};
use crate::halt::Outcome;

mod upstream;

const SIZE: usize = KECCAK256_CONTEXT_SIZE;

/// Where `rest` is in a context.
const REST: usize = 392;

/// Where `block_size` is in a context.
const BLOCK: usize = 396;

/// How a call ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// It succeeds: 1 in `a0`, and the guest goes on.
    Done,
    /// The context is refused: the guest is stopped with
    /// [`Trap::Syscall`] and the number of the call, and 0 in `a0`.
    Refused,
    /// A buffer is not guest memory, or not writeable: the guest is
    /// stopped with [`Trap::Buffer`], and 0 in `a0`.
    Buffer,
}

/// The bytes that the flat machine reads at `addr`: all in one section.
fn load(arena: &Arena, addr: u32, size: usize) -> Option<Vec<u8>> {
    arena.layout.find(addr, size, false)?;
    Some(arena.read(addr, size).to_vec())
}

/// Writes as the flat machine does: all in one section that is not the
/// code.
fn store(arena: &mut Arena, addr: u32, bytes: &[u8]) -> End {
    match arena.layout.find(addr, bytes.len(), true) {
        Some(_) => {
            arena.write(addr, bytes);
            End::Done
        }
        None => End::Buffer,
    }
}

/// The plain model of the three calls: does to `arena` what the call
/// `number` is documented to do, and returns how it ends.
fn model(arena: &mut Arena, number: u32, [at, a1, a2]: [u32; 3]) -> End {
    let Some(bytes) = load(arena, at, SIZE) else {
        return End::Buffer;
    };
    let bytes: [u8; SIZE] = bytes.try_into().unwrap();
    match number {
        KECCAK256_INIT => store(arena, at, &Context::new().to_bytes()),
        KECCAK256_UPDATE => {
            let Some(mut context) = Context::from_bytes(&bytes) else {
                return End::Refused;
            };
            let (mut from, mut left) = (a1, a2);
            if left != 0 && from.checked_add(left - 1).is_none() {
                return End::Buffer;
            }
            while left != 0 {
                // The pieces of the call: what completes a block.
                let count = left.min((BLOCK_SIZE - context.rest()) as u32);
                let Some(piece) = load(arena, from, count as usize) else {
                    return End::Buffer;
                };
                context.update(&piece);
                from = from.wrapping_add(count);
                left -= count;
            }
            store(arena, at, &context.to_bytes())
        }
        KECCAK256_FINAL => match Context::from_bytes(&bytes) {
            Some(context) => store(arena, a1, &context.finalize()),
            None => End::Refused,
        },
        _ => unreachable!(),
    }
}

/// Makes a call on the machine and on the model, and compares: how the
/// call ends, `a0`, and all of guest memory.
fn call(arena: &mut Arena, number: u32, args: [u32; 3]) -> End {
    // The guest that asks is in memory too, where a buffer can be.
    arena.program(number, args);
    let mut expected = arena.clone();
    let end = model(&mut expected, number, args);

    let called = arena.call(number, args);
    let outcome = match end {
        End::Done => Outcome::Running,
        End::Refused => Outcome::Trap(Trap::Syscall, number),
        End::Buffer => Outcome::Trap(Trap::Buffer, called.after),
    };
    assert_eq!(called.outcome, outcome, "call {number} with {args:x?}");
    assert_eq!(called.a0, u32::from(end == End::Done));
    assert_eq!(called.debug, []);
    assert_eq!(
        arena.first_difference(&expected),
        None,
        "memory after the call {number} with {args:x?}"
    );
    end
}

fn init(arena: &mut Arena, at: u32) -> End {
    call(arena, KECCAK256_INIT, [at, 0x0a1a_1a1a, 0x0a2a_2a2a])
}

fn update(arena: &mut Arena, at: u32, from: u32, size: u32) -> End {
    call(arena, KECCAK256_UPDATE, [at, from, size])
}

fn finish(arena: &mut Arena, at: u32, to: u32) -> End {
    call(arena, KECCAK256_FINAL, [at, to, 0x0a2a_2a2a])
}

/// The digest that a final call left at `at`.
fn digest(arena: &Arena, at: u32) -> [u8; KECCAK256_DIGEST_SIZE] {
    arena.read(at, KECCAK256_DIGEST_SIZE).try_into().unwrap()
}

/// The context at `at`.
fn context(arena: &Arena, at: u32) -> [u8; SIZE] {
    arena.read(at, SIZE).try_into().unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// An arena whose memory is not zeroes: a byte that a call must not write
/// has a value to keep.
fn busy(layout: Layout, seed: u64) -> Arena {
    let mut rng = Rng(seed);
    let mut arena = Arena::new(layout);
    for index in [CODE, DATA, STACK, HEAP] {
        let len = arena.section(index).len();
        arena.section_mut(index).copy_from_slice(&rng.bytes(len));
    }
    arena
}

/// A context that the calls take: the three conditions hold, and every
/// other byte is arbitrary.
fn acceptable(rng: &mut Rng) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    bytes[..200 + BLOCK_SIZE].copy_from_slice(&rng.bytes(200 + BLOCK_SIZE));
    bytes[REST..BLOCK].copy_from_slice(&rng.below(BLOCK_SIZE as u32).to_le_bytes());
    bytes[BLOCK..].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
    bytes
}

fn with_rest(mut bytes: [u8; SIZE], rest: u32) -> [u8; SIZE] {
    bytes[REST..BLOCK].copy_from_slice(&rest.to_le_bytes());
    bytes
}

fn with_block_size(mut bytes: [u8; SIZE], block_size: u32) -> [u8; SIZE] {
    bytes[BLOCK..].copy_from_slice(&block_size.to_le_bytes());
    bytes
}

// Where the tests keep things, in upstream's layout: a context in the
// data, a digest on the stack, and a message in the heap, at an address
// that is not a multiple of anything.
const CONTEXT: u32 = 0x0002_0100;
const DIGEST: u32 = 0xdead_0040;
const MESSAGE: u32 = 0xdf00_0003;

/// Hashes `message` with the calls: an init, an update for each size of
/// `cuts`, and a final.
fn hash(message: &[u8], cuts: &[usize]) -> [u8; KECCAK256_DIGEST_SIZE] {
    assert_eq!(cuts.iter().sum::<usize>(), message.len());
    let mut arena = busy(Layout::UPSTREAM, 1);
    arena.write(MESSAGE, message);
    assert_eq!(init(&mut arena, CONTEXT), End::Done);
    let mut from = MESSAGE;
    for &size in cuts {
        assert_eq!(update(&mut arena, CONTEXT, from, size as u32), End::Done);
        from += size as u32;
    }
    assert_eq!(finish(&mut arena, CONTEXT, DIGEST), End::Done);
    digest(&arena, DIGEST)
}

/// Sizes that are not even: none, one byte, what ends on a block and what
/// does not, a block, several.
const UNEVEN: [usize; 17] = [
    0, 1, 135, 0, 136, 137, 7, 128, 272, 3, 0, 133, 408, 64, 71, 1, 300,
];

/// Ways to cut a message of `len` bytes in updates.
fn cuttings(len: usize, rng: &mut Rng) -> Vec<Vec<usize>> {
    /// Takes sizes until the message is over, and one more.
    fn cut(len: usize, mut sizes: impl FnMut() -> usize) -> Vec<usize> {
        let mut cuts = Vec::new();
        let mut left = len;
        while left > 0 {
            let size = sizes().min(left);
            cuts.push(size);
            left -= size;
        }
        cuts.push(0);
        cuts
    }

    let mut uneven = UNEVEN.iter().copied().cycle();
    let mut cuttings = vec![
        // One update.
        vec![len],
        // A byte at a time.
        vec![1; len],
        cut(len, || uneven.next().unwrap()),
        // A block at a time, from the start and from the middle of one.
        cut(len, || BLOCK_SIZE),
        [vec![len.min(69)], cut(len - len.min(69), || BLOCK_SIZE)].concat(),
    ];
    for _ in 0..4 {
        cuttings.push(cut(len, || rng.below(301) as usize));
    }
    if len == 0 {
        // No update at all.
        cuttings.push(vec![]);
    }
    cuttings
}

/// Published messages: every way to cut them gives the published digest,
/// and so does a second implementation.
#[test]
fn published_digests() {
    let mut rng = Rng(0x5eed_0001);
    let mut hashed = 0;
    let lengths: Vec<usize> = KECCAK_TEAM.iter().map(|k| k.message.len() / 2).collect();
    assert_eq!(lengths, [0, 1, 135, 136, 137, 1327, 3847]);

    for Known { message, digest } in KECCAK_TEAM.iter().chain([&ABC]) {
        let (message, digest) = (hex(message), hex(digest));
        assert_eq!(keccak256(&message)[..], digest);
        for cuts in cuttings(message.len(), &mut rng) {
            assert_eq!(hash(&message, &cuts)[..], digest, "{cuts:?}");
            hashed += 1;
        }
    }
    assert_eq!(hashed, 8 * 9 + 1);
}

/// Every length up to three blocks and more, in one update, and the
/// lengths around a block cut in two at every byte.
#[test]
fn every_length_around_the_blocks() {
    let message = Rng(0x5eed_0002).bytes(420);
    for len in 0..=message.len() {
        let message = &message[..len];
        assert_eq!(hash(message, &[len]), keccak256(message), "{len}");
    }
    for len in [134, 135, 136, 137, 138, 271, 272, 273] {
        let message = &message[..len];
        let expected = keccak256(message);
        for first in 0..=len {
            assert_eq!(hash(message, &[first, len - first]), expected);
        }
    }
}

/// The context is the guest's to copy: two hashes that started as one.
#[test]
fn a_copied_context_goes_its_own_way() {
    const COPY: u32 = 0xdead_1000;
    let mut rng = Rng(0x5eed_0003);
    for prefix in [0, 1, 100, 136, 200, 272, 500] {
        let message = rng.bytes(prefix + 300);
        let mut arena = busy(Layout::UPSTREAM, 2);
        arena.write(MESSAGE, &message);
        assert_eq!(init(&mut arena, CONTEXT), End::Done);
        assert_eq!(
            update(&mut arena, CONTEXT, MESSAGE, prefix as u32),
            End::Done
        );

        // What a guest does with a `memcpy`.
        let copy = context(&arena, CONTEXT);
        arena.write(COPY, &copy);

        // One goes on with the next 300 bytes, the other with 77 bytes
        // from somewhere else.
        let (first, second) = (MESSAGE + prefix as u32, MESSAGE + 11);
        assert_eq!(update(&mut arena, CONTEXT, first, 300), End::Done);
        assert_eq!(update(&mut arena, COPY, second, 77), End::Done);
        assert_eq!(finish(&mut arena, CONTEXT, DIGEST), End::Done);
        assert_eq!(finish(&mut arena, COPY, DIGEST + 32), End::Done);

        assert_eq!(digest(&arena, DIGEST), keccak256(&message));
        let other = [&message[..prefix], &message[11..88]].concat();
        assert_eq!(digest(&arena, DIGEST + 32), keccak256(&other));
    }
}

/// A final call does not write the context: the hash can be ended again,
/// and gone on with.
#[test]
fn a_final_leaves_the_context() {
    let message = Rng(0x5eed_0004).bytes(500);
    for first in [0, 3, 135, 136, 137, 300] {
        let mut arena = busy(Layout::UPSTREAM, 3);
        arena.write(MESSAGE, &message);
        assert_eq!(init(&mut arena, CONTEXT), End::Done);
        assert_eq!(
            update(&mut arena, CONTEXT, MESSAGE, first as u32),
            End::Done
        );
        let before = context(&arena, CONTEXT);

        assert_eq!(finish(&mut arena, CONTEXT, DIGEST), End::Done);
        assert_eq!(context(&arena, CONTEXT), before);
        assert_eq!(digest(&arena, DIGEST), keccak256(&message[..first]));
        assert_eq!(finish(&mut arena, CONTEXT, DIGEST + 32), End::Done);
        assert_eq!(digest(&arena, DIGEST + 32), keccak256(&message[..first]));

        let rest = (message.len() - first) as u32;
        let from = MESSAGE + first as u32;
        assert_eq!(update(&mut arena, CONTEXT, from, rest), End::Done);
        assert_eq!(finish(&mut arena, CONTEXT, DIGEST), End::Done);
        assert_eq!(digest(&arena, DIGEST), keccak256(&message));
    }
}

/// What the init call writes, whatever was there.
#[test]
fn init_writes_the_context_of_an_empty_message() {
    let mut expected = [0; SIZE];
    expected[BLOCK] = 136;
    for fill in [0x00, 0x5a, 0xff] {
        let mut arena = busy(Layout::UPSTREAM, 4);
        arena.write(CONTEXT, &[fill; SIZE]);
        assert_eq!(init(&mut arena, CONTEXT), End::Done);
        assert_eq!(context(&arena, CONTEXT), expected);
    }
}

/// What an update leaves in `message`: at each offset of a block, the
/// last byte of the message that came there.
#[test]
fn the_message_field_holds_the_last_byte_at_each_offset() {
    let message = Rng(0x5eed_0005).bytes(1000);
    let mut arena = busy(Layout::UPSTREAM, 5);
    arena.write(MESSAGE, &message);
    assert_eq!(init(&mut arena, CONTEXT), End::Done);

    let mut field = [0u8; 192];
    let mut done = 0;
    for size in [5, 131, 1, 136, 400, 0, 27, 300] {
        assert_eq!(
            update(&mut arena, CONTEXT, MESSAGE + done as u32, size as u32),
            End::Done
        );
        for (offset, byte) in message[done..done + size].iter().enumerate() {
            field[(done + offset) % BLOCK_SIZE] = *byte;
        }
        done += size;

        let context = context(&arena, CONTEXT);
        assert_eq!(context[200..REST], field);
        assert_eq!(
            context[REST..BLOCK],
            ((done % BLOCK_SIZE) as u32).to_le_bytes()
        );
        assert_eq!(context[BLOCK..], 136u32.to_le_bytes());
    }
}

/// Offers `context` to every call that takes one, on memory that is not
/// zeroes: an update of nothing, of a byte, of more than two blocks, and
/// a final. The answer is the same for all.
fn offer(context: &[u8; SIZE]) -> End {
    let base = busy(Layout::UPSTREAM, 6);
    let calls = [
        (KECCAK256_UPDATE, [CONTEXT, MESSAGE, 0]),
        (KECCAK256_UPDATE, [CONTEXT, MESSAGE, 1]),
        (KECCAK256_UPDATE, [CONTEXT, MESSAGE, 300]),
        (KECCAK256_FINAL, [CONTEXT, DIGEST, 0]),
    ];
    let ends = calls.map(|(number, args)| {
        let mut arena = base.clone();
        arena.write(CONTEXT, context);
        call(&mut arena, number, args)
    });
    assert!(ends.iter().all(|end| *end == ends[0]), "{ends:?}");
    ends[0]
}

/// The block size is 136, and no other value.
#[test]
fn a_block_size_that_is_not_the_rate_is_refused() {
    let mut rng = Rng(0x5eed_0006);
    // No block, the rates of the other hashes of the family (144, 104 and
    // 72 bytes, 168 for a SHAKE), the size of the state and of the
    // buffer, and the neighbours of 136.
    let mut sizes = vec![
        0,
        1,
        72,
        104,
        135,
        137,
        144,
        168,
        192,
        200,
        0x8000_0088,
        u32::MAX,
    ];
    // One bit away from 136.
    sizes.extend((0..32).map(|bit| 136 ^ (1 << bit)));
    for block_size in sizes {
        let context = with_block_size(acceptable(&mut rng), block_size);
        assert_eq!(offer(&context), End::Refused, "{block_size:#x}");
        // Whatever waits.
        let context = with_rest(context, 0);
        assert_eq!(offer(&context), End::Refused, "{block_size:#x}");
    }
    assert_eq!(offer(&acceptable(&mut rng)), End::Done);
}

/// `rest` is below 136.
#[test]
fn a_rest_that_is_not_in_the_block_is_refused() {
    let mut rng = Rng(0x5eed_0007);
    for rest in 0..136 {
        assert_eq!(offer(&with_rest(acceptable(&mut rng), rest)), End::Done);
    }
    // The first value that is not in the block, the sizes of the buffer
    // and of the state, the mark of a hash that has ended, alone and
    // with a rest, and the values that wrap.
    let mut rests = vec![
        136,
        137,
        191,
        192,
        193,
        199,
        200,
        255,
        256,
        0x7fff_ffff,
        0x8000_0000,
        0x8000_0005,
        0x8000_0087,
        0u32.wrapping_sub(136),
        u32::MAX,
    ];
    // One bit away from a rest that is in the block.
    for rest in [0u32, 5, 135] {
        rests.extend((0..32).map(|bit| rest ^ (1 << bit)).filter(|&r| r >= 136));
    }
    for rest in rests {
        let context = with_rest(acceptable(&mut rng), rest);
        assert_eq!(offer(&context), End::Refused, "{rest:#x}");
    }
}

/// The 56 bytes of `message` after the block are zero.
#[test]
fn a_byte_after_the_block_is_refused() {
    let mut rng = Rng(0x5eed_0008);
    for at in 200 + BLOCK_SIZE..REST {
        for value in [0x01, 0x80, 0xff] {
            let mut context = acceptable(&mut rng);
            context[at] = value;
            assert_eq!(offer(&context), End::Refused, "{at}");
        }
    }
    // The last byte of the block is data.
    let mut context = acceptable(&mut rng);
    context[200 + BLOCK_SIZE - 1] = 0xff;
    assert_eq!(offer(&context), End::Done);
}

/// The state and the block are data: every value is taken, and the calls
/// still read and write the context, the message and the digest only.
#[test]
fn the_state_and_the_block_are_data() {
    let mut rng = Rng(0x5eed_0009);
    for fill in [0x00, 0xff] {
        let mut context = acceptable(&mut rng);
        context[..200 + BLOCK_SIZE].fill(fill);
        for rest in [0, 1, 135] {
            assert_eq!(offer(&with_rest(context, rest)), End::Done);
        }
    }
    for _ in 0..200 {
        assert_eq!(offer(&acceptable(&mut rng)), End::Done);
    }
}

/// Zeroes are no context: memory that no init call has written.
#[test]
fn memory_that_was_never_a_context_is_refused() {
    assert_eq!(offer(&[0; SIZE]), End::Refused);
    assert_eq!(offer(&[0xff; SIZE]), End::Refused);
    assert_eq!(offer(&[0xa5; SIZE]), End::Refused);
}

/// An address for a buffer of `size` bytes: in a section, at its edges,
/// or anywhere.
fn address(rng: &mut Rng, layout: &Layout, size: u32) -> u32 {
    let (base, len) = rng.pick(&layout.0);
    let len = len as u32;
    let near = rng.below(9).wrapping_sub(4);
    match rng.below(20) {
        // In the section, if the buffer is not longer.
        0..=11 => base.wrapping_add(rng.below(len.saturating_sub(size) + 1)),
        // Around the place where it ends with the section.
        12..=14 => base.wrapping_add(len).wrapping_sub(size).wrapping_add(near),
        // Around the start and the end of the section.
        15 => base.wrapping_add(near),
        16 => base.wrapping_add(len).wrapping_add(near),
        // Around the end of the address space.
        17 => 0u32.wrapping_sub(size).wrapping_add(near),
        _ => rng.next(),
    }
}

/// A context of any kind: arbitrary bytes, or a context that the calls
/// take with something wrong in it.
fn arbitrary(rng: &mut Rng) -> [u8; SIZE] {
    let mut context = acceptable(rng);
    match rng.below(8) {
        0 => context.copy_from_slice(&rng.bytes(SIZE)),
        // The block size is right, and nothing else has to be.
        1 => {
            context[..BLOCK].copy_from_slice(&rng.bytes(BLOCK));
        }
        // Only the bytes after the block are wrong.
        2 => {
            let at = 200 + BLOCK_SIZE + rng.below(56) as usize;
            context[at] = rng.next() as u8 | 1;
        }
        // One bit is not what it was.
        3 => {
            let bit = rng.below(8 * SIZE as u32) as usize;
            context[bit / 8] ^= 1 << (bit % 8);
        }
        4 => {
            let rest = rng.pick(&[136, 137, 192, 200, 0x8000_0000, u32::MAX]);
            context = with_rest(context, rest | (rng.below(2) * rng.below(136)));
        }
        5 => {
            let block_size = rng.pick(&[0, 72, 104, 144, 168, 200, u32::MAX]);
            context = with_block_size(context, block_size);
        }
        // A context that is taken.
        _ => {}
    }
    context
}

/// Contexts, buffers and sizes that nothing chose: every call ends as the
/// model says, and leaves the memory that the model leaves.
///
/// [`Arena::call`] holds the rest for each of them: no detection, the
/// secrets of the host untouched, the code not written.
#[test]
fn arbitrary_contexts_are_contained() {
    const RUNS: usize = 6000;
    let mut rng = Rng(0x5eed_000a);
    let bases = [busy(Layout::UPSTREAM, 7), busy(Layout::EDGE, 8)];
    let mut ends = [0usize; 3];

    for _ in 0..RUNS {
        let mut arena = bases[rng.below(2) as usize].clone();
        let layout = arena.layout;

        let at = address(&mut rng, &layout, SIZE as u32);
        let context = arbitrary(&mut rng);
        // Where the context is not all in memory, memory is what it was.
        if layout.find(at, SIZE, false).is_some() {
            arena.write(at, &context);
        }
        // A buffer of the call: anywhere, or on the context.
        let buffer = |rng: &mut Rng, size: u32| match rng.below(6) {
            0 => at
                .wrapping_add(rng.below(2 * SIZE as u32))
                .wrapping_sub(SIZE as u32),
            _ => address(rng, &layout, size),
        };

        let (number, args) = match rng.below(8) {
            0 => (KECCAK256_INIT, [at, rng.next(), rng.next()]),
            1..=4 => {
                let size = match rng.below(20) {
                    0..=2 => 0,
                    3..=14 => 1 + rng.below(3 * BLOCK_SIZE as u32),
                    15..=17 => rng.below(10_000),
                    _ => rng.pick(&[0x7fff_ffff, 0x8000_0000, u32::MAX - 135, u32::MAX]),
                };
                (KECCAK256_UPDATE, [at, buffer(&mut rng, size), size])
            }
            _ => (KECCAK256_FINAL, [at, buffer(&mut rng, 32), rng.next()]),
        };
        ends[call(&mut arena, number, args) as usize] += 1;
    }

    // Enough of each.
    let [done, refused, buffer] = ends;
    assert!(
        done > RUNS / 8 && refused > RUNS / 8 && buffer > RUNS / 8,
        "{ends:?}"
    );
}

/// A valid context of a hash in progress.
fn in_progress() -> [u8; SIZE] {
    with_rest(acceptable(&mut Rng(0x5eed_000b)), 100)
}

/// Puts a context at `at` if it is all in memory, and makes the three
/// calls on it, each on its own copy of `base`: an init, an update of a
/// byte, a final.
fn three_calls(base: &Arena, at: u32, message: u32, to: u32) -> [End; 3] {
    let calls = [
        (KECCAK256_INIT, [at, 0, 0]),
        (KECCAK256_UPDATE, [at, message, 1]),
        (KECCAK256_FINAL, [at, to, 0]),
    ];
    calls.map(|(number, args)| {
        let mut arena = base.clone();
        if arena.layout.find(at, SIZE, false).is_some() {
            arena.write(at, &in_progress());
        }
        call(&mut arena, number, args)
    })
}

/// The context has to be all in one section, and for an init and an
/// update in one that the guest can write.
#[test]
fn a_context_at_the_edges_of_memory() {
    const ALL: [End; 3] = [End::Done; 3];
    const NONE: [End; 3] = [End::Buffer; 3];
    let size = SIZE as u32;

    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout, 9);
        let (message, to) = (layout.base(HEAP), layout.base(HEAP) + 64);
        for section in [DATA, STACK, HEAP] {
            let (start, end) = (layout.base(section), layout.end(section));
            let calls = |at: u32| three_calls(&base, at, message, to);

            // The first and the last place where it fits.
            assert_eq!(calls(start), ALL);
            assert_eq!(calls(end.wrapping_sub(size)), ALL);
            // One byte less of it in the section, at either end: also
            // where the next section starts at once.
            assert_eq!(calls(start.wrapping_sub(1)), NONE);
            assert_eq!(calls(end.wrapping_sub(size - 1)), NONE);
            // The last byte of the section, and the first one after it
            // if no section starts there.
            assert_eq!(calls(end.wrapping_sub(1)), NONE);
            if layout.find(end, 1, false).is_none() {
                assert_eq!(calls(end), NONE);
            }
        }

        // In the code, a context can be read: a final takes it, and the
        // calls that write it do not.
        let in_code = layout.base(CODE) + PROGRAM_SIZE as u32;
        assert_eq!(
            three_calls(&base, in_code, message, to),
            [End::Buffer, End::Buffer, End::Done]
        );
        // Nowhere.
        assert_eq!(three_calls(&base, 0x7000_0000, message, to), NONE);
    }

    // Where the address space ends: the heap of this layout goes up to
    // the last address, and the code is at address zero.
    let layout = Layout::EDGE;
    assert_eq!(layout.end(HEAP), 0);
    let base = busy(layout, 10);
    let (message, to) = (layout.base(DATA), layout.base(DATA) + 64);
    let calls = |at: u32| three_calls(&base, at, message, to);
    assert_eq!(calls(0u32.wrapping_sub(size)), ALL);
    // The last byte would be at address zero, where the code is.
    assert_eq!(calls(0u32.wrapping_sub(size - 1)), NONE);
    assert_eq!(calls(u32::MAX - 135), NONE);
    assert_eq!(calls(u32::MAX), NONE);
}

/// An update with a context in progress at [`CONTEXT`] of `layout`... on
/// a copy of `base`: how it ends, and whether the context changed.
fn update_from(base: &Arena, at: u32, from: u32, size: u32) -> (End, bool) {
    let mut arena = base.clone();
    arena.write(at, &with_rest(in_progress(), 0));
    let before = context(&arena, at);
    let end = update(&mut arena, at, from, size);
    (end, context(&arena, at) != before)
}

/// The message has to be guest memory: each piece of it in one section.
#[test]
fn a_message_at_the_edges_of_memory() {
    const TAKEN: (End, bool) = (End::Done, true);
    const NOT_READ: (End, bool) = (End::Done, false);
    const STOPPED: (End, bool) = (End::Buffer, false);

    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout, 11);
        let at = layout.base(DATA) + 0x100;
        let message = |from: u32, size: u32| update_from(&base, at, from, size);

        for section in [CODE, DATA, STACK, HEAP] {
            let (start, end) = (layout.base(section), layout.end(section));
            let len = layout.0[section].1 as u32;

            // A message can be read from any section, the code too: all
            // of the section, and its last bytes.
            assert_eq!(message(start, len), TAKEN);
            assert_eq!(message(end.wrapping_sub(10), 10), TAKEN);
            assert_eq!(message(end.wrapping_sub(1), 1), TAKEN);
            // One byte more than the section has, from near its end and
            // from its start: the bytes before are read, and nothing is
            // written.
            if layout.find(end, 1, false).is_none() {
                assert_eq!(message(end.wrapping_sub(10), 11), STOPPED);
                assert_eq!(message(start, len + 1), STOPPED);
                assert_eq!(message(end, 1), STOPPED);
            }
            if layout.find(start.wrapping_sub(1), 1, false).is_none() {
                assert_eq!(message(start.wrapping_sub(1), 2), STOPPED);
            }
            // No byte: the address is not looked at.
            for from in [start, end, end.wrapping_add(1), start.wrapping_sub(1)] {
                assert_eq!(message(from, 0), NOT_READ);
            }
        }
        for from in [0, 1, 0x7000_0000, 0x8000_0000, u32::MAX] {
            assert_eq!(message(from, 0), NOT_READ);
        }

        // A size that no memory has, from every section.
        for section in [CODE, DATA, STACK, HEAP] {
            let start = layout.base(section);
            for size in [0x10_0000, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                assert_eq!(message(start, size), STOPPED);
                assert_eq!(message(start + 1, size), STOPPED);
            }
        }
        // Nowhere, and around the end of the address space where no
        // section is.
        assert_eq!(message(0x7000_0000, 1), STOPPED);
        if layout == Layout::UPSTREAM {
            assert_eq!(message(u32::MAX, 1), STOPPED);
            assert_eq!(message(u32::MAX, 2), STOPPED);
            assert_eq!(message(0xffff_fff0, 0x20), STOPPED);
        }
    }

    // The last byte of the address space is the last byte of the heap of
    // this layout. A message ends there, and does not go on at zero,
    // where the code is.
    let layout = Layout::EDGE;
    let base = busy(layout, 12);
    let at = layout.base(DATA) + 0x100;
    let message = |from: u32, size: u32| update_from(&base, at, from, size);
    assert_eq!(message(0xffff_fff0, 16), TAKEN);
    assert_eq!(message(u32::MAX, 1), TAKEN);
    assert_eq!(message(0xffff_fff0, 17), STOPPED);
    assert_eq!(message(u32::MAX, 2), STOPPED);
    assert_eq!(message(0xffff_ff00, 0x200), STOPPED);
    assert_eq!(message(0xffff_e000, 0x2000), TAKEN);
    assert_eq!(message(0xffff_e000, 0x2001), STOPPED);
    assert_eq!(message(0xffff_e000, u32::MAX), STOPPED);

    // The stack of this layout starts where the data ends. The machine
    // takes a buffer in one section, and is asked for one piece of the
    // message at a time: a message over both is taken if a piece ends
    // where the data ends, and not otherwise.
    let border = layout.base(STACK);
    assert_eq!(layout.end(DATA), border);
    let at = layout.base(HEAP);
    let message = |from: u32, size: u32| update_from(&base, at, from, size);
    assert_eq!(message(border - 136, 272), TAKEN);
    assert_eq!(message(border - 272, 300), TAKEN);
    assert_eq!(message(border - 100, 200), STOPPED);
    assert_eq!(message(border - 1, 2), STOPPED);
}

/// A message that is the context itself, or over a part of it: what is
/// hashed is what guest memory holds when the call is made.
#[test]
fn a_message_on_the_context() {
    let base = busy(Layout::UPSTREAM, 13);
    for (shift, size) in [
        (0u32, 400),
        (100, 300),
        (0u32.wrapping_sub(100), 300),
        (399, 5),
    ] {
        let mut arena = base.clone();
        assert_eq!(init(&mut arena, CONTEXT), End::Done);
        let from = CONTEXT.wrapping_add(shift);
        let message = arena.read(from, size).to_vec();

        assert_eq!(update(&mut arena, CONTEXT, from, size as u32), End::Done);
        assert_eq!(finish(&mut arena, CONTEXT, DIGEST), End::Done);
        assert_eq!(digest(&arena, DIGEST), keccak256(&message));
    }
}

/// The digest has to be 32 bytes that the guest can write, in one
/// section.
#[test]
fn a_digest_at_the_edges_of_memory() {
    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        let base = busy(layout, 14);
        let at = layout.base(DATA) + 0x100;
        let digest_at = |to: u32| {
            let mut arena = base.clone();
            arena.write(at, &in_progress());
            finish(&mut arena, at, to)
        };

        for section in [DATA, STACK, HEAP] {
            let (start, end) = (layout.base(section), layout.end(section));
            assert_eq!(digest_at(start), End::Done);
            assert_eq!(digest_at(end.wrapping_sub(32)), End::Done);
            assert_eq!(digest_at(end.wrapping_sub(31)), End::Buffer);
            assert_eq!(digest_at(end.wrapping_sub(1)), End::Buffer);
            assert_eq!(digest_at(start.wrapping_sub(1)), End::Buffer);
        }
        // The code is not written.
        let (start, end) = (layout.base(CODE), layout.end(CODE));
        assert_eq!(digest_at(start + PROGRAM_SIZE as u32), End::Buffer);
        assert_eq!(digest_at(end - 32), End::Buffer);
        assert_eq!(digest_at(0x7000_0000), End::Buffer);
    }

    // The heap of this layout ends with the address space.
    let layout = Layout::EDGE;
    let base = busy(layout, 15);
    let at = layout.base(DATA);
    let digest_at = |to: u32| {
        let mut arena = base.clone();
        arena.write(at, &in_progress());
        finish(&mut arena, at, to)
    };
    assert_eq!(digest_at(0xffff_ffe0), End::Done);
    assert_eq!(digest_at(0xffff_ffe1), End::Buffer);
    assert_eq!(digest_at(u32::MAX), End::Buffer);
}

/// A digest on the context: the digest is that of the message, and the
/// bytes of the context under it are the digest.
#[test]
fn a_digest_on_the_context() {
    let message = b"what was hashed";
    for shift in [0u32, 200, 368, 380, 399, 0u32.wrapping_sub(31)] {
        let mut arena = busy(Layout::UPSTREAM, 16);
        arena.write(MESSAGE, message);
        assert_eq!(init(&mut arena, CONTEXT), End::Done);
        assert_eq!(
            update(&mut arena, CONTEXT, MESSAGE, message.len() as u32),
            End::Done
        );
        let before = arena.clone();

        let to = CONTEXT.wrapping_add(shift);
        assert_eq!(finish(&mut arena, CONTEXT, to), End::Done);
        assert_eq!(digest(&arena, to), keccak256(message));
        // The 32 bytes, and nothing else.
        let mut expected = before;
        expected.write(to, &keccak256(message));
        for section in [DATA, STACK, HEAP] {
            assert!(arena.section(section) == expected.section(section));
        }
    }
}
