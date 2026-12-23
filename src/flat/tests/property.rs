// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Containment as a property: random guests, each run on the machine and
//! on the plain [`Model`], which must leave the same.
//!
//! The guests are made to reach the perimeter: their addresses are around
//! the ends of the sections, their sizes around the limits of the calls.
//! Every run ends with a verdict, without a panic and without a report to
//! the glitch handler, with the secrets of the host intact and the code
//! as it was ([`Guest::run`] checks those), and with the outcome, the
//! registers, the output and every byte of the sections that the model
//! has.
//!
//! The model bounds every access with sums on 64 bits, and counts the
//! accesses it accepts and refuses. A byte that the machine read outside
//! of a section, or at another place of a section, would be a secret or
//! another byte than the model's, in a register, in the output or in
//! memory: the secrets are not the bytes of any section, and the bytes
//! of the input all differ from their neighbours.
//!
//! The same guests can be run on upstream's C harness: see
//! [`random_guests_on_upstream`].

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::string::String;
use std::vec::Vec;

use super::model::Model;
use super::upstream::{Left, OneByte, bytes};
use super::vectors::Run;
use super::*;
use crate::cpu::{Op, decode};
use crate::ecall::keccak_reference::{BLOCK_SIZE, Context};
use crate::ecall::{DEBUG_MAX_SIZE, KECCAK256_CONTEXT_SIZE};

/// SplitMix64: a seed gives the same guests again.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 32) as u32
    }

    /// A number below `bound`.
    fn below(&mut self, bound: u32) -> u32 {
        self.next() % bound
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u32) as usize]
    }

    /// True `percent` times in a hundred.
    fn chance(&mut self, percent: u32) -> bool {
        self.below(100) < percent
    }

    /// A number from `-reach` to `reach`, as an offset.
    fn around(&mut self, reach: u32) -> u32 {
        self.below(2 * reach + 1).wrapping_sub(reach)
    }
}

/// Small sections of odd sizes, far from each other: the code at address
/// zero, the stack over the sign bit, the heap up to the last address.
const FAR: Layout = Layout {
    code: (0x0000_0000, 512),
    data: (0x0001_0000, 37),
    stack: (0x7fff_ff80, 256),
    heap: (0xffff_ff00, 256),
};

/// The registers that the guests use: few, so that an instruction finds
/// what another one left.
const REGS: [usize; 10] = [0, 1, 2, 5, 6, 7, 8, 10, 11, 12];

/// An address: most often near an end of a section.
fn address(rng: &mut Rng, layout: &Layout) -> u32 {
    match rng.below(10) {
        0 => rng.next(),
        1 => rng.pick(&[0, 1, 2, 0x7fff_fffe, 0x8000_0000, 0xffff_fffc, u32::MAX]),
        _ => {
            let index = rng.below(4) as usize;
            let edge = if rng.chance(50) {
                layout.sections()[index].0
            } else {
                layout.end(index)
            };
            let reach = rng.pick(&[2, 6, 70, 300, 4200]);
            edge.wrapping_add(rng.around(reach))
        }
    }
}

/// The size of a buffer: most often small, or near a limit.
fn size(rng: &mut Rng) -> u32 {
    match rng.below(4) {
        0 => rng.below(9),
        1 => rng.pick(&[
            0,
            1,
            2,
            63,
            64,
            65,
            127,
            128,
            129,
            130,
            255,
            256,
            257,
            4095,
            4096,
            4097,
            8192,
            0x7fff_ffff,
            0x8000_0000,
            u32::MAX,
        ]),
        2 => rng.below(300),
        _ => rng.below(5000),
    }
}

/// A program being written: 32-bit and 16-bit instructions.
struct Program(Vec<u8>);

impl Program {
    fn word(&mut self, word: u32) {
        self.0.extend_from_slice(&word.to_le_bytes());
    }

    fn half(&mut self, half: u16) {
        self.0.extend_from_slice(&half.to_le_bytes());
    }

    fn li(&mut self, rd: usize, value: u32) {
        for word in asm::li(rd, value) {
            self.word(word);
        }
    }
}

/// A guest of at most ten steps, each a few instructions that go for one
/// part of the perimeter.
fn guest(rng: &mut Rng, layout: Layout, input: &'static [u8]) -> Guest<'static> {
    let mut program = Program(Vec::new());
    let reg = |rng: &mut Rng| rng.pick(&REGS);

    for _ in 0..1 + rng.below(10) {
        match rng.below(100) {
            // A load or a store.
            0..19 => {
                let (base, other) = (reg(rng), reg(rng));
                program.li(base, address(rng, &layout));
                if rng.chance(50) {
                    program.li(other, rng.next());
                }
                let offset = rng.around(9);
                let funct3 = rng.pick(&[0, 1, 2, 4, 5]);
                program.word(if rng.chance(50) {
                    asm::i_type(offset, base, funct3, other, 0x03)
                } else {
                    asm::store(
                        rng.pick(&[Width::Byte, Width::Half, Width::Word]),
                        other,
                        base,
                        offset as i32,
                    )
                });
            }
            // A hash: a context that the init call writes, most often
            // where there is room for one, and what a guest does with a
            // context. Now and then with another address, where no init
            // call was made.
            19..22 => {
                let context = if rng.chance(70) {
                    let (base, len) = layout.sections()[1 + rng.below(3) as usize];
                    let room = (len as u32).saturating_sub(KECCAK256_CONTEXT_SIZE as u32);
                    base.wrapping_add(rng.pick(&[0, 1, 8, room / 2, room]))
                } else {
                    address(rng, &layout)
                };
                program.li(A0, context);
                program.li(T0, 10);
                program.word(asm::ECALL);
                for _ in 0..rng.below(4) {
                    let at = if rng.chance(90) {
                        context
                    } else {
                        address(rng, &layout)
                    };
                    program.li(A0, at);
                    program.li(A1, address(rng, &layout));
                    if rng.chance(60) {
                        program.li(A2, size(rng));
                        program.li(T0, 11);
                    } else {
                        program.li(T0, 12);
                    }
                    program.word(asm::ECALL);
                }
            }
            // A system call.
            22..46 => {
                let number = match rng.below(20) {
                    0 => rng.next(),
                    1 => rng.pick(&[0, 3, 9, 13, 19, 22, 29, 32, 55, 258]),
                    _ => rng.pick(&[1, 2, 10, 11, 12, 20, 20, 20, 20, 21, 21, 21, 30, 31, 31, 31]),
                };
                program.li(A0, address(rng, &layout));
                program.li(A1, size(rng));
                program.li(T0, number);
                program.word(asm::ECALL);
            }
            // Arithmetic, the multiplications and divisions too.
            46..56 => {
                let funct7 = rng.pick(&[0, 0, 1, 0x20]);
                let funct3 = match funct7 {
                    0x20 => rng.pick(&[0, 5]),
                    _ => rng.below(8),
                };
                program.word(asm::r_type(funct7, reg(rng), reg(rng), funct3, reg(rng)));
            }
            56..64 => {
                let value = if rng.chance(50) {
                    rng.around(40)
                } else {
                    address(rng, &layout)
                };
                program.li(reg(rng), value);
            }
            // A branch or a jump of a few instructions, either way.
            64..72 => {
                let offset = rng.around(8) << 1;
                program.word(asm::branch(
                    rng.pick(&[0, 1, 4, 5, 6, 7]),
                    reg(rng),
                    reg(rng),
                    offset,
                ));
            }
            72..75 => program.word(asm::jal(rng.pick(&[0, 1]), rng.around(8) << 1)),
            // A jump to anywhere.
            75..79 => {
                let base = reg(rng);
                program.li(base, address(rng, &layout));
                program.word(asm::i_type(rng.around(3), base, 0, rng.pick(&[0, 1]), 0x67));
            }
            // An instruction stored in a writeable section, most often
            // at its very end, and a jump to it.
            79..86 => {
                let index = 1 + rng.below(3) as usize;
                let at = match rng.below(6) {
                    0 => layout.sections()[index].0,
                    1 => address(rng, &layout) & !1,
                    _ => layout
                        .end(index)
                        .wrapping_sub(rng.pick(&[2, 2, 4, 4, 6, 8, 12])),
                };
                let stored = match rng.below(5) {
                    0 => asm::ECALL,
                    1 => asm::addi(A0, 0, 5),
                    2 => u32::from(asm::C_LI_A0_21),
                    3 => u32::from(asm::C_LI_A0_21) << 16 | u32::from(asm::C_LI_A0_21),
                    _ => rng.next(),
                };
                program.li(T1, at);
                program.li(A2, stored);
                program.word(asm::store(rng.pick(&[Width::Half, Width::Word]), A2, T1, 0));
                program.word(asm::i_type(0, T1, 0, 0, 0x67));
            }
            // Any 16-bit instruction, and any 32-bit one.
            86..92 => {
                let half = rng.next() as u16;
                program.half(if half & 3 == 3 { half ^ 1 } else { half });
                if rng.chance(70) {
                    // `c.nop`, which keeps the next instructions on a
                    // multiple of 4.
                    program.half(0x0001);
                }
            }
            92..95 => program.word(rng.next() | 3),
            // A breakpoint, of either length.
            95..97 => {
                if rng.chance(50) {
                    program.word(asm::EBREAK);
                } else {
                    program.half(asm::C_EBREAK);
                    program.half(0x0001);
                }
            }
            // An exit.
            _ => {
                program.li(A0, rng.pick(&[0, 1, 142, u32::MAX]));
                program.li(T0, 2);
                program.word(asm::ECALL);
            }
        }
    }

    let mut code = program.0;
    code.truncate(layout.code.1);
    Guest {
        layout,
        code,
        planted: Vec::new(),
        entry: None,
        input: &input[..rng.pick(&[0, 0, 1, 4, 16, 64, 300, input.len()])],
        capacity: rng.pick(&[0, 1, 4, 64, 256, 300, 5000]),
        fuel: match rng.below(8) {
            0 => rng.below(4),
            1 => 1000,
            _ => 20 + rng.below(100),
        },
    }
}

/// What the host has for the guests: bytes that are all different from
/// their neighbours.
fn input() -> &'static [u8] {
    static INPUT: [u8; 5000] = {
        let mut bytes = [0; 5000];
        let mut at = 0;
        while at < bytes.len() {
            bytes[at] = (at * 7 + at / 256 + 1) as u8;
            at += 1;
        }
        bytes
    };
    &INPUT
}

/// A count of the runs that ended each way.
#[derive(Debug, Default)]
struct Ends {
    exit: usize,
    fuel: usize,
    fetch: usize,
    load: usize,
    store: usize,
    illegal: usize,
    breakpoint: usize,
    syscall: usize,
    buffer: usize,
}

impl Ends {
    fn count(&mut self, outcome: Outcome) {
        *match outcome {
            Outcome::Exit(_) => &mut self.exit,
            Outcome::Running => &mut self.fuel,
            Outcome::Trap(Trap::Fetch, _) => &mut self.fetch,
            Outcome::Trap(Trap::Load, _) => &mut self.load,
            Outcome::Trap(Trap::Store, _) => &mut self.store,
            Outcome::Trap(Trap::IllegalInstruction, _) => &mut self.illegal,
            Outcome::Trap(Trap::Breakpoint, _) => &mut self.breakpoint,
            Outcome::Trap(Trap::Syscall, _) => &mut self.syscall,
            Outcome::Trap(Trap::Buffer, _) => &mut self.buffer,
            outcome => panic!("{outcome:?}"),
        } += 1;
    }

    fn least(&self) -> usize {
        [
            self.exit,
            self.fuel,
            self.fetch,
            self.load,
            self.store,
            self.illegal,
            self.breakpoint,
            self.syscall,
            self.buffer,
        ]
        .into_iter()
        .min()
        .unwrap()
    }
}

/// The program of a guest, for the message of a failure.
fn listing(guest: &Guest) -> String {
    let words: Vec<String> = guest
        .code
        .chunks(4)
        .map(|word| {
            let mut bytes = [0; 4];
            bytes[..word.len()].copy_from_slice(word);
            std::format!("{:08x}", u32::from_le_bytes(bytes))
        })
        .collect();
    std::format!(
        "{:?}, {} bytes of input, {} of output, fuel {}: {}",
        guest.layout,
        guest.input.len(),
        guest.capacity,
        guest.fuel,
        words.join(" ")
    )
}

/// Random guests on the machine and on the model: 60 000 runs, or as
/// many as `FLAT_RANDOM_GUESTS` says.
#[test]
fn random_guests_are_contained() {
    let runs: usize = match std::env::var("FLAT_RANDOM_GUESTS") {
        Ok(runs) => runs.parse().unwrap(),
        Err(_) => 60_000,
    };
    let mut rng = Rng(0x5eed_0001);
    let mut ends = Ends::default();
    let (mut accepted, mut refused, mut sent) = (0, 0, 0);

    for run in 0..runs {
        let layout = if run % 3 == 2 { FAR } else { Layout::UPSTREAM };
        let guest = guest(&mut rng, layout, input());

        let ran = guest.run();

        let mut model = Model::new(guest.arena(), guest.input, guest.capacity);
        let mut cpu = guest.cpu();
        let outcome = model.run(&mut cpu, guest.fuel);
        assert!(model.arena.secrets_intact());

        let listing = listing(&guest);
        assert_eq!(ran.outcome, outcome, "run {run}: {listing}");
        assert_eq!(ran.cpu, cpu, "run {run}: {listing}");
        assert_eq!(ran.output, model.output, "run {run}: {listing}");
        // The sections, byte for byte, and the secrets around them.
        assert!(ran.arena == model.arena, "run {run}: {listing}");

        ends.count(outcome);
        accepted += model.accepted;
        refused += model.refused;
        sent += model.output.len();

        // One instruction at a time: the same again.
        if run % 8 == 0 {
            let stepped = in_steps::<Upstream>(&guest, |_| true).unwrap();
            assert_eq!(stepped.outcome, outcome, "run {run}: {listing}");
            assert_eq!(stepped.cpu, cpu, "run {run}: {listing}");
            assert_eq!(stepped.output, model.output, "run {run}: {listing}");
            assert!(stepped.arena == model.arena, "run {run}: {listing}");
        }
    }

    // The guests reached every way out, and the perimeter both ways,
    // many times each.
    std::println!("{ends:?}, {accepted} accesses accepted, {refused} refused, {sent} bytes sent");
    assert!(ends.least() >= runs / 100, "{ends:?}");
    assert!(accepted >= 5 * runs, "{accepted} accesses accepted");
    assert!(refused >= runs / 2, "{refused} accesses refused");
    assert!(sent >= runs, "{sent} bytes sent");
}

/// The instruction that a machine is about to execute.
struct Next<'n> {
    cpu: &'n Cpu,
    layout: Layout,
    /// What the fetch will give, if it gives anything.
    inst: Option<u32>,
    /// The section has 4 bytes at the program counter.
    whole: bool,
    /// The 400 bytes at the address in `a0`, if the guest can read them:
    /// what a Keccak-256 call takes for its context.
    context: Option<[u8; KECCAK256_CONTEXT_SIZE]>,
}

/// Runs a guest one instruction at a time, with the calls of `T`. Before
/// each instruction `go_on` is shown it: if it answers `false`, the run
/// is given up, and there is no result.
fn in_steps<T: Table>(guest: &Guest, mut go_on: impl FnMut(&Next) -> bool) -> Option<Ran> {
    panic_on_glitch();
    let mut arena = guest.arena();
    let mut output = vec![UNSENT; guest.capacity];
    let table = T::table();
    let mut cpu = guest.cpu();

    let (outcome, sent) = {
        let mut machine = Flat::new(arena.lend(), guest.input, &mut output, &table);
        let mut outcome = Outcome::Running;
        for _ in 0..guest.fuel {
            let mut word = [0; 4];
            let whole = machine.memory.read(cpu.pc, &mut word) == GsBool::TRUE;
            let half = machine.memory.read(cpu.pc, &mut word[..2]) == GsBool::TRUE;
            let inst = match (whole, half) {
                (true, _) => Some(u32::from_le_bytes(word)),
                (false, true) if word[0] & 3 != 3 => {
                    Some(u32::from(word[0]) | u32::from(word[1]) << 8)
                }
                _ => None,
            };
            let mut context = [0; KECCAK256_CONTEXT_SIZE];
            let readable = machine.memory.read(cpu.regs[A0], &mut context) == GsBool::TRUE;
            let next = Next {
                cpu: &cpu,
                layout: guest.layout,
                inst,
                whole,
                context: readable.then_some(context),
            };
            if !go_on(&next) {
                return None;
            }

            let mut flow = FlowSig::new();
            let verdict = machine.run(&mut cpu, 1, &mut flow);
            outcome = judge(&verdict, &flow);
            if outcome != Outcome::Running {
                break;
            }
        }
        (outcome, machine.output().len())
    };
    assert!(arena.secrets_intact());
    output.truncate(sent);
    Some(Ran {
        outcome,
        cpu,
        output,
        arena,
    })
}

/// The instructions where the machine does not do what upstream's
/// harness does: the cases of `upstream::DIFFERENT`, and the one of the
/// interpreter.
const DIFFERENCES: [&str; 7] = [
    "a 16-bit instruction in the last bytes of a section",
    "c.ebreak",
    "c.jr or c.jalr to an odd address",
    "an update or a final of a hash on a context that this port refuses",
    "a reverse over two sections that touch",
    "a message of a hash that upstream's harness takes in one piece",
    "a debug call that the debug feature checks",
];

/// Does a Keccak-256 update with these arguments, on a context that both
/// take, leave here what it leaves on upstream's harness? It does not in
/// two cases, where the harness has the message as one buffer and the
/// port reads it a block at a time.
fn update_differs(layout: &Layout, context: &Context, from: u32, size: u32) -> bool {
    if size == 0 {
        return false;
    }
    // What completes the block that waits.
    let first = (BLOCK_SIZE - context.rest()) as u32 % BLOCK_SIZE as u32;
    if layout.find(from, u64::from(size), false).is_some() {
        // Upstream's library absorbs a whole block where the harness has
        // it, if that is at a multiple of 8: the sections of the harness
        // are, and so are their addresses. The context then keeps other
        // bytes after those that wait.
        return size - first.min(size) >= BLOCK_SIZE as u32
            && from.wrapping_add(first).is_multiple_of(8);
    }
    // No section has the message, and the harness refuses it. Here it is
    // hashed if every piece is in a section: over sections that touch.
    if u64::from(from) + u64::from(size) > 1 << 32 {
        return false;
    }
    let mut rest = context.rest() as u32;
    let (mut from, mut left) = (from, size);
    while left != 0 {
        let count = left.min(BLOCK_SIZE as u32 - rest);
        if layout.find(from, u64::from(count), false).is_none() {
            return false;
        }
        from = from.wrapping_add(count);
        left -= count;
        rest = (rest + count) % BLOCK_SIZE as u32;
    }
    true
}

/// Is this instruction an update or a final of a hash on a context that
/// the calls take?
fn hashes(next: &Next) -> bool {
    let number = next.cpu.regs[T0];
    next.inst == Some(asm::ECALL)
        && (number == ecall::number::KECCAK256_UPDATE || number == ecall::number::KECCAK256_FINAL)
        && next
            .context
            .is_some_and(|bytes| Context::from_bytes(&bytes).is_some())
}

/// Is this instruction one of [`DIFFERENCES`]? Which one?
fn differs_from_upstream(next: &Next) -> Option<usize> {
    let inst = next.inst?;
    let cpu = next.cpu;
    match decode(inst) {
        // Upstream fetches 4 bytes: a section with fewer left has no
        // instruction for it.
        _ if !next.whole => Some(0),
        Some(Op::CEbreak) => Some(1),
        Some(Op::CJr | Op::CJalr) if cpu.regs[(inst >> 7 & 31) as usize] & 1 == 1 => Some(2),
        Some(Op::Ecall) => {
            let (number, addr, size) = (cpu.regs[T0], cpu.regs[A0], cpu.regs[A1]);
            // A reverse that is not refused for its size, from one
            // writeable section into the next one, which touches it:
            // here it is decided 64 bytes at a time.
            let section = |addr| next.layout.find(addr, 1, true).map(|found| found.0);
            let pieces = number == ecall::number::REVERSE
                && (1..=4096).contains(&size)
                && addr.checked_add(size - 1).is_some_and(|last| {
                    section(addr).is_some()
                        && section(last).is_some()
                        && section(addr) != section(last)
                });
            // A context that the guest cannot read stops it here as it
            // does there, before the bytes are looked at.
            let hash = matches!(
                number,
                ecall::number::KECCAK256_UPDATE | ecall::number::KECCAK256_FINAL
            );
            let context = match next.context {
                Some(bytes) if hash => Some(Context::from_bytes(&bytes)),
                _ => None,
            };
            // With the feature, the debug call reads its text; upstream's
            // harness is built without its `HAS_DEBUG`.
            let checked = cfg!(feature = "debug")
                && number == ecall::number::DEBUG
                && (size > DEBUG_MAX_SIZE
                    || next.layout.find(addr, u64::from(size), false).is_none());
            match context {
                // Upstream's code is not given such a context.
                Some(None) => Some(3),
                Some(Some(context))
                    if number == ecall::number::KECCAK256_UPDATE
                        && update_differs(&next.layout, &context, size, cpu.regs[A2]) =>
                {
                    Some(5)
                }
                _ if pieces => Some(4),
                _ if checked => Some(6),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Random guests on the machine and on upstream's C harness, which must
/// leave the same: result, cause, code, output, registers, program
/// counter and memory. The guests that reach an instruction where the two
/// differ by design are counted, and left out.
///
/// ```text
/// tools/flat-vectors/generate.sh <ph-vanadium checkout> <directory>
/// FLAT_VECTORS=<directory> cargo test --release --lib random_guests_on_upstream -- --ignored --nocapture
/// ```
///
/// `FLAT_VECTORS_COUNT` is the number of guests in each of the two
/// layouts, 100 000 if it is not set.
#[test]
#[ignore = "needs the drivers built from upstream's harness: see tools/flat-vectors"]
fn random_guests_on_upstream() {
    let directory = std::env::var_os("FLAT_VECTORS").expect("FLAT_VECTORS is a directory");
    let count: usize = match std::env::var("FLAT_VECTORS_COUNT") {
        Ok(count) => count.parse().unwrap(),
        Err(_) => 100_000,
    };

    for (driver, layout, seed) in [
        ("flat-vectors", Layout::UPSTREAM, 0x5eed_0002),
        ("flat-vectors-edge", Layout::EDGE, 0x5eed_0003),
    ] {
        let mut child = Command::new(std::path::Path::new(&directory).join(driver))
            .arg("run")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("starting the driver");
        let mut to_driver = child.stdin.take().unwrap();
        let mut from_driver = BufReader::new(child.stdout.take().unwrap());

        let mut rng = Rng(seed);
        let mut ends = Ends::default();
        let mut same = 0;
        let mut hashed = 0;
        let mut left_out = [0usize; DIFFERENCES.len()];
        for run in 0..count {
            let guest = guest(&mut rng, layout, input());
            let mut difference = None;
            let mut calls = 0;
            let ran = in_steps::<OneByte>(&guest, |next| {
                difference = differs_from_upstream(next);
                calls += usize::from(hashes(next));
                difference.is_none()
            });
            let Some(ran) = ran else {
                left_out[difference.unwrap()] += 1;
                continue;
            };
            hashed += calls;

            // The case, as `driver run` reads it.
            let mut line = std::format!("{:x} {:x} ", guest.fuel, guest.capacity);
            if guest.input.is_empty() {
                line.push('-');
            }
            for byte in guest.input {
                line.push_str(&std::format!("{byte:02x}"));
            }
            let mut code = guest.code.clone();
            code.resize(code.len().next_multiple_of(4), 0);
            for word in code.chunks(4) {
                let word = u32::from_le_bytes(word.try_into().unwrap());
                line.push_str(&std::format!(" {word:x}"));
            }
            line.push('\n');
            to_driver.write_all(line.as_bytes()).unwrap();
            to_driver.flush().unwrap();

            // What upstream left, as `driver run` writes it.
            let mut answer = String::new();
            from_driver.read_line(&mut answer).unwrap();
            let fields: Vec<&str> = answer.split_whitespace().collect();
            assert_eq!(fields.len(), 41, "{answer:?}");
            let number = |field: &str| u32::from_str_radix(field, 16).unwrap();
            let upstream = Left {
                reported: (
                    [Run::Exit, Run::Trap, Run::Fuel][number(fields[0]) as usize],
                    number(fields[1]),
                    number(fields[2]),
                ),
                pc: number(fields[3]),
                regs: core::array::from_fn(|index| number(fields[4 + index])),
                output: bytes(fields[40].trim_start_matches('-')),
                memory: [36, 37, 38].map(|field| number(fields[field])),
            };

            assert_eq!(
                Left::of(&ran),
                upstream,
                "{driver}, run {run}: {}",
                listing(&guest)
            );
            ends.count(ran.outcome);
            same += 1;
        }

        drop(to_driver);
        assert!(child.wait().unwrap().success());
        std::println!("{driver}: {same} guests the same, {ends:?}");
        std::println!("{driver}: {hashed} updates and finals of a hash on a context that is taken");
        for (difference, count) in DIFFERENCES.iter().zip(left_out) {
            std::println!("{driver}: {count} left out for {difference}");
        }
        assert!(same >= count * 4 / 5);
        assert!(hashed >= count / 100, "{hashed} updates and finals");
    }
}
