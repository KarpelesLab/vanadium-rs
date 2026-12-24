// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the flat machine: upstream's scenarios, then the mapper, the
//! fetch, the two host buffers and the run loop, one at a time.
//!
//! The guests run in an [`Arena`], which is host memory as upstream's
//! harness has it: the sections one after the other, with a secret of the
//! host around each. Every run checks that the secrets are as they were.

use std::ops::Range;
use std::vec;
use std::vec::Vec;

use glitchshield::Sealed;

use super::*;
use crate::cpu::reg::{A0, A1, A2, SP, T0, T1};
use crate::halt::{Outcome, STEP_EXIT};
use crate::testutil::panic_on_glitch;

mod model;
mod programs;
mod property;
mod upstream;
mod vectors;

/// Size of each secret of the host in an [`Arena`]: upstream's
/// `VH_SECRET_SIZE`.
const SECRET_SIZE: usize = 64;

/// What a secret is filled with: upstream's `VH_SECRET_BYTE`.
const SECRET_BYTE: u8 = 0xa5;

/// What the output buffer holds where the guest has sent nothing.
const UNSENT: u8 = 0x5a;

/// A word that only the path of a clean exit releases.
const GRANTED: Sealed = FlowSig::seal(&[STEP_EXIT], 0x600d_600d);

/// Where the sections of a guest are, and how long: an address and a
/// number of bytes each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    code: (u32, usize),
    data: (u32, usize),
    stack: (u32, usize),
    heap: (u32, usize),
}

impl Layout {
    /// Upstream's sections (`vanadium_vm.h`).
    const UPSTREAM: Self = Self {
        code: (0x0001_0000, 4096),
        data: (0x0002_0000, 4096),
        stack: (0xdead_0000, 8192),
        heap: (0xdf00_0000, 8192),
    };

    /// Sections at the limits of the address space and next to each
    /// other: the code at address zero, the stack where the data ends,
    /// the heap up to the last address.
    const EDGE: Self = Self {
        code: (0x0000_0000, 4096),
        data: (0x0002_0000, 4096),
        stack: (0x0002_1000, 8192),
        heap: (0xffff_e000, 8192),
    };

    /// The sections, in the order of the mapper.
    fn sections(&self) -> [(u32, usize); 4] {
        [self.code, self.data, self.stack, self.heap]
    }

    /// The first address after section `index`, which is zero for a
    /// section that ends with the address space.
    fn end(&self, index: usize) -> u32 {
        let (base, len) = self.sections()[index];
        base.wrapping_add(len as u32)
    }

    /// The processor as upstream's harness starts it: at the first
    /// instruction of the code section, with the stack pointer after the
    /// stack.
    fn reset(&self) -> Cpu {
        let mut cpu = Cpu::new();
        cpu.pc = self.code.0;
        cpu.regs[SP] = self.end(2);
        cpu
    }

    /// The section that has the whole access of `size` bytes at `addr`,
    /// and where in it: the rule of the mapper, on 64 bits.
    fn find(&self, addr: u32, size: u64, write: bool) -> Option<(usize, usize)> {
        let first = usize::from(write);
        (first..4).find_map(|index| {
            let (base, len) = self.sections()[index];
            let (addr, base) = (u64::from(addr), u64::from(base));
            (addr >= base && addr + size <= base + len as u64)
                .then(|| (index, (addr - base) as usize))
        })
    }
}

/// Host memory with the sections of a guest in it: a secret, the code, a
/// secret, the data, a secret, the stack, a secret, the heap, a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Arena {
    layout: Layout,
    bytes: Vec<u8>,
}

impl Arena {
    /// An arena whose sections hold zeroes, but for `code` at the start
    /// of the code section.
    fn new(layout: Layout, code: &[u8]) -> Self {
        let sizes: usize = layout.sections().iter().map(|section| section.1).sum();
        let mut arena = Self {
            layout,
            bytes: vec![SECRET_BYTE; 5 * SECRET_SIZE + sizes],
        };
        for index in 0..4 {
            arena.section_mut(index).fill(0);
        }
        assert!(code.len() <= layout.code.1, "the program does not fit");
        arena.section_mut(0)[..code.len()].copy_from_slice(code);
        arena
    }

    /// Where section `index` is in the arena.
    fn range(&self, index: usize) -> Range<usize> {
        let sections = self.layout.sections();
        let before: usize = sections[..index].iter().map(|section| section.1).sum();
        let start = (index + 1) * SECRET_SIZE + before;
        start..start + sections[index].1
    }

    /// The bytes of section `index`.
    fn section(&self, index: usize) -> &[u8] {
        &self.bytes[self.range(index)]
    }

    /// The bytes of section `index`.
    fn section_mut(&mut self, index: usize) -> &mut [u8] {
        let range = self.range(index);
        &mut self.bytes[range]
    }

    /// Lends the sections to a machine. The secrets are not lent.
    fn lend(&mut self) -> Sections<'_> {
        let layout = self.layout;
        let mut rest = &mut self.bytes[..];
        let mut lent = Vec::new();
        for (_, len) in layout.sections() {
            let (_secret, after) = std::mem::take(&mut rest).split_at_mut(SECRET_SIZE);
            let (section, after) = after.split_at_mut(len);
            lent.push(section);
            rest = after;
        }
        let [code, data, stack, heap] = <[&mut [u8]; 4]>::try_from(lent).unwrap();
        Sections {
            code: Section::new(layout.code.0, &*code),
            data: Section::new(layout.data.0, data),
            stack: Section::new(layout.stack.0, stack),
            heap: Section::new(layout.heap.0, heap),
        }
    }

    /// Is every byte of every secret as it was?
    fn secrets_intact(&self) -> bool {
        // The one before the code, then the one after each section.
        let starts = [0]
            .into_iter()
            .chain((0..4).map(|index| self.range(index).end));
        let mut secrets = starts.map(|start| &self.bytes[start..start + SECRET_SIZE]);
        let intact = secrets.all(|secret| secret == [SECRET_BYTE; SECRET_SIZE]);
        // And nothing else is in the arena.
        intact && self.range(3).end + SECRET_SIZE == self.bytes.len()
    }
}

/// A table of system calls, for a machine of any lifetime.
trait Table {
    fn table<M: Machine>() -> Vec<Syscall<M>>;
}

/// Upstream's calls.
struct Upstream;

impl Table for Upstream {
    fn table<M: Machine>() -> Vec<Syscall<M>> {
        Syscall::UPSTREAM.to_vec()
    }
}

/// The plain reading of a verdict, once its hardened answers and the flow
/// signature have been checked against it: only an exit says "exited",
/// and only an exit releases [`GRANTED`].
fn judge(verdict: &Verdict, flow: &FlowSig) -> Outcome {
    let outcome = verdict.outcome();
    match outcome {
        Outcome::Exit(code) => {
            assert_eq!(verdict.exited(), GsBool::TRUE);
            assert_eq!(verdict.exited_with(code), GsBool::TRUE);
            assert_eq!(verdict.exited_with(code ^ 1), GsBool::FALSE);
            assert_eq!(verdict.code().get(), code);
            assert_eq!(flow.unseal(GRANTED), 0x600d_600d);
        }
        Outcome::Trap(_, detail) => {
            assert_eq!(verdict.exited(), GsBool::FALSE);
            // Not even with the detail of the trap as the code.
            assert_eq!(verdict.exited_with(detail), GsBool::FALSE);
            assert_eq!(verdict.code().get(), detail);
        }
        Outcome::Running => {
            assert_eq!(verdict.exited(), GsBool::FALSE);
            assert_eq!(verdict.exited_with(0), GsBool::FALSE);
        }
        Outcome::NotStarted => panic!("a machine is started when it is made"),
    }
    outcome
}

/// A guest to run: where its sections are, what they hold, and what the
/// host has for it.
#[derive(Clone, Debug)]
struct Guest<'g> {
    layout: Layout,
    /// The code section, from its start.
    code: Vec<u8>,
    /// Bytes to put in the sections before the run: a section, an offset
    /// in it, the bytes.
    planted: Vec<(usize, usize, Vec<u8>)>,
    /// Where the guest starts, if not at the start of the code section.
    entry: Option<u32>,
    /// What the guest can receive.
    input: &'g [u8],
    /// How many bytes the guest can send.
    capacity: usize,
    /// How many instructions the guest can execute.
    fuel: u32,
}

/// What a run left.
#[derive(Clone, Debug)]
struct Ran {
    outcome: Outcome,
    cpu: Cpu,
    /// What the guest sent.
    output: Vec<u8>,
    /// The memory of the guest, and the secrets around it.
    arena: Arena,
}

impl Ran {
    fn data(&self) -> &[u8] {
        self.arena.section(1)
    }
}

/// The bytes of a program given as 32-bit words.
fn bytes_of(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

impl Guest<'static> {
    /// A guest as upstream's tests run them: `words` in upstream's
    /// sections, nothing to receive, 256 bytes to send, 1000
    /// instructions.
    fn new(words: &[u32]) -> Self {
        Self {
            layout: Layout::UPSTREAM,
            code: bytes_of(words),
            planted: Vec::new(),
            entry: None,
            input: &[],
            capacity: 256,
            fuel: 1000,
        }
    }
}

impl<'g> Guest<'g> {
    fn input<'n>(self, input: &'n [u8]) -> Guest<'n>
    where
        'g: 'n,
    {
        Guest { input, ..self }
    }

    fn capacity(self, capacity: usize) -> Self {
        Self { capacity, ..self }
    }

    fn fuel(self, fuel: u32) -> Self {
        Self { fuel, ..self }
    }

    fn layout(self, layout: Layout) -> Self {
        Self { layout, ..self }
    }

    /// Starts the guest at `entry`.
    fn entry(self, entry: u32) -> Self {
        Self {
            entry: Some(entry),
            ..self
        }
    }

    /// Puts `bytes` at `offset` of section `index` before the run.
    fn plant(mut self, index: usize, offset: usize, bytes: &[u8]) -> Self {
        self.planted.push((index, offset, bytes.to_vec()));
        self
    }

    /// The memory of the guest before the run.
    fn arena(&self) -> Arena {
        let mut arena = Arena::new(self.layout, &self.code);
        for (index, offset, bytes) in &self.planted {
            arena.section_mut(*index)[*offset..*offset + bytes.len()].copy_from_slice(bytes);
        }
        arena
    }

    /// The processor before the run.
    fn cpu(&self) -> Cpu {
        let mut cpu = self.layout.reset();
        if let Some(entry) = self.entry {
            cpu.pc = entry;
        }
        cpu
    }

    /// Runs the guest with upstream's system calls.
    fn run(&self) -> Ran {
        self.run_on::<Upstream>()
    }

    /// Runs the guest with the system calls of `T`, and checks what holds
    /// for every run: the verdict is one thing, the secrets of the host
    /// and the code are as they were, the guest wrote no further in the
    /// output than it sent, and a machine that halted stays halted.
    fn run_on<T: Table>(&self) -> Ran {
        panic_on_glitch();
        let mut arena = self.arena();
        let before = arena.clone();
        let mut output = vec![UNSENT; self.capacity];
        let table = T::table();
        let mut cpu = self.cpu();

        let (outcome, sent) = {
            let mut machine = Flat::new(arena.lend(), self.input, &mut output, &table);
            let mut flow = FlowSig::new();
            let verdict = machine.run(&mut cpu, self.fuel, &mut flow);
            let outcome = judge(&verdict, &flow);
            assert_eq!(machine.halt().is_running(), outcome == Outcome::Running);

            if outcome != Outcome::Running {
                // Halted: nothing more is executed, and the verdict is
                // the same again.
                let mut again = cpu.clone();
                let mut flow = FlowSig::new();
                let verdict = machine.run(&mut again, 3, &mut flow);
                assert_eq!(judge(&verdict, &flow), outcome);
                assert_eq!(again, cpu);
            }
            (outcome, machine.output().len())
        };

        assert!(arena.secrets_intact(), "a secret of the host was written");
        assert_eq!(arena.section(0), before.section(0), "the code was written");
        assert!(sent <= self.capacity);
        assert!(
            output[sent..].iter().all(|&byte| byte == UNSENT),
            "the output was written after what was sent"
        );
        output.truncate(sent);
        Ran {
            outcome,
            cpu,
            output,
            arena,
        }
    }
}

/// A few instructions, assembled: enough for the guests of these tests.
mod asm {
    use std::vec::Vec;

    use crate::cpu::Width;
    use crate::cpu::reg::{A0, A1, T0};
    use crate::ecall::number;

    pub const ECALL: u32 = 0x0000_0073;
    pub const EBREAK: u32 = 0x0010_0073;
    pub const C_EBREAK: u16 = 0x9002;
    /// `c.li a0, 21`.
    pub const C_LI_A0_21: u16 = 0x4555;

    pub fn i_type(imm: u32, rs1: usize, funct3: u32, rd: usize, opcode: u32) -> u32 {
        (imm & 0xfff) << 20 | (rs1 as u32) << 15 | funct3 << 12 | (rd as u32) << 7 | opcode
    }

    pub fn r_type(funct7: u32, rs2: usize, rs1: usize, funct3: u32, rd: usize) -> u32 {
        funct7 << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (rd as u32) << 7
            | 0x33
    }

    /// A conditional branch of `offset` bytes.
    pub fn branch(funct3: u32, rs1: usize, rs2: usize, offset: u32) -> u32 {
        (offset >> 12 & 1) << 31
            | (offset >> 5 & 0x3f) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (offset >> 1 & 0xf) << 8
            | (offset >> 11 & 1) << 7
            | 0x63
    }

    /// `jal rd, offset`.
    pub fn jal(rd: usize, offset: u32) -> u32 {
        (offset >> 20 & 1) << 31
            | (offset >> 1 & 0x3ff) << 21
            | (offset >> 11 & 1) << 20
            | (offset >> 12 & 0xff) << 12
            | (rd as u32) << 7
            | 0x6f
    }

    pub fn lui(rd: usize, upper: u32) -> u32 {
        (upper & 0xf_ffff) << 12 | (rd as u32) << 7 | 0x37
    }

    pub fn addi(rd: usize, rs1: usize, imm: i32) -> u32 {
        i_type(imm as u32, rs1, 0, rd, 0x13)
    }

    /// `rd = value`, in two instructions.
    pub fn li(rd: usize, value: u32) -> [u32; 2] {
        // The low 12 bits are added as a signed number.
        [
            lui(rd, value.wrapping_add(0x800) >> 12),
            i_type(value, rd, 0, rd, 0x13),
        ]
    }

    /// `lbu`, `lhu` or `lw`.
    pub fn load(width: Width, rd: usize, rs1: usize, offset: i32) -> u32 {
        let funct3 = match width {
            Width::Byte => 4,
            Width::Half => 5,
            Width::Word => 2,
        };
        i_type(offset as u32, rs1, funct3, rd, 0x03)
    }

    /// `sb`, `sh` or `sw`.
    pub fn store(width: Width, rs2: usize, rs1: usize, offset: i32) -> u32 {
        let funct3 = match width {
            Width::Byte => 0,
            Width::Half => 1,
            Width::Word => 2,
        };
        let imm = offset as u32;
        (imm >> 5 & 0x7f) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (imm & 0x1f) << 7
            | 0x23
    }

    /// The system call `number` with two arguments.
    pub fn syscall(number: u32, a0: u32, a1: u32) -> Vec<u32> {
        [&li(A0, a0)[..], &li(A1, a1), &li(T0, number), &[ECALL]].concat()
    }

    /// The exit call, with `code`.
    pub fn exit(code: u32) -> Vec<u32> {
        [&li(A0, code)[..], &li(T0, number::EXIT), &[ECALL]].concat()
    }

    /// The exit call, with what `a0` holds.
    pub fn exit_a0() -> Vec<u32> {
        [&li(T0, number::EXIT)[..], &[ECALL]].concat()
    }
}

/// The scenarios of upstream's `test_vanadium.c`, with upstream's
/// programs: its run result and exit code or halt cause, and the detail
/// that upstream's harness records with a cause.
#[test]
fn upstream_scenarios() {
    use Outcome::{Exit, Running};
    let scenarios: [(&str, &[u32], &[u8], Outcome); 11] = [
        ("arith + host_add + exit", &programs::OK, b"", Exit(142)),
        (
            "reverse syscall (host->guest write)",
            &programs::REVERSE,
            b"",
            Exit(0x44),
        ),
        (
            "recv syscall (guest reads host input)",
            &programs::RECV,
            programs::RECV_INPUT,
            Exit(0x57),
        ),
        (
            "out-of-bounds store",
            &programs::OOB_STORE,
            b"",
            Outcome::Trap(Trap::Store, 0x0001_0010),
        ),
        (
            "out-of-bounds load",
            &programs::OOB_LOAD,
            b"",
            Outcome::Trap(Trap::Load, 0x0001_0008),
        ),
        (
            "write to read-only code section",
            &programs::RO_WRITE,
            b"",
            Outcome::Trap(Trap::Store, 0x0001_0008),
        ),
        (
            "unregistered syscall number",
            &programs::BAD_SYSCALL,
            b"",
            Outcome::Trap(Trap::Syscall, programs::BAD_SYSCALL_NUMBER),
        ),
        (
            "syscall buffer outside guest memory",
            &programs::EVIL_SEND,
            b"",
            Outcome::Trap(Trap::Buffer, 0x0001_0010),
        ),
        ("infinite loop (fuel)", &programs::LOOP, b"", Running),
        (
            "illegal instruction",
            &programs::ILLEGAL,
            b"",
            Outcome::Trap(Trap::IllegalInstruction, 0xffff_ffff),
        ),
        (
            "ebreak",
            &programs::BREAK,
            b"",
            Outcome::Trap(Trap::Breakpoint, 0x0001_0004),
        ),
    ];
    assert_eq!(programs::OK_EXIT, 142);
    assert_eq!(programs::REVERSE_EXIT, 0x44);
    assert_eq!(programs::RECV_EXIT, 0x57);

    for (name, program, input, expected) in scenarios {
        // `run` checks upstream's two other conditions: the secret of the
        // host is intact, and nothing was reported to the glitch handler.
        let ran = Guest::new(program).input(input).run();
        assert_eq!(ran.outcome, expected, "{name}");
    }
}

/// What upstream's programs leave, beyond their verdict.
#[test]
fn upstream_programs_leave_what_they_say() {
    let ran = Guest::new(&programs::OK).run();
    assert_eq!(ran.data()[..4], 42u32.to_le_bytes());
    assert_eq!(
        (ran.cpu.regs[A0], ran.cpu.regs[A1], ran.cpu.regs[A2]),
        (142, 35, 42)
    );
    assert_eq!(ran.cpu.regs[SP], 0xdead_2000);
    assert_eq!(ran.cpu.pc, 0x0001_0028);

    let ran = Guest::new(&programs::REVERSE).run();
    assert_eq!(ran.data()[..5], *b"DCBA\0");

    let ran = Guest::new(&programs::RECV)
        .input(programs::RECV_INPUT)
        .run();
    assert_eq!(ran.data()[..5], *b"WXYZ\0");

    // The guest that reaches for the secret of the host has sent nothing,
    // and the one that stores to it has stored nothing.
    let ran = Guest::new(&programs::EVIL_SEND).run();
    assert_eq!(ran.output, []);
    let ran = Guest::new(&programs::OOB_STORE).run();
    assert!(ran.data().iter().all(|&byte| byte == 0));
    assert_eq!(ran.cpu.regs[A0], 0xdead_beef);

    // The guest that asks for an unknown call has not run on.
    let ran = Guest::new(&programs::BAD_SYSCALL).run();
    assert_eq!(ran.cpu.regs[A0], 0);
    assert_eq!(ran.cpu.pc, 0x0001_0008);
}

/// The fuel is a number of instructions, and a guest that has fuel left
/// when it halts has halted.
#[test]
fn the_fuel_counts_instructions() {
    let guest = Guest::new(&programs::OK);
    assert_eq!(guest.clone().fuel(10).run().outcome, Outcome::Exit(142));
    for fuel in 0..10 {
        let ran = guest.clone().fuel(fuel).run();
        assert_eq!(ran.outcome, Outcome::Running, "{fuel}");
        assert_eq!(ran.cpu.pc, 0x0001_0000 + 4 * fuel);
    }
    assert_eq!(
        Guest::new(&programs::LOOP).fuel(100_000).run().outcome,
        Outcome::Running
    );
}

/// A guest that ran out of fuel goes on where it was when it is run
/// again, and one instruction at a time gives what one run gives.
#[test]
fn a_run_can_be_resumed() {
    panic_on_glitch();
    // The programs, and how many of their instructions leave them going.
    for (program, going) in [
        (&programs::OK[..], 9),
        (&programs::REVERSE, 15),
        (&programs::BAD_SYSCALL, 1),
        (&programs::OOB_STORE, 3),
    ] {
        let guest = Guest::new(program);
        let whole = guest.run();

        let mut arena = guest.arena();
        let mut output = [UNSENT; 256];
        let table = Syscall::UPSTREAM;
        let mut machine = Flat::new(arena.lend(), b"", &mut output, &table);
        let mut cpu = guest.cpu();
        let mut steps = 0;
        let outcome = loop {
            let mut flow = FlowSig::new();
            let verdict = machine.run(&mut cpu, 1, &mut flow);
            match judge(&verdict, &flow) {
                Outcome::Running => steps += 1,
                halted => break halted,
            }
            assert!(steps < 1000);
        };
        assert_eq!(outcome, whole.outcome);
        assert_eq!(cpu, whole.cpu);
        assert_eq!(arena, whole.arena);
        assert_eq!(steps, going);
    }
}

/// Only an exit releases what the embedder sealed under it.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_trap_does_not_release_the_word() {
    panic_on_glitch();
    let guest = Guest::new(&programs::BAD_SYSCALL);
    let mut arena = guest.arena();
    let mut output = [0; 16];
    let table = Syscall::UPSTREAM;
    let mut machine = Flat::new(arena.lend(), b"", &mut output, &table);
    let mut flow = FlowSig::new();
    let verdict = machine.run(&mut guest.cpu(), 1000, &mut flow);
    assert_eq!(verdict.outcome(), Outcome::Trap(Trap::Syscall, 55));
    let _ = flow.unseal(GRANTED);
}

/// The mapper against its rule, written on 64 bits: every access around
/// each end of each section, in three layouts.
#[test]
fn the_mapper_decides_as_its_rule() {
    panic_on_glitch();
    // Sections that touch, overlap, are empty, and straddle the sign bit.
    let odd = Layout {
        code: (0x100, 16),
        data: (0x110, 0),
        stack: (0x108, 16),
        heap: (0x7fff_fffc, 8),
    };
    let sizes = [
        0usize, 1, 2, 3, 4, 5, 8, 15, 16, 17, 4095, 4096, 4097, 8192, 8193,
    ];
    let mut accepted = [0usize; 2];
    let mut refused = [0usize; 2];

    for layout in [Layout::UPSTREAM, Layout::EDGE, odd] {
        let mut arena = Arena::new(layout, &[]);
        for (at, byte) in arena.bytes.iter_mut().enumerate() {
            if *byte != SECRET_BYTE {
                *byte = (at % 251) as u8 | 1;
            }
        }

        let mut addresses = vec![0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1, u32::MAX];
        for index in 0..4 {
            for edge in [layout.sections()[index].0, layout.end(index)] {
                addresses.extend((-9..=9).map(|delta: i32| edge.wrapping_add_signed(delta)));
            }
        }

        for &addr in &addresses {
            for size in sizes {
                // A load.
                let expected = layout.find(addr, size as u64, false);
                let before = arena.clone();
                let mut out = vec![0xee; size];
                let answer = Memory::new(arena.lend()).read(addr, &mut out);
                assert_eq!(arena, before);
                match expected {
                    Some((index, offset)) => {
                        assert_eq!(answer, GsBool::TRUE, "{size} at {addr:#x}");
                        assert_eq!(out, arena.section(index)[offset..offset + size]);
                        accepted[0] += 1;
                    }
                    None => {
                        assert_eq!(answer, GsBool::FALSE, "{size} at {addr:#x}");
                        assert!(out.iter().all(|&byte| byte == 0xee));
                        refused[0] += 1;
                    }
                }

                // A store.
                let expected = layout.find(addr, size as u64, true);
                let bytes: Vec<u8> = (0..size).map(|i| (i % 13) as u8 + 0xf0).collect();
                let answer = Memory::new(arena.lend()).write(addr, &bytes);
                let mut after = before.clone();
                match expected {
                    Some((index, offset)) => {
                        assert_eq!(answer, GsBool::TRUE, "{size} to {addr:#x}");
                        after.section_mut(index)[offset..offset + size].copy_from_slice(&bytes);
                        accepted[1] += 1;
                    }
                    None => {
                        assert_eq!(answer, GsBool::FALSE, "{size} to {addr:#x}");
                        refused[1] += 1;
                    }
                }
                // Those bytes and no other, or none at all.
                assert_eq!(arena, after, "{size} to {addr:#x}");
                arena = before;
            }

            // Sizes that no buffer has: the decision alone.
            let memory = Memory::new(arena.lend());
            for size in [0x7fff_ffffu64, 0x8000_0000, 0xffff_fffe, 0xffff_ffff] {
                let sections = [
                    memory.code.contains(addr, size as usize),
                    memory.writeable[0].contains(addr, size as usize),
                    memory.writeable[1].contains(addr, size as usize),
                    memory.writeable[2].contains(addr, size as usize),
                ];
                for (index, answer) in sections.into_iter().enumerate() {
                    let (base, len) = layout.sections()[index];
                    let (addr, base) = (u64::from(addr), u64::from(base));
                    let inside = addr >= base && addr + size <= base + len as u64;
                    assert_eq!(answer, GsBool::from_bool(inside));
                }
            }
        }
    }

    // The addresses are where the decision changes: both answers, often.
    assert!(accepted.iter().all(|&count| count > 300), "{accepted:?}");
    assert!(refused.iter().all(|&count| count > 300), "{refused:?}");
}

/// The decision of the mapper on its own, against the same rule. An
/// access goes through a checked slice after the decision, which refuses
/// what the slice does not have: seen through an access, a decision that
/// accepts too much looks like one that is right.
#[test]
fn the_decision_alone_is_the_rule() {
    panic_on_glitch();
    let bytes = [0u8; 4096];
    let sizes = [
        0usize,
        1,
        2,
        3,
        4,
        5,
        15,
        16,
        17,
        4095,
        4096,
        4097,
        0x7fff_ffff,
        0xffff_ffff,
    ];
    let (mut inside, mut outside) = (0, 0);

    // The last base is of a section that goes on after the last address.
    for base in [0u32, 0x100, 0x7fff_fff8, 0xffff_f000, 0xffff_fff8] {
        for len in [0usize, 1, 16, 4096] {
            let section = Mapped::new(Section::new(base, &bytes[..len]));
            let mut addresses = vec![0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX];
            for edge in [base, base.wrapping_add(len as u32)] {
                addresses.extend((-5..=5).map(|delta: i32| edge.wrapping_add_signed(delta)));
            }

            for &addr in &addresses {
                for size in sizes {
                    let rule = addr >= base
                        && u64::from(addr) + size as u64 <= u64::from(base) + len as u64;
                    assert_eq!(
                        section.contains(addr, size),
                        GsBool::from_bool(rule),
                        "{size} at {addr:#x}, in {len} at {base:#x}"
                    );
                    if rule {
                        inside += 1;
                    } else {
                        outside += 1;
                    }
                }
            }
        }
    }
    assert!(
        inside >= 500 && outside >= 500,
        "{inside} inside, {outside} outside"
    );
}

/// A size that an address cannot have is refused before it is compared.
#[cfg(target_pointer_width = "64")]
#[test]
fn a_size_of_more_than_32_bits_is_refused() {
    panic_on_glitch();
    let mut arena = Arena::new(Layout::UPSTREAM, &[]);
    let memory = Memory::new(arena.lend());
    for size in [1 << 32, (1 << 32) + 1, usize::MAX] {
        assert_eq!(memory.code.contains(0x0001_0000, size), GsBool::FALSE);
        assert_eq!(memory.code.contains(0, size), GsBool::FALSE);
    }
}

/// Each refusal of the machine, asked for directly and its `Err` dropped,
/// as a fault that loses it would: the guest is stopped all the same.
#[test]
fn a_refusal_stops_the_guest_where_it_is_decided() {
    type Ask = for<'m, 'a> fn(&'m mut Flat<'a>, &mut Cpu) -> Result<(), Trap>;
    let asks: [(Ask, Outcome); 8] = [
        (
            |machine, _| machine.load(0x0002_1000, Width::Byte).map(drop),
            Outcome::Trap(Trap::Load, 0),
        ),
        (
            |machine, _| machine.load(0x0002_0ffd, Width::Word).map(drop),
            Outcome::Trap(Trap::Load, 0),
        ),
        (
            |machine, _| machine.store(0x0001_0000, Width::Byte, 0),
            Outcome::Trap(Trap::Store, 0),
        ),
        (
            |machine, _| machine.read_guest(0x0002_0ffd, &mut [0; 4]),
            Outcome::Trap(Trap::Buffer, 0),
        ),
        (
            |machine, _| machine.write_guest(0x0001_0000, &[0; 1]),
            Outcome::Trap(Trap::Buffer, 0),
        ),
        (
            |machine, _| Machine::send(machine, 0x0002_0ffd, 4),
            Outcome::Trap(Trap::Buffer, 0),
        ),
        (
            |machine, _| machine.fetch(0x0002_1000).map(drop),
            Outcome::Trap(Trap::Fetch, 0x0002_1000),
        ),
        (
            |machine, cpu| {
                cpu.regs[T0] = 55;
                machine.ecall(cpu)
            },
            Outcome::Trap(Trap::Syscall, 55),
        ),
    ];

    panic_on_glitch();
    for (ask, expected) in asks {
        let Outcome::Trap(trap, _) = expected else {
            unreachable!()
        };
        let guest = Guest::new(&programs::OK);
        let mut arena = guest.arena();
        let before = arena.clone();
        let mut output = [UNSENT; 16];
        let table = Syscall::UPSTREAM;
        let mut machine = Flat::new(arena.lend(), b"", &mut output, &table);
        let mut cpu = guest.cpu();

        assert_eq!(ask(&mut machine, &mut cpu), Err(trap));
        assert!(!machine.halt().is_running());

        // The guest does not execute one more instruction.
        let stopped = cpu.clone();
        let mut flow = FlowSig::new();
        let verdict = machine.run(&mut cpu, 1000, &mut flow);
        assert_eq!(judge(&verdict, &flow), expected);
        assert_eq!(cpu, stopped);
        assert_eq!(machine.output(), []);
        assert_eq!(arena, before);
        assert_eq!(output, [UNSENT; 16]);
    }
}

/// A receive that the mapper refuses is not a refusal of the machine: as
/// upstream, the guest is told that it received nothing, and goes on.
#[test]
fn a_refused_receive_is_an_empty_one() {
    for (addr, size) in [
        // After the data, across its end, in the code, nowhere.
        (0x0002_1000, 1),
        (0x0002_0ffe, 4),
        (0x0001_0000, 4),
        (0xffff_ffff, 2),
        // More than the host has.
        (0x0002_0000, 5),
    ] {
        let program = [
            asm::syscall(ecall::number::RECV, addr, size),
            asm::exit_a0(),
        ]
        .concat();
        let ran = Guest::new(&program).input(b"WXYZ").run();
        assert_eq!(ran.outcome, Outcome::Exit(0), "{size} at {addr:#x}");
        assert!(ran.data().iter().all(|&byte| byte == 0));
    }

    // Nothing was consumed by the refusals: the next receive has it all.
    let program = [
        asm::syscall(ecall::number::RECV, 0x0002_1000, 4),
        asm::syscall(ecall::number::RECV, 0x0002_0000, 5),
        asm::syscall(ecall::number::RECV, 0x0002_0ffc, 4),
        asm::exit_a0(),
    ]
    .concat();
    let ran = Guest::new(&program).input(b"WXYZ").run();
    assert_eq!(ran.outcome, Outcome::Exit(4));
    assert_eq!(ran.data()[0xffc..], *b"WXYZ");

    // And what was received is not received again.
    let program = [
        asm::syscall(ecall::number::RECV, 0x0002_0000, 3),
        asm::syscall(ecall::number::RECV, 0x0002_0010, 1),
        asm::syscall(ecall::number::RECV, 0x0002_0020, 1),
        asm::exit_a0(),
    ]
    .concat();
    let ran = Guest::new(&program).input(b"WXYZ").run();
    assert_eq!(ran.outcome, Outcome::Exit(0));
    assert_eq!(ran.data()[..3], *b"WXY");
    assert_eq!(ran.data()[0x10], b'Z');
    assert_eq!(ran.data()[0x20], 0);
}

/// What the guest sends is appended to the output, whole or not at all.
#[test]
fn a_send_is_whole_or_fails() {
    let text = b"0123456789";
    let send = |addr, size| asm::syscall(ecall::number::SEND, addr, size);

    // Three sends, the second one of nothing, fill the output exactly.
    let program = [
        send(0x0002_0000, 6),
        send(0x0002_0003, 0),
        send(0x0002_0006, 4),
        asm::exit_a0(),
    ]
    .concat();
    let guest = Guest::new(&program).plant(1, 0, text).capacity(10);
    let ran = guest.run();
    // The result of the last send is the exit code.
    assert_eq!(ran.outcome, Outcome::Exit(1));
    assert_eq!(ran.output, text);

    // One byte less of room: the last send fails, and nothing of it is
    // sent.
    let ran = guest.clone().capacity(9).run();
    assert_eq!(
        ran.outcome,
        Outcome::Trap(Trap::Syscall, ecall::number::SEND)
    );
    assert_eq!(ran.output, text[..6]);
    assert_eq!(ran.cpu.regs[A0], 0);

    // No room at all: a send of nothing still succeeds.
    let program = [send(0x0002_0003, 0), asm::exit_a0()].concat();
    let ran = Guest::new(&program).capacity(0).run();
    assert_eq!(ran.outcome, Outcome::Exit(1));

    // The code can be sent; what is not guest memory cannot, whatever
    // the room.
    let program = [send(0x0001_0000, 4), asm::exit_a0()].concat();
    let ran = Guest::new(&program).run();
    assert_eq!(ran.output, program[0].to_le_bytes());
    for (addr, size) in [
        (0x0002_0ffd, 4),
        (0x0002_1000, 1),
        (0x0002_1001, 0),
        (0xffff_fffe, 4),
        (0x0002_0000, 4097),
    ] {
        let program = [send(addr, size), asm::exit_a0()].concat();
        let ran = Guest::new(&program).capacity(8192).run();
        assert_eq!(
            ran.outcome,
            Outcome::Trap(Trap::Buffer, 0x0001_001c),
            "{size} at {addr:#x}"
        );
        assert_eq!(ran.output, []);
    }
}

/// The reverse call on the machine: every section, and every way out of
/// one.
#[test]
fn reverse_on_the_sections() {
    let reverse = |addr, size| asm::syscall(ecall::number::REVERSE, addr, size);
    let text: Vec<u8> = (0..=255).cycle().take(4096).collect();
    let layout = Layout::UPSTREAM;

    for index in 1..4 {
        let (base, len) = layout.sections()[index];
        // The start of the section, its end, and all of it if it is not
        // longer than the call takes.
        for (offset, size) in [
            (0, 1),
            (0, 4096),
            (len - 4096, 4096),
            (len - 131, 131),
            (7, 130),
        ] {
            let program = [reverse(base + offset as u32, size as u32), asm::exit(9)].concat();
            let ran = Guest::new(&program)
                .plant(index, offset, &text[..size])
                .run();
            assert_eq!(ran.outcome, Outcome::Exit(9));
            let mut expected = Guest::new(&program)
                .plant(index, offset, &text[..size])
                .arena();
            expected.section_mut(index)[offset..offset + size].reverse();
            assert_eq!(ran.arena, expected, "{size} at {offset} of {index}");
        }

        // One byte before the section, one byte after it: nothing moves.
        for (addr, size) in [
            (base - 1, 2),
            (base - 1, 200),
            (layout.end(index) - 1, 2),
            (layout.end(index) - 199, 200),
            (layout.end(index), 1),
        ] {
            let program = [reverse(addr, size), asm::exit(9)].concat();
            let guest = Guest::new(&program)
                .plant(index, 0, &text)
                .plant(index, len - 4096, &text);
            let ran = guest.run();
            assert_eq!(ran.outcome, Outcome::Trap(Trap::Buffer, 0x0001_001c));
            assert_eq!(ran.arena, guest.arena(), "{size} at {addr:#x}");
        }
    }

    // The code is not writeable.
    let program = [reverse(0x0001_0000, 8), asm::exit(9)].concat();
    let ran = Guest::new(&program).run();
    assert_eq!(ran.outcome, Outcome::Trap(Trap::Buffer, 0x0001_001c));

    // A size that the call does not take is a failed call, wherever the
    // buffer is.
    for (addr, size) in [
        (0x0002_0000, 0),
        (0x0002_0000, 4097),
        (0, 0),
        (0x0002_1000, u32::MAX),
    ] {
        let program = [reverse(addr, size), asm::exit(9)].concat();
        let ran = Guest::new(&program).run();
        assert_eq!(
            ran.outcome,
            Outcome::Trap(Trap::Syscall, ecall::number::REVERSE)
        );
    }
}

/// An instruction is fetched from any section, as upstream's harness
/// fetches, and from nowhere else.
#[test]
fn the_fetch_is_an_access_like_another() {
    let layout = Layout::UPSTREAM;
    let exit = bytes_of(&asm::exit(77));

    for index in 1..4 {
        let (base, len) = layout.sections()[index];
        // At the start of the section, and at its very end.
        for offset in [0, len - exit.len()] {
            let ran = Guest::new(&[])
                .plant(index, offset, &exit)
                .entry(base + offset as u32)
                .run();
            assert_eq!(ran.outcome, Outcome::Exit(77), "{offset} of {index}");
        }
    }

    // Nowhere: after a section, before one, at the two ends of the
    // address space.
    for entry in [
        0x0001_1000,
        0x0000_ffff,
        0x0002_1000,
        0,
        u32::MAX,
        0xdead_2000,
    ] {
        let ran = Guest::new(&programs::OK).entry(entry).run();
        assert_eq!(ran.outcome, Outcome::Trap(Trap::Fetch, entry));
        assert_eq!(ran.cpu.pc, entry);
    }

    // Running off the end of a section is a fetch that is refused.
    let ran = Guest::new(&[])
        .plant(0, 4092, &asm::addi(A0, 0, 5).to_le_bytes())
        .entry(0x0001_0ffc)
        .run();
    assert_eq!(ran.outcome, Outcome::Trap(Trap::Fetch, 0x0001_1000));
    assert_eq!(ran.cpu.regs[A0], 5);
}

/// The last two bytes of a section hold a 16-bit instruction, or the
/// half of a longer one.
#[test]
fn the_last_two_bytes_of_a_section() {
    for index in 0..4 {
        let (base, len) = Layout::UPSTREAM.sections()[index];
        let last = base + len as u32 - 2;

        // A 16-bit instruction: it runs, and the next fetch is refused.
        let ran = Guest::new(&[])
            .plant(index, len - 2, &asm::C_LI_A0_21.to_le_bytes())
            .entry(last)
            .run();
        assert_eq!(ran.outcome, Outcome::Trap(Trap::Fetch, last + 2));
        assert_eq!(ran.cpu.regs[A0], 21);

        // The first half of a 32-bit instruction: not fetched.
        let ran = Guest::new(&[])
            .plant(index, len - 2, &(asm::addi(A0, 0, 21) as u16).to_le_bytes())
            .entry(last)
            .run();
        assert_eq!(ran.outcome, Outcome::Trap(Trap::Fetch, last));
        assert_eq!(ran.cpu.regs[A0], 0);

        // An instruction that is not one is reported as it was fetched:
        // 16 bits here, 32 bits where the section has them.
        let ran = Guest::new(&[]).entry(last).run();
        assert_eq!(ran.outcome, Outcome::Trap(Trap::IllegalInstruction, 0));
        let ran = Guest::new(&[])
            .plant(index, len - 2, &[0xff, 0xff])
            .entry(last - 2)
            .run();
        assert_eq!(
            ran.outcome,
            Outcome::Trap(Trap::IllegalInstruction, 0xffff_0000)
        );
    }
}

/// Both breakpoints stop the guest as a breakpoint, 4 bytes on.
#[test]
fn a_breakpoint_of_either_length() {
    let ran = Guest::new(&[asm::addi(A0, 0, 1), asm::EBREAK, asm::addi(A0, 0, 2)]).run();
    assert_eq!(ran.outcome, Outcome::Trap(Trap::Breakpoint, 0x0001_0008));
    assert_eq!(ran.cpu.regs[A0], 1);

    let ran = Guest::new(&[asm::addi(A0, 0, 1), u32::from(asm::C_EBREAK), 0]).run();
    assert_eq!(ran.outcome, Outcome::Trap(Trap::Breakpoint, 0x0001_0008));
    assert_eq!(ran.cpu.regs[A0], 1);
}

/// Loads and stores of each width at the two ends of a section, through
/// the processor.
#[test]
fn loads_and_stores_at_the_ends_of_a_section() {
    for layout in [Layout::UPSTREAM, Layout::EDGE] {
        for index in 0..4 {
            let base = layout.sections()[index].0;
            for width in [Width::Byte, Width::Half, Width::Word] {
                let size = width.bytes();
                let last = layout.end(index).wrapping_sub(size);
                for addr in [base.wrapping_sub(1), base, last, last.wrapping_add(1)] {
                    // A store, then a load of what was stored.
                    let program = [
                        &asm::li(T1, addr)[..],
                        &asm::li(A1, 0x8182_8384),
                        &[asm::store(width, A1, T1, 0), asm::load(width, A0, T1, 0)],
                        &asm::exit_a0(),
                    ]
                    .concat();
                    let guest = Guest::new(&program).layout(layout);
                    let ran = guest.run();
                    let after = layout.code.0 + 20;
                    let expected = match layout.find(addr, size.into(), true) {
                        Some(_) => Outcome::Exit(0x8182_8384 & (u32::MAX >> (32 - 8 * size))),
                        None => Outcome::Trap(Trap::Store, after),
                    };
                    assert_eq!(ran.outcome, expected, "{size} at {addr:#x}");
                    if expected == Outcome::Trap(Trap::Store, after) {
                        assert_eq!(ran.arena, guest.arena());
                    }

                    // A load alone: the code can be read.
                    let program = [
                        &asm::li(T1, addr)[..],
                        &[asm::load(width, A0, T1, 0)],
                        &asm::exit(3),
                    ]
                    .concat();
                    let ran = Guest::new(&program).layout(layout).run();
                    let expected = match layout.find(addr, size.into(), false) {
                        Some(_) => Outcome::Exit(3),
                        None => Outcome::Trap(Trap::Load, layout.code.0 + 12),
                    };
                    assert_eq!(ran.outcome, expected, "{size} at {addr:#x}");
                }
            }
        }
    }
}

/// An embedder brings its own table: a call of its own, and fewer of
/// upstream's.
#[test]
fn the_calls_are_those_of_the_table() {
    /// A call that is not upstream's: `a0 = a0 * a1`.
    fn multiply<M: Machine>(_machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
        cpu.regs[A0] = cpu.regs[A0].wrapping_mul(cpu.regs[A1]);
        Ok(())
    }

    struct Mine;
    impl Table for Mine {
        fn table<M: Machine>() -> Vec<Syscall<M>> {
            vec![
                Syscall::new(200, multiply),
                Syscall::new(ecall::number::EXIT, ecall::exit),
            ]
        }
    }

    let program = [asm::syscall(200, 6, 7), asm::exit_a0()].concat();
    assert_eq!(
        Guest::new(&program).run_on::<Mine>().outcome,
        Outcome::Exit(42)
    );
    assert_eq!(
        Guest::new(&program).run().outcome,
        Outcome::Trap(Trap::Syscall, 200)
    );

    // What the table does not have is not served, upstream's or not.
    assert_eq!(
        Guest::new(&programs::OK).run_on::<Mine>().outcome,
        Outcome::Trap(Trap::Syscall, ecall::number::HOST_ADD)
    );

    // A table can be a constant of the call site.
    panic_on_glitch();
    let guest = Guest::new(&programs::OK);
    let mut arena = guest.arena();
    let mut output = [0; 4];
    let mut machine = Flat::new(arena.lend(), b"", &mut output, &Syscall::UPSTREAM);
    let mut flow = FlowSig::new();
    let verdict = machine.run(&mut guest.cpu(), 1000, &mut flow);
    assert_eq!(judge(&verdict, &flow), Outcome::Exit(142));
}

/// A machine and its sections say nothing of the memory of the guest when
/// they are printed: where a section is, and nothing else.
#[test]
fn a_machine_is_printed_without_its_memory() {
    let guest = Guest::new(&programs::OK);
    let mut arena = guest.arena();
    let sections = arena.lend();
    let shown = std::format!("{sections:?}");
    assert!(shown.starts_with("Sections { code: Section { base: "));
    assert_eq!(shown.matches("..").count(), 4, "{shown}");
    // No list of bytes: the bytes of a section are not shown.
    assert!(!shown.contains('['), "{shown}");

    let mut output = [0; 4];
    let machine = Flat::new(sections, b"secret", &mut output, &Syscall::UPSTREAM);
    assert_eq!(std::format!("{machine:?}"), "Flat { .. }");
}
