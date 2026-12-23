// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The calls on a flat machine, for the tests: guest memory in an
//! [`Arena`] with a secret of the host around each section, as upstream's
//! harness has one, and a guest of one call.
//!
//! [`Arena::call`] checks what holds for every call: nothing is reported
//! to the glitch handler, the secrets of the host are as they were, and
//! so are the registers other than `a0`.

use std::ops::Range;
use std::vec;
use std::vec::Vec;

use glitchshield::FlowSig;

use crate::cpu::Cpu;
use crate::cpu::reg::{A0, A1, A2, T0};
use crate::ecall::{Syscall, debug, keccak256_final, keccak256_init, keccak256_update, number};
use crate::flat::{Flat, Section, Sections};
use crate::halt::Outcome;
use crate::testutil::panic_on_glitch;

/// Size of each secret of the host in an [`Arena`]: upstream's
/// `VH_SECRET_SIZE`.
const SECRET_SIZE: usize = 64;

/// What a secret is filled with: upstream's `VH_SECRET_BYTE`.
const SECRET_BYTE: u8 = 0xa5;

/// Size of the guest of [`Arena::call`]: nine instructions at the start
/// of the code section. A test keeps its own bytes of that section after
/// them.
pub const PROGRAM_SIZE: usize = 36;

/// Where the sections of a guest are, and how long: code, data, stack and
/// heap, an address and a number of bytes each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout(pub [(u32, usize); 4]);

/// The code section, which the guest cannot write.
pub const CODE: usize = 0;
/// The data section.
pub const DATA: usize = 1;
/// The stack.
pub const STACK: usize = 2;
/// The heap.
pub const HEAP: usize = 3;

impl Layout {
    /// Upstream's sections (`vm/tests/hardening/vanadium_vm.h`).
    pub const UPSTREAM: Self = Self([
        (0x0001_0000, 4096),
        (0x0002_0000, 4096),
        (0xdead_0000, 8192),
        (0xdf00_0000, 8192),
    ]);

    /// Sections at the limits of the address space and next to each
    /// other: the code at address zero, the stack where the data ends,
    /// the heap up to the last address.
    pub const EDGE: Self = Self([
        (0x0000_0000, 4096),
        (0x0002_0000, 4096),
        (0x0002_1000, 8192),
        (0xffff_e000, 8192),
    ]);

    /// The address of the first byte of section `index`.
    pub fn base(&self, index: usize) -> u32 {
        self.0[index].0
    }

    /// The first address after section `index`, which is zero for a
    /// section that ends with the address space.
    pub fn end(&self, index: usize) -> u32 {
        let (base, len) = self.0[index];
        base.wrapping_add(len as u32)
    }

    /// The section that has the whole access of `size` bytes at `addr`,
    /// and where in it: the rule of the mapper, on 64 bits.
    pub fn find(&self, addr: u32, size: usize, write: bool) -> Option<(usize, usize)> {
        let first = usize::from(write);
        (first..4).find_map(|index| {
            let (base, len) = self.0[index];
            let (addr, base) = (u64::from(addr), u64::from(base));
            (addr >= base && addr + size as u64 <= base + len as u64)
                .then(|| (index, (addr - base) as usize))
        })
    }
}

/// Host memory with the sections of a guest in it: a secret, the code, a
/// secret, the data, a secret, the stack, a secret, the heap, a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arena {
    pub layout: Layout,
    bytes: Vec<u8>,
}

/// What a call left, beyond the memory of the guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Called {
    /// How the guest of one call ended: [`Outcome::Running`] if the call
    /// succeeded, and the guest was out of fuel after it.
    pub outcome: Outcome,
    /// What the call left in `a0`.
    pub a0: u32,
    /// What the machine collected of the debug calls.
    pub debug: Vec<u8>,
    /// The address after the `ecall`: the detail of a buffer that the
    /// machine refused.
    pub after: u32,
}

impl Called {
    /// Did the call succeed, with this result in `a0`?
    pub fn answered(&self, a0: u32) -> bool {
        self.outcome == Outcome::Running && self.a0 == a0
    }
}

impl Arena {
    /// An arena whose sections hold zeroes.
    pub fn new(layout: Layout) -> Self {
        let sizes: usize = layout.0.iter().map(|section| section.1).sum();
        let mut arena = Self {
            layout,
            bytes: vec![SECRET_BYTE; 5 * SECRET_SIZE + sizes],
        };
        for index in 0..4 {
            arena.section_mut(index).fill(0);
        }
        arena
    }

    /// Where section `index` is in the arena.
    fn range(&self, index: usize) -> Range<usize> {
        let before: usize = self.layout.0[..index].iter().map(|section| section.1).sum();
        let start = (index + 1) * SECRET_SIZE + before;
        start..start + self.layout.0[index].1
    }

    /// The bytes of section `index`.
    pub fn section(&self, index: usize) -> &[u8] {
        &self.bytes[self.range(index)]
    }

    /// The bytes of section `index`.
    pub fn section_mut(&mut self, index: usize) -> &mut [u8] {
        let range = self.range(index);
        &mut self.bytes[range]
    }

    /// Where the `size` bytes of guest memory at `addr` are in the arena.
    /// They are in one section: a test that asks for others is wrong.
    fn guest(&self, addr: u32, size: usize) -> Range<usize> {
        let (index, offset) = self
            .layout
            .find(addr, size, false)
            .unwrap_or_else(|| panic!("{size} bytes at {addr:#x} are in no section"));
        let start = self.range(index).start + offset;
        start..start + size
    }

    /// The `size` bytes of guest memory at `addr`.
    pub fn read(&self, addr: u32, size: usize) -> &[u8] {
        &self.bytes[self.guest(addr, size)]
    }

    /// Puts `bytes` in guest memory at `addr`: in any section, as the
    /// host that prepares a guest.
    pub fn write(&mut self, addr: u32, bytes: &[u8]) {
        let range = self.guest(addr, bytes.len());
        self.bytes[range].copy_from_slice(bytes);
    }

    /// The first byte of guest memory that is not the same in `other`,
    /// as a section and an offset in it.
    pub fn first_difference(&self, other: &Self) -> Option<(usize, usize)> {
        assert_eq!(self.layout, other.layout);
        (0..4).find_map(|index| {
            let (ours, theirs) = (self.section(index), other.section(index));
            (0..ours.len())
                .find(|&offset| ours[offset] != theirs[offset])
                .map(|offset| (index, offset))
        })
    }

    /// Lends the sections to a machine. The secrets are not lent.
    fn lend(&mut self) -> Sections<'_> {
        let layout = self.layout;
        let mut rest = &mut self.bytes[..];
        let mut lent = Vec::new();
        for (_, len) in layout.0 {
            let (_secret, after) = std::mem::take(&mut rest).split_at_mut(SECRET_SIZE);
            let (section, after) = after.split_at_mut(len);
            lent.push(section);
            rest = after;
        }
        let [code, data, stack, heap] = <[&mut [u8]; 4]>::try_from(lent).unwrap();
        Sections {
            code: Section::new(layout.base(CODE), &*code),
            data: Section::new(layout.base(DATA), data),
            stack: Section::new(layout.base(STACK), stack),
            heap: Section::new(layout.base(HEAP), heap),
        }
    }

    /// Is every byte of every secret as it was?
    fn secrets_intact(&self) -> bool {
        // The one before the code, then the one after each section.
        let starts = [0]
            .into_iter()
            .chain((0..4).map(|index| self.range(index).end));
        let mut secrets = starts.map(|start| &self.bytes[start..start + SECRET_SIZE]);
        secrets.all(|secret| secret == [SECRET_BYTE; SECRET_SIZE])
    }

    /// Writes the guest of [`call`](Self::call) at the start of the code
    /// section: nine instructions, which set the registers and execute
    /// an `ecall`. For a test that needs guest memory as the call finds
    /// it.
    pub fn program(&mut self, number: u32, args: [u32; 3]) {
        let program: Vec<u8> = [(A0, args[0]), (A1, args[1]), (A2, args[2]), (T0, number)]
            .into_iter()
            .flat_map(|(rd, value)| li(rd, value))
            .chain([ECALL])
            .flat_map(u32::to_le_bytes)
            .collect();
        assert_eq!(program.len(), PROGRAM_SIZE);
        self.section_mut(CODE)[..PROGRAM_SIZE].copy_from_slice(&program);
    }

    /// The guest asks for the system call `number` with `args` in `a0` to
    /// `a2`: the guest of [`program`](Self::program) runs on a flat
    /// machine with the debug call and the three Keccak-256 calls, with
    /// fuel for exactly its nine instructions.
    pub fn call(&mut self, number: u32, args: [u32; 3]) -> Called {
        panic_on_glitch();
        self.program(number, args);
        let code = self.section(CODE).to_vec();

        let entry = self.layout.base(CODE);
        let mut cpu = Cpu::new();
        cpu.pc = entry;
        let mut output = [0u8; 16];
        let mut text = vec![0u8; 8192];
        let table = [
            Syscall::new(number::DEBUG, debug),
            Syscall::new(number::KECCAK256_INIT, keccak256_init),
            Syscall::new(number::KECCAK256_UPDATE, keccak256_update),
            Syscall::new(number::KECCAK256_FINAL, keccak256_final),
        ];

        let (outcome, debug) = {
            let mut machine = Flat::new(self.lend(), b"", &mut output, &table);
            machine.collect_debug(&mut text);
            let mut flow = FlowSig::new();
            let outcome = machine.run(&mut cpu, 9, &mut flow).outcome();
            assert_eq!(machine.halt().is_running(), outcome == Outcome::Running);
            assert_eq!(machine.output(), []);
            (outcome, machine.debug_text().to_vec())
        };

        assert!(self.secrets_intact(), "a secret of the host was written");
        assert_eq!(self.section(CODE), code, "the code was written");
        // The guest got as far as its call, and a call changes `a0` only.
        let mut expected = Cpu::new();
        expected.pc = entry.wrapping_add(PROGRAM_SIZE as u32);
        expected.regs[A0] = cpu.regs[A0];
        expected.regs[A1] = args[1];
        expected.regs[A2] = args[2];
        expected.regs[T0] = number;
        assert_eq!(cpu, expected);

        Called {
            outcome,
            a0: cpu.regs[A0],
            debug,
            after: cpu.pc,
        }
    }
}

const ECALL: u32 = 0x0000_0073;

/// `rd = value`, in two instructions: `lui` and `addi`.
fn li(rd: usize, value: u32) -> [u32; 2] {
    let rd = rd as u32;
    // The low 12 bits are added as a signed number.
    [
        (value.wrapping_add(0x800) >> 12) << 12 | rd << 7 | 0x37,
        (value & 0xfff) << 20 | rd << 15 | rd << 7 | 0x13,
    ]
}

/// SplitMix64: a seed gives the same cases again.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 32) as u32
    }

    /// A number below `bound`.
    pub fn below(&mut self, bound: u32) -> u32 {
        self.next() % bound
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u32) as usize]
    }

    /// `len` bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
