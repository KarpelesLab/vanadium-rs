// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The guest of the targets `vm` and `vm_host`: an application whose code
//! the input describes.
//!
//! Code of random bytes stops at its first instruction: most words are no
//! instruction, an address is in no section, a system call has a number
//! that no table holds. The input is a list of [`Record`]s instead, each
//! of which is one thing that a guest does: a register takes an address
//! near a bound of a section or a size near a limit of a system call, a
//! load or a store goes through such a register, a system call is made
//! with such arguments, a branch goes a few instructions back or forth.
//! Two kinds of records are words as the input has them, so that any
//! instruction can still be made.
//!
//! The code is laid out in [`CODE_PAGES`] pages, one record after the
//! other, and ends with an exit call. What is left of the pages is zeros,
//! which no machine executes.
//!
//! # The applications
//!
//! | Layout | Code | Data, then heap | Stack |
//! |---|---|---|---|
//! | 0 | `0x1_0000` | `0x2_0000`, 2 pages, then 3 | `0x7fff_fc00` to `0x8000_0000` |
//! | 1 | `0` | `0x600`, 2 pages, then 3 | `0xb00` to `0xf00` |
//! | 2 | `0x4000` | `0x8000_0000`, none, then 4 | `0xffff_fb80` to `0xffff_ff00` |
//!
//! In the first the sections are apart, as a linker script places them.
//! In the second they touch: a buffer runs from one into the next, and
//! the code is at address 0. The third has no initialized data, so that
//! the tree starts empty, a stack whose start is in the middle of a page,
//! which is then not of the stack, and sections in the upper half of the
//! address space.

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::reg;
use vanadium_rs::ecall::number;
use vanadium_rs::wire::SectionId;
use vanadium_rs_host::package::{AppSpec, Package};

use crate::input::{Input, filler};
use crate::memory::{Layout, Memory};
use crate::pager_host::page_table;

/// Number of pages of the code of a guest.
pub const CODE_PAGES: usize = 6;

/// Size of one record in the input.
pub const RECORD: usize = 6;

/// Most records that one input gives: a longer input is cut.
pub const MAX_RECORDS: usize = 160;

/// Number of applications that the input chooses from.
pub const LAYOUTS: usize = 3;

/// Most bytes of code that one record makes.
const LONGEST: usize = 32;

/// The registers that a record names with four bits.
pub const REGISTERS: [usize; 16] = [
    reg::ZERO,
    reg::RA,
    reg::SP,
    reg::T0,
    reg::T1,
    reg::T2,
    reg::S0,
    reg::S1,
    reg::A0,
    reg::A1,
    reg::A2,
    reg::A3,
    reg::A4,
    reg::A5,
    reg::T3,
    reg::T6,
];

/// The registers that a record uses as the base of an address, named
/// with three bits.
pub const BASES: [usize; 8] = [
    reg::S0,
    reg::S1,
    reg::A0,
    reg::A1,
    reg::A3,
    reg::A4,
    reg::SP,
    reg::T1,
];

/// The numbers that a record puts in `t0`, named with four bits:
/// upstream's nine, and seven that no table holds.
pub const NUMBERS: [u32; 16] = [
    number::DEBUG,
    number::EXIT,
    number::KECCAK256_INIT,
    number::KECCAK256_UPDATE,
    number::KECCAK256_FINAL,
    number::SEND,
    number::RECV,
    number::HOST_ADD,
    number::REVERSE,
    0,
    3,
    13,
    22,
    32,
    0x7ff,
    u32::MAX,
];

/// The limits that a size or a value is taken near: those of the system
/// calls (a send of 512 bytes, a text of 1023, a reply of 1349, a buffer
/// of 4096, a block of 136 and a context of 400), those of a page, and
/// the ends of the range of a word.
pub const LIMITS: [u32; 32] = [
    0,
    1,
    2,
    4,
    32,
    64,
    100,
    128,
    135,
    136,
    137,
    200,
    256,
    272,
    392,
    400,
    512,
    513,
    1023,
    1024,
    1349,
    1350,
    4096,
    4097,
    0x7fff,
    0xffff,
    0x1_0000,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ff00,
    0xffff_fffe,
    0xffff_ffff,
];

/// How far from a limit a value is.
const DELTAS: [i32; 8] = [0, 1, -1, 2, -2, 4, -4, 8];

/// The sizes of a message that a record gives a hash, named with four
/// bits.
pub const MESSAGES: [u32; 16] = [
    0,
    1,
    7,
    32,
    64,
    135,
    136,
    137,
    200,
    272,
    300,
    400,
    512,
    1349,
    4096,
    u32::MAX,
];

/// Where a record writes in a hash context, named with three bits: the
/// count of waiting bytes, the block size, the first and the last byte
/// after the block, the block, the state, and the last bytes of both
/// fields.
pub const CONTEXT_OFFSETS: [i32; 8] = [392, 396, 336, 391, 200, 0, 395, 399];

/// The value that the two bytes `q` of a record name: a [limit](LIMITS)
/// and how far from it, or the low 15 bits as they are when the high bit
/// is set.
pub fn value(q: u16) -> u32 {
    if q & 0x8000 != 0 {
        return u32::from(q & 0x7fff);
    }
    let limit = LIMITS[usize::from(q >> 8) % LIMITS.len()];
    limit.wrapping_add_signed(DELTAS[usize::from(q & 7)])
}

/// The two bytes that name `value`, for a seed.
pub fn value_code(value: u32) -> u16 {
    for (index, limit) in LIMITS.iter().enumerate() {
        for (near, delta) in DELTAS.iter().enumerate() {
            if limit.wrapping_add_signed(*delta) == value {
                return (index as u16) << 8 | near as u16;
            }
        }
    }
    assert!(value < 0x8000, "{value:#x} is no value of a record");
    0x8000 | value as u16
}

/// The kinds of records, as the low four bits of [`Record::kind`] name
/// them.
pub mod kind {
    /// `li base, address(p)`: a [base](super::BASES) takes an address.
    pub const LI_ADDR: u8 = 0;
    /// `li register, value(q)`.
    pub const LI_VALUE: u8 = 1;
    /// A load through a base: `q` chooses among `lb`, `lh`, `lw`, `lbu`
    /// and `lhu`, `p` is the offset.
    pub const LOAD: u8 = 2;
    /// A store through a base: `q` chooses among `sb`, `sh` and `sw`.
    pub const STORE: u8 = 3;
    /// A system call with its arguments: `a0` is the address `p`, `a1`
    /// the value `q`, or the address `q` if bit 4 of the registers is
    /// set, and `t0` a [number](super::NUMBERS).
    pub const CALL: u8 = 4;
    /// A Keccak-256 update: the context at the address `p`, the message
    /// at the address `q`, of a [size](super::MESSAGES).
    pub const UPDATE: u8 = 5;
    /// A system call with the arguments that the registers hold.
    pub const ECALL: u8 = 6;
    /// A conditional branch, a few instructions back or forth.
    pub const BRANCH: u8 = 7;
    /// `jal`, `jalr`, `c.j`, `c.jr` or `c.jalr`.
    pub const JUMP: u8 = 8;
    /// An operation on two registers, of the base set or of M.
    pub const OP: u8 = 9;
    /// An operation on a register and an immediate.
    pub const OP_IMM: u8 = 10;
    /// A base moves by a few bytes or a few pages.
    pub const MOVE: u8 = 11;
    /// The 32 bits `p`, `q` as they are.
    pub const RAW32: u8 = 12;
    /// The two halves `p` and `q`: 16-bit instructions, most of the time.
    pub const RAW16: u8 = 13;
    /// `c.lw`, `c.sw`, `c.lwsp` or `c.swsp`.
    pub const C_MEM: u8 = 14;
    /// A store into a hash context at the address `p`: the value `q`, at
    /// one of [`CONTEXT_OFFSETS`](super::CONTEXT_OFFSETS).
    pub const POKE: u8 = 15;
}

/// One record of the input: [`RECORD`] bytes.
///
/// | Bytes | Field |
/// |---|---|
/// | 0 | `kind`, in its low four bits: see [`kind`]. Bit 7: the first address of a call, of an update and of a store into a hash context is the [scratch area](Guest::scratch) of the guest, whatever `p` is |
/// | 1 | `regs`: two registers, or a register and a variant |
/// | 2–3 | `p`: an address, as a page of the table of the guest in the high byte and an offset in the low one, or an offset |
/// | 4–5 | `q`: a [value](value), an address, or a variant |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// What the guest does.
    pub kind: u8,
    /// With which registers.
    pub regs: u8,
    /// Where.
    pub p: u16,
    /// How much, or which.
    pub q: u16,
}

impl Record {
    /// Reads one record.
    pub fn read(input: &mut Input<'_>) -> Option<Self> {
        let [kind, regs, p0, p1, q0, q1] = input.array::<RECORD>()?;
        Some(Self {
            kind,
            regs,
            p: u16::from_le_bytes([p0, p1]),
            q: u16::from_le_bytes([q0, q1]),
        })
    }

    /// The record as the input has it.
    pub fn to_bytes(self) -> [u8; RECORD] {
        let [p0, p1] = self.p.to_le_bytes();
        let [q0, q1] = self.q.to_le_bytes();
        [self.kind, self.regs, p0, p1, q0, q1]
    }
}

/// The instructions that the records are made of: RV32I as the
/// specification encodes it.
pub mod asm {
    /// `ecall`.
    pub const ECALL: u32 = 0x0000_0073;
    /// `ebreak`.
    pub const EBREAK: u32 = 0x0010_0073;
    /// `c.nop`.
    pub const C_NOP: u16 = 0x0001;

    /// An instruction of the R format.
    pub fn r_type(funct7: u32, rs2: usize, rs1: usize, funct3: u32, rd: usize, opcode: u32) -> u32 {
        funct7 << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (rd as u32) << 7
            | opcode
    }

    /// An instruction of the I format: the low 12 bits of `imm`.
    pub fn i_type(imm: i32, rs1: usize, funct3: u32, rd: usize, opcode: u32) -> u32 {
        (imm as u32 & 0xfff) << 20 | (rs1 as u32) << 15 | funct3 << 12 | (rd as u32) << 7 | opcode
    }

    /// An instruction of the S format: the low 12 bits of `imm`.
    pub fn s_type(imm: i32, rs2: usize, rs1: usize, funct3: u32, opcode: u32) -> u32 {
        let imm = imm as u32 & 0xfff;
        (imm >> 5) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (imm & 0x1f) << 7
            | opcode
    }

    /// A conditional branch: the bits 1 to 12 of `offset`.
    pub fn branch(funct3: u32, rs1: usize, rs2: usize, offset: i32) -> u32 {
        let imm = offset as u32;
        (imm >> 12 & 1) << 31
            | (imm >> 5 & 0x3f) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (imm >> 1 & 0xf) << 8
            | (imm >> 11 & 1) << 7
            | 0x63
    }

    /// `jal rd, offset`: the bits 1 to 20 of `offset`.
    pub fn jal(rd: usize, offset: i32) -> u32 {
        let imm = offset as u32;
        (imm >> 20 & 1) << 31
            | (imm >> 1 & 0x3ff) << 21
            | (imm >> 11 & 1) << 20
            | (imm >> 12 & 0xff) << 12
            | (rd as u32) << 7
            | 0x6f
    }

    /// `jalr rd, offset(rs1)`.
    pub fn jalr(rd: usize, rs1: usize, offset: i32) -> u32 {
        i_type(offset, rs1, 0, rd, 0x67)
    }

    /// `addi rd, rs1, imm`.
    pub fn addi(rd: usize, rs1: usize, imm: i32) -> u32 {
        i_type(imm, rs1, 0, rd, 0x13)
    }

    /// `rd = value`, in two instructions: `lui` and `addi`.
    pub fn li(rd: usize, value: u32) -> [u32; 2] {
        // The low 12 bits, as the signed number that `addi` adds.
        let low = ((value << 20) as i32) >> 20;
        let high = value.wrapping_sub(low as u32);
        [high | (rd as u32) << 7 | 0x37, addi(rd, rd, low)]
    }

    /// A load: `funct3` is 0 for `lb`, 1 for `lh`, 2 for `lw`, 4 for
    /// `lbu` and 5 for `lhu`.
    pub fn load(funct3: u32, rd: usize, base: usize, offset: i32) -> u32 {
        i_type(offset, base, funct3, rd, 0x03)
    }

    /// A store: `funct3` is 0 for `sb`, 1 for `sh` and 2 for `sw`.
    pub fn store(funct3: u32, rs2: usize, base: usize, offset: i32) -> u32 {
        s_type(offset, rs2, base, funct3, 0x23)
    }

    /// `c.lw rd', offset(rs1')`, or `c.sw` if `store`: registers `x8` to
    /// `x15`, named by their low three bits, and the bits 2 to 6 of
    /// `offset`.
    pub fn c_mem(store: bool, reg: u16, base: u16, offset: u16) -> u16 {
        let funct3: u16 = if store { 0b110 } else { 0b010 };
        funct3 << 13
            | (offset >> 3 & 7) << 10
            | (base & 7) << 7
            | (offset >> 2 & 1) << 6
            | (offset >> 6 & 1) << 5
            | (reg & 7) << 2
    }

    /// `c.lwsp rd, offset(sp)`: the bits 2 to 7 of `offset`.
    pub fn c_lwsp(rd: u16, offset: u16) -> u16 {
        0b010 << 13
            | (offset >> 5 & 1) << 12
            | (rd & 31) << 7
            | (offset >> 2 & 7) << 4
            | (offset >> 6 & 3) << 2
            | 0b10
    }

    /// `c.swsp rs2, offset(sp)`: the bits 2 to 7 of `offset`.
    pub fn c_swsp(rs2: u16, offset: u16) -> u16 {
        0b110 << 13 | (offset >> 2 & 15) << 9 | (offset >> 6 & 3) << 7 | (rs2 & 31) << 2 | 0b10
    }

    /// `c.j offset`: the bits 1 to 11 of `offset`.
    pub fn c_j(offset: i32) -> u16 {
        let imm = offset as u16;
        0b101 << 13
            | (imm >> 11 & 1) << 12
            | (imm >> 4 & 1) << 11
            | (imm >> 8 & 3) << 9
            | (imm >> 10 & 1) << 8
            | (imm >> 6 & 1) << 7
            | (imm >> 7 & 1) << 6
            | (imm >> 1 & 7) << 3
            | (imm >> 5 & 1) << 2
            | 0b01
    }

    /// `c.jr rs1`, or `c.jalr rs1` if `link`.
    pub fn c_jr(link: bool, rs1: u16) -> u16 {
        0b100 << 13 | u16::from(link) << 12 | (rs1 & 31) << 7 | 0b10
    }
}

/// What the first byte of an input says of its guest.
///
/// | Bits | Field |
/// |---|---|
/// | 0 | one slot in each cache, or three, two and two |
/// | 1–2 | the application, modulo [`LAYOUTS`] |
/// | 3 | the entry point is two bytes after the start of the code: every 32-bit instruction is then fetched in two halves, and some lie over two pages |
/// | 7 | for `vm_host`: the platform reports the length that the host claims |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape(pub u8);

impl Shape {
    /// One slot in each cache?
    pub fn small_caches(self) -> bool {
        self.0 & 1 == 0
    }

    /// The application.
    pub fn layout(self) -> usize {
        usize::from(self.0 >> 1 & 3) % LAYOUTS
    }

    /// How far the entry point is from the start of the code.
    pub fn entry_offset(self) -> u32 {
        u32::from(self.0 >> 2 & 2)
    }

    /// Does the platform report the length that the host claims?
    pub fn any_length(self) -> bool {
        self.0 & 0x80 != 0
    }
}

/// Where the sections of the application number `layout` are: the start
/// of the code, the start of the data, its number of initialized pages,
/// the size of the heap, and the bounds of the stack.
fn places(layout: usize) -> (u32, u32, usize, u32, u32, u32) {
    match layout {
        0 => (0x0001_0000, 0x0002_0000, 2, 0x300, 0x7fff_fc00, 0x8000_0000),
        1 => (0, 0x600, 2, 0x300, 0xb00, 0xf00),
        _ => (0x4000, 0x8000_0000, 0, 0x400, 0xffff_fb80, 0xffff_ff00),
    }
}

/// How the host answers the receives of a guest: what it has for each.
///
/// The host of the targets does not keep a queue: the bytes of a receive
/// depend on its rank and on the size asked, so that a model that knows
/// neither the host nor the device knows them too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feed {
    /// Seed of the bytes.
    pub seed: u8,
    /// Two bits for each receive, the first four of which repeat: all
    /// that is asked, half of it, one byte, nothing.
    pub plan: u8,
}

impl Feed {
    /// What the host gives to the receive number `rank` of a run, which
    /// asks for at most `max` bytes.
    pub fn deliver(self, rank: u32, max: u16) -> Vec<u8> {
        let len = match self.plan >> (2 * (rank % 4)) & 3 {
            0 => max,
            1 => max / 2,
            2 => max.min(1),
            _ => 0,
        };
        let seed = u64::from(self.seed) << 32 | u64::from(rank);
        filler(seed ^ 0x6665_6564, usize::from(len))
    }
}

/// An application that an input describes, packaged.
pub struct Guest {
    /// What the first byte of the input said.
    pub shape: Shape,
    /// The package: the manifest, its signature, the pages and the tree.
    pub package: Package,
    /// The sections.
    pub layout: Layout,
    /// The pages that a record can name.
    pub table: Vec<u32>,
    /// How the host answers the receives.
    pub feed: Feed,
    /// Number of records that the code was made of.
    pub records: usize,
    /// Number of bytes of the code that are instructions.
    pub code_len: usize,
}

impl Guest {
    /// The guest of `shape` whose data is filled from `seed`, whose
    /// receives are answered as `feed` says, and whose code is the
    /// records that `input` still holds.
    pub fn build(shape: Shape, seed: u8, feed: Feed, input: &mut Input<'_>) -> Self {
        let (code_start, data_start, data_pages, heap_size, stack_start, stack_end) =
            places(shape.layout());
        // The sections are known before the code is: the table of the
        // addresses is that of the application without its code.
        let blank = vec![0; CODE_PAGES * PAGE_SIZE];
        let data = filler(u64::from(seed) ^ 0x6461_7461, data_pages * PAGE_SIZE);
        let mut spec = AppSpec {
            name: Some("fuzz"),
            version: None,
            entry_point: code_start + shape.entry_offset(),
            code_start,
            code: &blank,
            data_start,
            data: &data,
            stack_start,
            stack_end,
            heap_size,
        };
        let package = Package::build(&spec).expect("a specification that the packager accepts");
        let layout = Layout::of(package.manifest());
        let table = page_table(&layout);

        let mut code = Vec::with_capacity(blank.len());
        if shape.entry_offset() != 0 {
            code.extend(asm::C_NOP.to_le_bytes());
        }
        let mut records = 0;
        // Room is kept for the exit call that ends the code.
        while records < MAX_RECORDS && code.len() + LONGEST + 8 <= blank.len() {
            let Some(record) = Record::read(input) else {
                break;
            };
            assemble(record, &table, Self::scratch_of(&layout), &mut code);
            records += 1;
        }
        push32(
            &mut code,
            asm::addi(reg::T0, reg::ZERO, number::EXIT as i32),
        );
        push32(&mut code, asm::ECALL);
        let code_len = code.len();
        code.resize(blank.len(), 0);

        spec.code = &code;
        let package = Package::build(&spec).expect("a specification that the packager accepts");
        Self {
            shape,
            package,
            layout,
            table,
            feed,
            records,
            code_len,
        }
    }

    /// The scratch area of an application: 64 bytes into its stack, with
    /// room for a hash context, which then lies over two pages.
    fn scratch_of(layout: &Layout) -> u32 {
        let pages = layout.pages(SectionId::Stack, 1);
        pages[0] + 0x40
    }

    /// Where the records that say so make their calls: see
    /// [`Record`].
    pub fn scratch(&self) -> u32 {
        Self::scratch_of(&self.layout)
    }

    /// Guest memory before the run: the pages of the package.
    pub fn memory(&self) -> Memory {
        let pages = self
            .package
            .pages()
            .iter()
            .map(|page| (page.addr, page.data));
        Memory::new(self.layout, pages)
    }

    /// Where the guest starts: the program counter and the stack pointer.
    pub fn start(&self) -> (u32, u32) {
        let manifest = self.package.manifest();
        (manifest.pc, crate::memory::initial_sp(manifest))
    }
}

fn push32(code: &mut Vec<u8>, word: u32) {
    code.extend(word.to_le_bytes());
}

fn push16(code: &mut Vec<u8>, half: u16) {
    code.extend(half.to_le_bytes());
}

fn push_li(code: &mut Vec<u8>, rd: usize, value: u32) {
    for word in asm::li(rd, value) {
        push32(code, word);
    }
}

/// The address that `place` names: a page of `table` in the high byte,
/// an offset in the low one.
pub fn address(table: &[u32], place: u16) -> u32 {
    table[usize::from(place >> 8) % table.len()] | u32::from(place & 0xff)
}

/// The offset of a load or of a store that `p` names: from 512 bytes
/// below the base to 511 above.
fn offset(p: u16) -> i32 {
    i32::from(p & 0x3ff) - 0x200
}

/// The bit of [`Record::kind`] that puts the first address of a record
/// in the scratch area of the guest.
pub const SCRATCH: u8 = 0x80;

/// Appends the instructions of `record` to `code`: at most [`LONGEST`]
/// bytes. `scratch` is the address of the scratch area.
fn assemble(record: Record, table: &[u32], scratch: u32, code: &mut Vec<u8>) {
    let Record { regs, p, q, .. } = record;
    // Where a call, an update and a store into a context are made: three
    // records that are to meet at one address need one bit each, not
    // two equal bytes.
    let first = match record.kind & SCRATCH {
        0 => address(table, p),
        _ => scratch,
    };
    let low = REGISTERS[usize::from(regs & 15)];
    let high = REGISTERS[usize::from(regs >> 4)];
    let base = BASES[usize::from(regs & 7)];
    match record.kind & 15 {
        kind::LI_ADDR => push_li(code, base, address(table, p)),
        kind::LI_VALUE => push_li(code, low, value(q)),
        kind::LOAD => {
            let funct3 = [0, 1, 2, 4, 5][usize::from(q % 5)];
            push32(code, asm::load(funct3, high, base, offset(p)));
        }
        kind::STORE => push32(code, asm::store(u32::from(q % 3), high, base, offset(p))),
        kind::CALL => {
            let second = match regs & 0x10 {
                0 => value(q),
                _ => address(table, q),
            };
            push_li(code, reg::A0, first);
            push_li(code, reg::A1, second);
            call(code, NUMBERS[usize::from(regs & 15)]);
        }
        kind::UPDATE => {
            push_li(code, reg::A0, first);
            push_li(code, reg::A1, address(table, q));
            push_li(code, reg::A2, MESSAGES[usize::from(regs >> 4)]);
            call(code, number::KECCAK256_UPDATE);
        }
        kind::ECALL => call(code, NUMBERS[usize::from(regs & 15)]),
        kind::BRANCH => {
            let funct3 = [0, 1, 4, 5, 6, 7][usize::from(q % 6)];
            let offset = (i32::from(p & 0x3f) - 16) * 2;
            push32(code, asm::branch(funct3, low, high, offset));
        }
        kind::JUMP => {
            let link = usize::from(regs >> 7);
            let offset = (i32::from(p & 0x3f) - 16) * 2;
            match q % 5 {
                0 => push32(code, asm::jal(link, offset)),
                1 => push32(code, asm::jalr(link, base, offset)),
                2 => push16(code, asm::c_j(offset)),
                3 => push16(code, asm::c_jr(false, base as u16)),
                _ => push16(code, asm::c_jr(true, base as u16)),
            }
        }
        kind::OP => {
            let funct7 = [0, 1, 0x20][usize::from(q % 3)];
            let rs2 = REGISTERS[usize::from(p & 15)];
            let funct3 = u32::from(q >> 8 & 7);
            push32(code, asm::r_type(funct7, rs2, high, funct3, low, 0x33));
        }
        kind::OP_IMM => {
            let funct3 = u32::from(q & 7);
            push32(code, asm::i_type(i32::from(p), high, funct3, low, 0x13));
        }
        kind::MOVE => {
            let scale = [1, 4, 16][usize::from(q % 3)];
            let by = i32::from(p as u8 as i8) * scale;
            push32(code, asm::addi(base, base, by));
        }
        kind::RAW32 => push32(code, u32::from(p) | u32::from(q) << 16),
        kind::RAW16 => {
            // A half whose low bits are 11 starts a 32-bit instruction.
            let short = |half: u16| if half & 3 == 3 { half & !1 } else { half };
            push16(code, short(p));
            push16(code, short(q));
        }
        kind::C_MEM => {
            let (register, pointer) = (u16::from(regs & 7), u16::from(regs >> 4 & 7));
            let half = match q % 4 {
                0 => asm::c_mem(false, register, pointer, p),
                1 => asm::c_mem(true, register, pointer, p),
                2 => asm::c_lwsp(low as u16, p),
                _ => asm::c_swsp(low as u16, p),
            };
            push16(code, half);
        }
        _ => {
            let at = CONTEXT_OFFSETS[usize::from(regs & 7)];
            let width = if regs & 8 == 0 { 2 } else { 0 };
            push_li(code, reg::T2, first);
            push_li(code, reg::T1, value(q));
            push32(code, asm::store(width, reg::T1, reg::T2, at));
        }
    }
}

/// `t0 = number`, then `ecall`.
fn call(code: &mut Vec<u8>, number: u32) {
    // Every number of the table fits the immediate of `addi`, the last
    // one as -1.
    push32(code, asm::addi(reg::T0, reg::ZERO, number as i32));
    push32(code, asm::ECALL);
}

/// The second argument of a [call](kind::CALL): a value, or an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Second {
    /// A [value](value).
    Value(u32),
    /// An address of the table of the guest.
    Address(u32),
}

/// The records of a guest, written by what they do: for the seeds.
///
/// Each method appends one record, and panics if the record cannot say
/// what it is asked: an address that the table of the application does
/// not hold, a value that is near no limit, a register that the format
/// does not name.
pub struct Program {
    table: Vec<u32>,
    records: Vec<Record>,
}

impl Program {
    /// A guest of the application that `shape` chooses, with no record
    /// yet.
    pub fn new(shape: Shape) -> Self {
        let feed = Feed { seed: 0, plan: 0 };
        let guest = Guest::build(shape, 0, feed, &mut Input::new(&[]));
        Self {
            table: guest.table,
            records: Vec::new(),
        }
    }

    /// Makes the last record one whose first address is the scratch area
    /// of the guest.
    pub fn at_scratch(&mut self) -> &mut Self {
        let last = self.records.last_mut().expect("a record");
        last.kind |= SCRATCH;
        self
    }

    /// The input of the guest: `header`, then the records.
    pub fn input(&self, header: &[u8]) -> Vec<u8> {
        let records = self.records.iter().flat_map(|record| record.to_bytes());
        header.iter().copied().chain(records).collect()
    }

    fn place(&self, addr: u32) -> u16 {
        let page = crate::memory::page_of(addr);
        let index = self.table.iter().position(|other| *other == page);
        let index = index.unwrap_or_else(|| panic!("{addr:#x} is not in the table"));
        (index as u16) << 8 | (addr & 0xff) as u16
    }

    fn push(&mut self, kind: u8, regs: u8, p: u16, q: u16) -> &mut Self {
        self.records.push(Record { kind, regs, p, q });
        self
    }

    /// `base = addr`.
    pub fn address(&mut self, base: usize, addr: u32) -> &mut Self {
        let place = self.place(addr);
        self.push(kind::LI_ADDR, code_of(&BASES, base), place, 0)
    }

    /// `register = value`.
    pub fn value(&mut self, register: usize, value: u32) -> &mut Self {
        self.push(
            kind::LI_VALUE,
            code_of(&REGISTERS, register),
            0,
            value_code(value),
        )
    }

    /// A load of `rd` at `offset(base)`: `which` is 0 for `lb`, 1 for
    /// `lh`, 2 for `lw`, 3 for `lbu` and 4 for `lhu`.
    pub fn load(&mut self, which: u16, rd: usize, base: usize, offset: i32) -> &mut Self {
        let regs = code_of(&REGISTERS, rd) << 4 | code_of(&BASES, base);
        self.push(kind::LOAD, regs, (offset + 0x200) as u16, which)
    }

    /// A store of `rs2` at `offset(base)`: `which` is 0 for `sb`, 1 for
    /// `sh` and 2 for `sw`.
    pub fn store(&mut self, which: u16, rs2: usize, base: usize, offset: i32) -> &mut Self {
        let regs = code_of(&REGISTERS, rs2) << 4 | code_of(&BASES, base);
        self.push(kind::STORE, regs, (offset + 0x200) as u16, which)
    }

    /// The system call `number` with `a0 = addr` and `a1 = second`.
    pub fn call(&mut self, number: u32, addr: u32, second: Second) -> &mut Self {
        let regs = code_of(&NUMBERS, number);
        let place = self.place(addr);
        match second {
            Second::Value(value) => self.push(kind::CALL, regs, place, value_code(value)),
            Second::Address(other) => {
                let other = self.place(other);
                self.push(kind::CALL, regs | 0x10, place, other)
            }
        }
    }

    /// A Keccak-256 update of the context at `context` with the `size`
    /// bytes at `message`.
    pub fn update(&mut self, context: u32, message: u32, size: u32) -> &mut Self {
        let (context, message) = (self.place(context), self.place(message));
        self.push(
            kind::UPDATE,
            code_of(&MESSAGES, size) << 4,
            context,
            message,
        )
    }

    /// The system call `number` with the registers as they are.
    pub fn ecall(&mut self, number: u32) -> &mut Self {
        self.push(kind::ECALL, code_of(&NUMBERS, number), 0, 0)
    }

    /// A branch on `rs1` and `rs2` by `offset` bytes: `which` is 0 for
    /// `beq`, 1 for `bne`, 2 for `blt`, 3 for `bge`, 4 for `bltu` and 5
    /// for `bgeu`.
    pub fn branch(&mut self, which: u16, rs1: usize, rs2: usize, offset: i32) -> &mut Self {
        let regs = code_of(&REGISTERS, rs2) << 4 | code_of(&REGISTERS, rs1);
        self.push(kind::BRANCH, regs, (offset / 2 + 16) as u16, which)
    }

    /// A jump: `which` is 0 for `jal` by `offset` bytes, 1 for `jalr` to
    /// `offset(base)`, 2 for `c.j`, 3 for `c.jr base` and 4 for
    /// `c.jalr base`. The first two link `ra` if `link`.
    pub fn jump(&mut self, which: u16, link: bool, base: usize, offset: i32) -> &mut Self {
        let regs = u8::from(link) << 7 | code_of(&BASES, base);
        self.push(kind::JUMP, regs, (offset / 2 + 16) as u16, which)
    }

    /// `rd = rs1 + imm`, or the operation `funct3` of the immediates.
    pub fn op_imm(&mut self, funct3: u16, rd: usize, rs1: usize, imm: i32) -> &mut Self {
        let regs = code_of(&REGISTERS, rs1) << 4 | code_of(&REGISTERS, rd);
        self.push(kind::OP_IMM, regs, imm as u16 & 0xfff, funct3)
    }

    /// `base += by * scale`: `scale` is 1, 4 or 16.
    pub fn advance(&mut self, base: usize, by: i8, scale: i32) -> &mut Self {
        let which = code_of(&[1, 4, 16], scale);
        self.push(
            kind::MOVE,
            code_of(&BASES, base),
            u16::from(by as u8),
            which.into(),
        )
    }

    /// The 32 bits `word`, as an instruction.
    pub fn raw(&mut self, word: u32) -> &mut Self {
        self.push(kind::RAW32, 0, word as u16, (word >> 16) as u16)
    }

    /// Two 16-bit instructions.
    pub fn halves(&mut self, first: u16, second: u16) -> &mut Self {
        self.push(kind::RAW16, 0, first, second)
    }

    /// A store to the hash context at `context`: the word `value`, or its
    /// low byte if `byte`, at the offset number `field` of
    /// [`CONTEXT_OFFSETS`].
    pub fn poke(&mut self, context: u32, field: u8, byte: bool, value: u32) -> &mut Self {
        let place = self.place(context);
        self.push(
            kind::POKE,
            u8::from(byte) << 3 | field,
            place,
            value_code(value),
        )
    }
}

/// The index of `item` in `table`: what a record names it with.
fn code_of<T: PartialEq + core::fmt::Debug>(table: &[T], item: T) -> u8 {
    let index = table.iter().position(|other| *other == item);
    index.unwrap_or_else(|| panic!("{item:?} is not in {table:?}")) as u8
}
