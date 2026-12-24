// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! ELF files for the tests, written field by field: the host crate has
//! no guest to build. [`guest`] is a file as the linker of a guest
//! writes it, and the offsets of its fields are here for the tests that
//! spoil them.

// Each test binary uses a part of this module.
#![allow(dead_code)]

use vanadium_rs_host::elf::{PF_R, PF_W, PF_X};

/// Offsets of the fields of the ELF header.
pub mod header {
    pub const CLASS: usize = 4;
    pub const DATA: usize = 5;
    pub const TYPE: usize = 16;
    pub const MACHINE: usize = 18;
    pub const ENTRY: usize = 24;
    pub const PHOFF: usize = 28;
    pub const FLAGS: usize = 36;
    pub const PHENTSIZE: usize = 42;
    pub const PHNUM: usize = 44;
    /// Size of the header: the program headers follow it.
    pub const SIZE: usize = 52;
}

/// Offsets of the fields of a program header, from its start.
pub mod segment {
    pub const TYPE: usize = 0;
    pub const OFFSET: usize = 4;
    pub const VADDR: usize = 8;
    pub const FILESZ: usize = 16;
    pub const MEMSZ: usize = 20;
    pub const FLAGS: usize = 24;
    /// Size of a program header.
    pub const SIZE: usize = 32;
}

/// `p_type` of a loadable segment.
pub const PT_LOAD: u32 = 1;
/// `p_type` of the attributes that every RISC-V file has.
pub const PT_RISCV_ATTRIBUTES: u32 = 0x7000_0003;

/// A program header: the fields that a loader reads.
#[derive(Clone, Copy)]
pub struct ProgramHeader {
    pub kind: u32,
    pub offset: u32,
    pub addr: u32,
    pub file_size: u32,
    pub mem_size: u32,
    pub flags: u32,
}

/// An executable RISC-V file of 32 bits: its header, `headers`, then
/// `body` from the offset [`BODY`] on.
pub fn file(entry: u32, headers: &[ProgramHeader], body: &[u8]) -> Vec<u8> {
    let mut file = vec![0; header::SIZE];
    file[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    set_u16(&mut file, header::TYPE, 2); // ET_EXEC
    set_u16(&mut file, header::MACHINE, 243); // EM_RISCV
    set_u32(&mut file, 20, 1); // e_version
    set_u32(&mut file, header::ENTRY, entry);
    set_u32(&mut file, header::PHOFF, header::SIZE as u32);
    set_u32(&mut file, header::FLAGS, 1); // compressed instructions, soft-float ABI
    set_u16(&mut file, 40, header::SIZE as u16); // e_ehsize
    set_u16(&mut file, header::PHENTSIZE, segment::SIZE as u16);
    set_u16(&mut file, header::PHNUM, headers.len() as u16);
    for header in headers {
        let words = [
            header.kind,
            header.offset,
            header.addr,
            header.addr, // p_paddr
            header.file_size,
            header.mem_size,
            header.flags,
            0x1000, // p_align
        ];
        for word in words {
            file.extend(word.to_le_bytes());
        }
    }
    assert!(file.len() <= BODY as usize, "too many program headers");
    file.resize(BODY as usize, 0);
    file.extend(body);
    file
}

/// Where the bytes of the segments start in a file of [`file`].
pub const BODY: u32 = 0x100;

/// Where the code of [`guest`] is loaded.
pub const CODE_ADDR: u32 = 0x0001_0000;
/// Where the data of [`guest`] is loaded.
pub const DATA_ADDR: u32 = 0x0002_0000;
/// The code that [`guest`] exits with.
pub const EXIT_CODE: u32 = 7;
/// The index of the program header of the code of [`guest`], and of its
/// data.
pub const CODE_HEADER: usize = 0;
pub const DATA_HEADER: usize = 2;

/// The code of [`guest`]: two pages. The program exits with
/// [`EXIT_CODE`]; what follows it is never run.
pub fn guest_code() -> Vec<u8> {
    let program: [u32; 3] = [
        0x0020_0293,                     // li t0, 2: the exit call
        0x0000_0513 | (EXIT_CODE << 20), // li a0, 7
        0x0000_0073,                     // ecall
    ];
    let mut code: Vec<u8> = program.iter().flat_map(|word| word.to_le_bytes()).collect();
    code.extend((code.len()..512).map(|i| (i * 5 + i / 256) as u8));
    code
}

/// The initialized data of [`guest`]: one page.
pub fn guest_data() -> Vec<u8> {
    (0..256).map(|i| (i * 3 + 1) as u8).collect()
}

/// The size of the data of [`guest`] in memory: its page of initialized
/// data, and three of zeroed memory.
pub const DATA_MEM_SIZE: u32 = 0x400;

/// The file of a guest, as the linker script of the SDK has it made: a
/// code segment, the attributes, which are not loaded, and a data
/// segment that is larger in memory than in the file.
pub fn guest() -> Vec<u8> {
    let code = guest_code();
    let data = guest_data();
    let headers = [
        ProgramHeader {
            kind: PT_LOAD,
            offset: BODY,
            addr: CODE_ADDR,
            file_size: code.len() as u32,
            mem_size: code.len() as u32,
            flags: PF_R | PF_X,
        },
        ProgramHeader {
            kind: PT_RISCV_ATTRIBUTES,
            offset: 0x80,
            addr: 0,
            file_size: 0x36,
            mem_size: 0x36,
            flags: PF_R,
        },
        ProgramHeader {
            kind: PT_LOAD,
            offset: BODY + code.len() as u32,
            addr: DATA_ADDR,
            file_size: data.len() as u32,
            mem_size: DATA_MEM_SIZE,
            flags: PF_R | PF_W,
        },
    ];
    let mut body = code;
    body.extend(data);
    file(CODE_ADDR, &headers, &body)
}

/// A guest without data: the code segment of [`guest`], alone.
pub fn guest_without_data() -> Vec<u8> {
    let code = guest_code();
    let headers = [ProgramHeader {
        kind: PT_LOAD,
        offset: BODY,
        addr: CODE_ADDR,
        file_size: code.len() as u32,
        mem_size: code.len() as u32,
        flags: PF_R | PF_X,
    }];
    file(CODE_ADDR, &headers, &code)
}

/// Where the field `field` of the program header `index` is in a file.
pub fn segment_field(index: usize, field: usize) -> usize {
    header::SIZE + index * segment::SIZE + field
}

pub fn set_u16(file: &mut [u8], at: usize, value: u16) {
    file[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn set_u32(file: &mut [u8], at: usize, value: u32) {
    file[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn get_u32(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().unwrap())
}

/// `p_type` of the stack flags that the GNU linker writes: not loaded.
pub const PT_GNU_STACK: u32 = 0x6474_e551;

/// A loadable segment, as a test writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// Where it is loaded.
    pub addr: u32,
    /// Its bytes in the file.
    pub bytes: Vec<u8>,
    /// Its size in memory.
    pub mem_size: u32,
    /// Its flags.
    pub flags: u32,
}

impl Loaded {
    /// A segment of code: all of it in the file.
    pub fn code(addr: u32, bytes: Vec<u8>) -> Self {
        let mem_size = bytes.len() as u32;
        Self {
            addr,
            bytes,
            mem_size,
            flags: PF_R | PF_X,
        }
    }

    /// A segment of data: `bytes` in the file, and zeroed memory up to
    /// `mem_size`.
    pub fn data(addr: u32, bytes: Vec<u8>, mem_size: u32) -> Self {
        Self {
            addr,
            bytes,
            mem_size,
            flags: PF_R | PF_W,
        }
    }
}

/// The file that loads `segments`, in this order, with the two program
/// headers that are not loaded and that the file of a C guest has: the
/// attributes first, the stack flags last. The bytes of the segments
/// follow each other from [`BODY`] on, whatever their addresses.
pub fn file_of(entry: u32, segments: &[Loaded]) -> Vec<u8> {
    let mut headers = vec![ProgramHeader {
        kind: PT_RISCV_ATTRIBUTES,
        offset: 0x80,
        addr: 0,
        file_size: 0x36,
        mem_size: 0,
        flags: PF_R,
    }];
    let mut body = Vec::new();
    for segment in segments {
        headers.push(ProgramHeader {
            kind: PT_LOAD,
            offset: BODY + body.len() as u32,
            addr: segment.addr,
            file_size: segment.bytes.len() as u32,
            mem_size: segment.mem_size,
            flags: segment.flags,
        });
        body.extend(&segment.bytes);
    }
    headers.push(ProgramHeader {
        kind: PT_GNU_STACK,
        offset: 0,
        addr: 0,
        file_size: 0,
        mem_size: 0,
        flags: PF_R | PF_W,
    });
    file(entry, &headers, &body)
}

/// RV32I instructions, encoded from the tables of the specification:
/// what the guests of the tests are written with.
pub mod asm {
    /// The registers that the guests use.
    pub const ZERO: u32 = 0;
    pub const T0: u32 = 5;
    pub const S0: u32 = 8;
    pub const A0: u32 = 10;
    pub const A1: u32 = 11;
    pub const A2: u32 = 12;
    pub const A3: u32 = 13;
    pub const A4: u32 = 14;
    pub const A5: u32 = 15;
    pub const A6: u32 = 16;

    /// The number of the system call that exits, and of the one that
    /// sends: what a guest puts in `t0`.
    pub const CALL_EXIT: i32 = 2;
    pub const CALL_SEND: i32 = 20;

    /// `ecall`
    pub const ECALL: u32 = 0x0000_0073;

    /// An instruction of the I format. The immediate is 12 bits, signed.
    fn i(imm: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
        assert!((-2048..2048).contains(&imm), "{imm}");
        (imm as u32 & 0xfff) << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode
    }

    /// An instruction of the S format.
    fn s(imm: i32, rs2: u32, rs1: u32, funct3: u32) -> u32 {
        assert!((-2048..2048).contains(&imm), "{imm}");
        let imm = imm as u32 & 0xfff;
        (imm >> 5) << 25 | rs2 << 20 | rs1 << 15 | funct3 << 12 | (imm & 0x1f) << 7 | 0x23
    }

    /// `addi rd, rs1, imm`
    pub fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
        i(imm, rs1, 0, rd, 0x13)
    }

    /// `li rd, imm`, for an immediate of 12 bits.
    pub fn li(rd: u32, imm: i32) -> u32 {
        addi(rd, ZERO, imm)
    }

    /// `lw rd, imm(rs1)`
    pub fn lw(rd: u32, rs1: u32, imm: i32) -> u32 {
        i(imm, rs1, 2, rd, 0x03)
    }

    /// `lbu rd, imm(rs1)`
    pub fn lbu(rd: u32, rs1: u32, imm: i32) -> u32 {
        i(imm, rs1, 4, rd, 0x03)
    }

    /// `sw rs2, imm(rs1)`
    pub fn sw(rs2: u32, rs1: u32, imm: i32) -> u32 {
        s(imm, rs2, rs1, 2)
    }

    /// `sb rs2, imm(rs1)`
    pub fn sb(rs2: u32, rs1: u32, imm: i32) -> u32 {
        s(imm, rs2, rs1, 0)
    }

    /// `add rd, rs1, rs2`
    pub fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
        rs2 << 20 | rs1 << 15 | rd << 7 | 0x33
    }

    /// The two instructions that load `value` in `rd`: `lui`, then
    /// `addi`.
    pub fn la(rd: u32, value: u32) -> [u32; 2] {
        let high = value.wrapping_add(0x800) >> 12;
        let low = value.wrapping_sub(high << 12) as i32;
        [high << 12 | rd << 7 | 0x37, addi(rd, rd, low)]
    }
}

/// A guest that is not laid out in pages, as the default script of a
/// linker lays out a guest of upstream's C SDK: its code and its data
/// start and end inside pages, and its data is larger in memory than in
/// the file.
///
/// It is written for paged memory. It reads the bytes around its data
/// segment in the pages of that segment, which have to be zero, adds
/// them to the first word of its data, stores the sum in its zeroed
/// memory and a byte of it on each side of the segment, sends eight
/// bytes that end with the sum, and exits with [`EXIT_CODE`](Self::EXIT_CODE).
pub struct PageGuest;

impl PageGuest {
    /// Where the code is loaded: 0xb6 bytes into its first page, so that
    /// the instruction at 0x100fe is in two pages.
    pub const CODE_ADDR: u32 = 0x0001_00b6;
    /// The first instruction: the code starts with a word that is not
    /// one.
    pub const ENTRY: u32 = Self::CODE_ADDR + 4;
    /// Where the data is loaded: 0xe0 bytes into the page at 0x11100.
    pub const DATA_ADDR: u32 = 0x0001_11e0;
    /// The bytes of the data in the file: they end at 0x11210, in a
    /// second page.
    pub const DATA_FILE_SIZE: u32 = 0x30;
    /// The size of the data in memory: it ends at 0x11414, in a fourth
    /// page.
    pub const DATA_MEM_SIZE: u32 = 0x234;
    /// The pages of the code, and those of the data: where each section
    /// has to start and to end.
    pub const CODE_PAGES: (u32, u32) = (0x0001_0000, 0x0001_0200);
    pub const DATA_PAGES: (u32, u32) = (0x0001_1100, 0x0001_1500);
    /// Where the initialized data ends: after the second page of the
    /// data.
    pub const BSS: u32 = 0x0001_1300;
    /// What the guest exits with: twice the first byte of its data, read
    /// back from the two bytes that it stored around its segment.
    pub const EXIT_CODE: u32 = 84;
    /// What the guest sends: the last word of its data in the file, then
    /// the first one, which is the sum when the bytes that had to be
    /// zero were.
    pub const SENT: [u8; 8] = [0x06, 0x0b, 0x10, 0x15, 0x2a, 0x2f, 0x34, 0x39];

    /// The code: a word of zeros, then the program.
    pub fn code() -> Vec<u8> {
        use asm::*;
        // From the address of the data: the byte before the segment,
        // the first word after the bytes of the file, the last word of
        // the segment, and the last byte of its last page.
        let (before, zeroed, last, after) = (-1, 0x30, 0x230, 0x31f);
        let [high, low] = la(S0, Self::DATA_ADDR);
        let program = [
            high,
            low,
            lw(A2, S0, 0),
            lbu(A3, S0, before),
            lw(A4, S0, zeroed),
            lw(A5, S0, last),
            lbu(A6, S0, after),
            add(A2, A2, A3),
            add(A2, A2, A4),
            add(A2, A2, A5),
            add(A2, A2, A6),
            sw(A2, S0, zeroed),
            sw(A2, S0, last),
            sb(A2, S0, before),
            sb(A2, S0, after),
            // Send the eight bytes that end with the word stored after
            // the bytes of the file.
            addi(A0, S0, zeroed - 4),
            li(A1, 8),
            li(T0, CALL_SEND),
            ECALL,
            lbu(A0, S0, after),
            lbu(A1, S0, before),
            add(A0, A0, A1),
            li(T0, CALL_EXIT),
            ECALL,
        ];
        let mut code = vec![0; 4];
        code.extend(program.iter().flat_map(|word| word.to_le_bytes()));
        code
    }

    /// The bytes of the data in the file.
    pub fn data() -> Vec<u8> {
        (0..Self::DATA_FILE_SIZE)
            .map(|i| (i * 5 + 42) as u8)
            .collect()
    }

    /// The two segments.
    pub fn segments() -> [Loaded; 2] {
        [
            Loaded::code(Self::CODE_ADDR, Self::code()),
            Loaded::data(Self::DATA_ADDR, Self::data(), Self::DATA_MEM_SIZE),
        ]
    }

    /// The file.
    pub fn file() -> Vec<u8> {
        file_of(Self::ENTRY, &Self::segments())
    }
}
