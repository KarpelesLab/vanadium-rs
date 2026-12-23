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
