// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A minimal loader of ELF files: the entry point and the loadable
//! segments of a 32-bit, little-endian RISC-V file. Sections, symbols and
//! relocations are not read.

use std::fmt;

/// Flag of a segment: executable.
pub const PF_X: u32 = 1;
/// Flag of a segment: writable.
pub const PF_W: u32 = 2;
/// Flag of a segment: readable.
pub const PF_R: u32 = 4;

/// `e_machine` of RISC-V.
const EM_RISCV: u16 = 243;
/// `p_type` of a loadable segment.
const PT_LOAD: u32 = 1;
/// Size of a program header of a 32-bit file.
const PHDR_SIZE: usize = 32;

/// Why a file was not loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// The file ends before a header, or before the bytes of a segment.
    Truncated,
    /// The file does not start with the ELF magic.
    NotElf,
    /// Not a 32-bit little-endian file.
    NotElf32Le,
    /// Not a RISC-V file.
    NotRiscV,
    /// A program header is smaller than the 32 bytes of a 32-bit one.
    ProgramHeaderSize,
    /// A segment is larger in the file than in memory, or does not fit in
    /// the address space.
    SegmentSize,
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "the file is truncated",
            Self::NotElf => "not an ELF file",
            Self::NotElf32Le => "not a 32-bit little-endian ELF file",
            Self::NotRiscV => "not a RISC-V ELF file",
            Self::ProgramHeaderSize => "program headers of an unexpected size",
            Self::SegmentSize => "a segment with impossible sizes",
        })
    }
}

impl std::error::Error for ElfError {}

/// A loadable segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Address of its first byte in guest memory.
    pub addr: u32,
    /// Its flags: [`PF_R`], [`PF_W`], [`PF_X`].
    pub flags: u32,
    /// Its bytes in the file.
    pub data: Vec<u8>,
    /// Its size in memory: at least that of `data`. The rest is zero.
    pub mem_size: u32,
}

/// What an ELF file says to load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// Address of the first instruction.
    pub entry: u32,
    /// The loadable segments, in the order of the file.
    pub segments: Vec<Segment>,
}

/// The `N` bytes at `offset`.
fn bytes<const N: usize>(file: &[u8], offset: usize) -> Result<[u8; N], ElfError> {
    let end = offset.checked_add(N).ok_or(ElfError::Truncated)?;
    let slice = file.get(offset..end).ok_or(ElfError::Truncated)?;
    Ok(slice.try_into().expect("N bytes"))
}

fn u16_at(file: &[u8], offset: usize) -> Result<u16, ElfError> {
    bytes(file, offset).map(u16::from_le_bytes)
}

fn u32_at(file: &[u8], offset: usize) -> Result<u32, ElfError> {
    bytes(file, offset).map(u32::from_le_bytes)
}

impl Image {
    /// Reads the headers of `file` and copies its loadable segments.
    pub fn parse(file: &[u8]) -> Result<Self, ElfError> {
        let ident: [u8; 6] = bytes(file, 0)?;
        if ident[..4] != *b"\x7fELF" {
            return Err(ElfError::NotElf);
        }
        // EI_CLASS: 32 bits. EI_DATA: little-endian.
        if ident[4] != 1 || ident[5] != 1 {
            return Err(ElfError::NotElf32Le);
        }
        if u16_at(file, 18)? != EM_RISCV {
            return Err(ElfError::NotRiscV);
        }
        let entry = u32_at(file, 24)?;
        let phoff = u32_at(file, 28)? as usize;
        let phentsize = usize::from(u16_at(file, 42)?);
        let phnum = usize::from(u16_at(file, 44)?);
        if phnum > 0 && phentsize < PHDR_SIZE {
            return Err(ElfError::ProgramHeaderSize);
        }

        let mut segments = Vec::new();
        for index in 0..phnum {
            let header = phoff
                .checked_add(index * phentsize)
                .ok_or(ElfError::Truncated)?;
            if u32_at(file, header)? != PT_LOAD {
                continue;
            }
            let offset = u32_at(file, header + 4)? as usize;
            let addr = u32_at(file, header + 8)?;
            let file_size = u32_at(file, header + 16)?;
            let mem_size = u32_at(file, header + 20)?;
            let flags = u32_at(file, header + 24)?;
            if file_size > mem_size || addr.checked_add(mem_size).is_none() {
                return Err(ElfError::SegmentSize);
            }
            let end = offset
                .checked_add(file_size as usize)
                .ok_or(ElfError::Truncated)?;
            let data = file.get(offset..end).ok_or(ElfError::Truncated)?.to_vec();
            segments.push(Segment {
                addr,
                flags,
                data,
                mem_size,
            });
        }
        Ok(Self { entry, segments })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ELF file with one segment of each kind: 4 bytes of code, and 2
    /// bytes of data that take 8 in memory. A third program header is not
    /// loadable.
    fn file() -> Vec<u8> {
        let mut file = vec![0; 52 + 3 * 32];
        file[..6].copy_from_slice(b"\x7fELF\x01\x01");
        file[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        file[24..28].copy_from_slice(&0x1_0000u32.to_le_bytes());
        file[28..32].copy_from_slice(&52u32.to_le_bytes());
        file[42..44].copy_from_slice(&32u16.to_le_bytes());
        file[44..46].copy_from_slice(&3u16.to_le_bytes());
        let headers: [[u32; 8]; 3] = [
            // type, offset, vaddr, paddr, filesz, memsz, flags, align
            [PT_LOAD, 148, 0x1_0000, 0, 4, 4, PF_R | PF_X, 4],
            [0x7000_0003, 0, 0, 0, 0, 0, PF_R, 1],
            [PT_LOAD, 152, 0x1_0100, 0, 2, 8, PF_R | PF_W, 4],
        ];
        for (header, at) in headers.iter().zip((52..).step_by(32)) {
            for (word, at) in header.iter().zip((at..).step_by(4)) {
                file[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        file.extend_from_slice(&[0x73, 0, 0, 0, 0xaa, 0xbb]);
        file
    }

    #[test]
    fn loadable_segments() {
        let image = Image::parse(&file()).unwrap();
        assert_eq!(image.entry, 0x1_0000);
        assert_eq!(
            image.segments,
            [
                Segment {
                    addr: 0x1_0000,
                    flags: PF_R | PF_X,
                    data: vec![0x73, 0, 0, 0],
                    mem_size: 4,
                },
                Segment {
                    addr: 0x1_0100,
                    flags: PF_R | PF_W,
                    data: vec![0xaa, 0xbb],
                    mem_size: 8,
                },
            ]
        );
    }

    #[test]
    fn refusals() {
        let good = file();
        assert_eq!(Image::parse(&[]), Err(ElfError::Truncated));
        assert_eq!(Image::parse(b"\x7fELG\x01\x01"), Err(ElfError::NotElf));

        let mut bad = good.clone();
        bad[4] = 2;
        assert_eq!(Image::parse(&bad), Err(ElfError::NotElf32Le));

        let mut bad = good.clone();
        bad[18] = 62;
        assert_eq!(Image::parse(&bad), Err(ElfError::NotRiscV));

        let mut bad = good.clone();
        bad[42] = 16;
        assert_eq!(Image::parse(&bad), Err(ElfError::ProgramHeaderSize));

        // The bytes of the last segment are cut.
        let bad = &good[..good.len() - 1];
        assert_eq!(Image::parse(bad), Err(ElfError::Truncated));
        // The program headers are cut.
        assert_eq!(Image::parse(&good[..100]), Err(ElfError::Truncated));

        // More bytes in the file than in memory.
        let mut bad = good.clone();
        bad[52 + 20] = 3;
        assert_eq!(Image::parse(&bad), Err(ElfError::SegmentSize));

        // A segment that wraps around the address space.
        let mut bad = good;
        bad[52 + 8..52 + 12].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        assert_eq!(Image::parse(&bad), Err(ElfError::SegmentSize));
    }
}
