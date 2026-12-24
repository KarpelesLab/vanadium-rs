// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The loader of ELF files on whole files: what it takes from a file as
//! a linker writes it, each way a file can be wrong, and that no file
//! makes it panic, however it is cut or changed. What it accepts goes on
//! to the packager and to a device.
//!
//! A file need not be laid out in pages. The second half of this file
//! is about the pages that the packager makes of one that is not: they
//! are compared with a plain model of guest memory, [`Model`], in which
//! a byte is the byte that the file has for its address, or zero, and a
//! guest that depends on them runs on the VM to its exit.

mod elf_file;

use std::collections::BTreeSet;

use elf_file::{
    BODY, CODE_ADDR, CODE_HEADER, DATA_ADDR, DATA_HEADER, DATA_MEM_SIZE, Loaded, PT_LOAD,
    PageGuest, ProgramHeader, file_of, get_u32, guest, guest_code, guest_data, guest_without_data,
    header, segment, segment_field, set_u16, set_u32,
};
use glitchshield::{FlowSig, GsBool};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::Outcome;
use vanadium_rs::pager::{Pager, PagerError};
use vanadium_rs::vm::Vm;
use vanadium_rs::wire::Section;
use vanadium_rs_host::elf::{
    self, ElfError, Image, ImageError, Options, PF_R, PF_W, PF_X, PackageError, Segment,
};
use vanadium_rs_host::package::Package;
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::server::PageServer;

/// Why the file is not loaded.
fn why(file: &[u8]) -> ElfError {
    Image::parse(file).unwrap_err()
}

/// The guest with one 16-bit field of its header changed.
fn with_u16(at: usize, value: u16) -> Vec<u8> {
    let mut file = guest();
    set_u16(&mut file, at, value);
    file
}

/// The guest with one 32-bit field changed.
fn with_u32(at: usize, value: u32) -> Vec<u8> {
    let mut file = guest();
    set_u32(&mut file, at, value);
    file
}

#[test]
fn the_loader_finds_the_entry_point_and_the_segments() {
    let file = guest();
    let image = Image::parse(&file).unwrap();
    assert_eq!(image.entry, CODE_ADDR);
    assert_eq!(
        image.segments,
        [
            Segment {
                addr: CODE_ADDR,
                flags: PF_R | PF_X,
                data: &guest_code(),
                mem_size: 512,
            },
            Segment {
                addr: DATA_ADDR,
                flags: PF_R | PF_W,
                data: &guest_data(),
                mem_size: DATA_MEM_SIZE,
            },
        ]
    );
    // The bytes are those of the file, not a copy.
    assert!(std::ptr::eq(
        image.segments[0].data.as_ptr(),
        &file[BODY as usize]
    ));

    let file = guest_without_data();
    let image = Image::parse(&file).unwrap();
    assert_eq!(image.segments.len(), 1);
}

#[test]
fn a_file_that_is_not_an_elf_file_is_refused() {
    assert_eq!(why(&[]), ElfError::NotElf);
    assert_eq!(why(b"\x7fEL"), ElfError::NotElf);
    assert_eq!(why(b"\x7fELG\x01\x01"), ElfError::NotElf);
    assert_eq!(why(b"#!/bin/sh\necho not a guest\n"), ElfError::NotElf);
    let mut file = guest();
    file[0] = 0;
    assert_eq!(why(&file), ElfError::NotElf);
}

#[test]
fn a_file_for_another_machine_is_refused() {
    let mut file = guest();
    file[header::CLASS] = 2;
    assert_eq!(why(&file), ElfError::NotElf32);
    let mut file = guest();
    file[header::DATA] = 2;
    assert_eq!(why(&file), ElfError::NotLittleEndian);
    // Of another kind and for another machine: what is wrong first in
    // the file is what is said.
    file[header::CLASS] = 0;
    assert_eq!(why(&file), ElfError::NotElf32);

    // x86-64, ARM, and RISC-V with its two bytes exchanged.
    for machine in [62, 40, 0xf300] {
        assert_eq!(
            why(&with_u16(header::MACHINE, machine)),
            ElfError::NotRiscV(machine)
        );
    }
    // The single-float, double-float and quad-float ABIs.
    for abi in [2, 4, 6] {
        assert_eq!(why(&with_u32(header::FLAGS, 1 | abi)), ElfError::FloatAbi);
    }
    // The other flags are not read: no compressed instructions, RV32E.
    for flags in [0, 8, 9] {
        assert!(Image::parse(&with_u32(header::FLAGS, flags)).is_ok());
    }
}

#[test]
fn a_file_that_is_not_an_executable_is_refused() {
    // None, an object file, a shared object or a position-independent
    // executable, a core file.
    for kind in [0, 1, 3, 4, 0xffff] {
        assert_eq!(
            why(&with_u16(header::TYPE, kind)),
            ElfError::NotExecutable(kind)
        );
    }
    // A program header of the dynamic linker: PT_DYNAMIC, PT_INTERP.
    for kind in [2, 3] {
        let file = with_u32(segment_field(1, segment::TYPE), kind);
        assert_eq!(why(&file), ElfError::Dynamic);
    }
    // The other kinds are not loaded and not read: a note, the stack
    // flags of GNU, and a kind that nothing defines.
    for kind in [0, 4, 0x6474_e551, 0x1234_5678] {
        let file = with_u32(segment_field(1, segment::TYPE), kind);
        assert_eq!(Image::parse(&file).unwrap().segments.len(), 2);
    }
}

#[test]
fn headers_that_are_not_in_the_file_are_refused() {
    let file = guest();
    // The header of the file is 52 bytes long.
    assert_eq!(why(&file[..4]), ElfError::TruncatedHeader);
    assert_eq!(why(&file[..5]), ElfError::TruncatedHeader);
    assert_eq!(why(&file[..51]), ElfError::TruncatedHeader);
    // Then come three program headers of 32 bytes.
    for len in [52, 53, 84, 147] {
        assert_eq!(why(&file[..len]), ElfError::TruncatedProgramHeaders);
    }
    assert_ne!(why(&file[..148]), ElfError::TruncatedProgramHeaders);

    // A table that starts at the end of the file, after it, and at the
    // end of the address space.
    for offset in [file.len() as u32 - 95, file.len() as u32, 0xffff_ffe0] {
        assert_eq!(
            why(&with_u32(header::PHOFF, offset)),
            ElfError::TruncatedProgramHeaders
        );
    }
    // More headers than the file has room for.
    assert_eq!(
        why(&with_u16(header::PHNUM, 0xfffe)),
        ElfError::TruncatedProgramHeaders
    );
    assert_eq!(
        why(&with_u16(header::PHNUM, 0xffff)),
        ElfError::ProgramHeaderCount
    );

    for size in [0, 16, 31, 33, 56] {
        assert_eq!(
            why(&with_u16(header::PHENTSIZE, size)),
            ElfError::ProgramHeaderSize(size)
        );
    }
}

#[test]
fn a_file_without_program_headers_loads_nothing() {
    let mut file = with_u16(header::PHNUM, 0);
    assert_eq!(Image::parse(&file).unwrap().segments, []);
    // Nothing is read of a table of no entry: neither where it is nor
    // the size of its entries.
    set_u32(&mut file, header::PHOFF, 0xffff_ffff);
    set_u16(&mut file, header::PHENTSIZE, 0);
    let image = Image::parse(&file).unwrap();
    assert_eq!(image.segments, []);
    assert_eq!(
        image.layout(&Options::default()).map(|_| ()),
        Err(ImageError::NoCode)
    );
    // The header alone is such a file.
    assert_eq!(Image::parse(&file[..52]).unwrap().segments, []);
}

#[test]
fn segments_that_are_not_in_the_file_are_refused() {
    let file = guest();
    let size = file.len() as u32;
    // The data is at the end of the file: one byte less cuts it.
    assert_eq!(
        why(&file[..file.len() - 1]),
        ElfError::TruncatedSegment(DATA_HEADER)
    );
    // The code ends where the data starts.
    assert_eq!(
        why(&file[..(BODY + 511) as usize]),
        ElfError::TruncatedSegment(CODE_HEADER)
    );
    assert_eq!(
        why(&file[..(BODY + 512) as usize]),
        ElfError::TruncatedSegment(DATA_HEADER)
    );

    let offset = segment_field(DATA_HEADER, segment::OFFSET);
    for bad in [size - 255, size, 0xffff_ff00, 0xffff_ffff] {
        assert_eq!(
            why(&with_u32(offset, bad)),
            ElfError::TruncatedSegment(DATA_HEADER)
        );
    }
    // Anywhere in the file will do, the header included.
    assert!(Image::parse(&with_u32(offset, 0)).is_ok());
    assert!(Image::parse(&with_u32(offset, size - 256)).is_ok());
}

#[test]
fn segments_of_impossible_sizes_are_refused() {
    let file_size = segment_field(DATA_HEADER, segment::FILESZ);
    let mem_size = segment_field(DATA_HEADER, segment::MEMSZ);
    let addr = segment_field(DATA_HEADER, segment::VADDR);

    // More bytes in the file than in memory.
    assert_eq!(
        why(&with_u32(mem_size, 255)),
        ElfError::SegmentSize(DATA_HEADER)
    );
    assert_eq!(
        why(&with_u32(file_size, DATA_MEM_SIZE + 1)),
        ElfError::SegmentSize(DATA_HEADER)
    );
    // A segment that ends above the last address.
    assert_eq!(
        why(&with_u32(addr, 0xffff_fc01)),
        ElfError::SegmentSize(DATA_HEADER)
    );
    assert_eq!(
        why(&with_u32(mem_size, 0xfffe_0001)),
        ElfError::SegmentSize(DATA_HEADER)
    );
    assert!(Image::parse(&with_u32(addr, 0xffff_fbff)).is_ok());
    assert!(Image::parse(&with_u32(mem_size, 0xfffd_ffff)).is_ok());
    // The sizes are judged before the bytes are looked for.
    let mut file = with_u32(file_size, 0xffff_ffff);
    set_u32(&mut file, mem_size, 0x1000);
    assert_eq!(why(&file), ElfError::SegmentSize(DATA_HEADER));

    // The first segment that is wrong is the one that is named.
    let mut file = guest();
    set_u32(&mut file, segment_field(CODE_HEADER, segment::MEMSZ), 4);
    set_u32(&mut file, mem_size, 4);
    assert_eq!(why(&file), ElfError::SegmentSize(CODE_HEADER));
}

/// The loader says what the file loads, not whether it is an
/// application: segments in any order, of any flags, one over the other.
#[test]
fn the_loader_does_not_judge_the_layout() {
    let load = |addr, flags| ProgramHeader {
        kind: PT_LOAD,
        offset: BODY,
        addr,
        file_size: 4,
        mem_size: 8,
        flags,
    };
    let headers = [
        load(0x3000, PF_R | PF_W),
        load(0x1000, PF_R | PF_W | PF_X),
        load(0x1004, PF_R),
        load(0x1000, 0),
        load(0, 0xffff_ffff),
    ];
    let file = elf_file::file(0xffff_ffff, &headers, &[1, 2, 3, 4]);
    let image = Image::parse(&file).unwrap();
    assert_eq!(image.entry, 0xffff_ffff);
    let loaded: Vec<(u32, u32)> = image
        .segments
        .iter()
        .map(|segment| (segment.addr, segment.flags))
        .collect();
    assert_eq!(
        loaded,
        [
            (0x3000, 6),
            (0x1000, 7),
            (0x1004, 4),
            (0x1000, 0),
            (0, 0xffff_ffff)
        ]
    );
    assert!(image.segments.iter().all(|s| s.data == [1, 2, 3, 4]));
    assert!(image.layout(&Options::default()).is_err());
}

#[test]
fn the_file_of_a_guest_becomes_a_package() {
    let file = guest();
    let options = Options {
        name: Some("guest"),
        version: Some("1.0"),
        ..Options::default()
    };
    let package = elf::package(&file, &options).unwrap();
    let manifest = package.manifest();
    assert_eq!(&manifest.name[..6], b"guest\0");
    assert_eq!(&manifest.version[..4], b"1.0\0");
    assert_eq!(manifest.pc, CODE_ADDR);
    assert_eq!(manifest.code, Section::new(0x1_0000, 0x1_0200));
    assert_eq!(manifest.data, Section::new(0x2_0000, 0x2_0400));
    assert_eq!(manifest.bss, 0x2_0100);
    assert_eq!(manifest.stack, Section::new(0x7fff_0000, 0x8000_0000));
    assert_eq!(manifest.tree_size, 1);

    // The pages are the bytes of the file.
    let mut bytes = guest_code();
    bytes.extend(guest_data());
    let pages: Vec<u8> = package.pages().iter().flat_map(|page| page.data).collect();
    assert_eq!(pages, bytes);
    let addrs: Vec<u32> = package.pages().iter().map(|page| page.addr).collect();
    assert_eq!(addrs, [0x1_0000, 0x1_0100, 0x2_0000]);

    // The same as the three steps and the packager.
    let image = Image::parse(&file).unwrap();
    let layout = image.layout(&options).unwrap();
    let stepwise = Package::build(&layout.spec()).unwrap();
    assert_eq!(stepwise.manifest(), manifest);
    assert_eq!(stepwise.signature(), package.signature());
    assert_eq!(stepwise.pages(), package.pages());

    // Each step refuses for itself.
    assert_eq!(
        elf::package(&file[..100], &options).unwrap_err(),
        PackageError::Elf(ElfError::TruncatedProgramHeaders)
    );
    let odd = with_u32(header::ENTRY, CODE_ADDR + 1);
    assert_eq!(
        elf::package(&odd, &options).unwrap_err(),
        PackageError::Image(ImageError::EntryOdd)
    );
}

/// The device of a package: its page server, and a pager that is
/// started on it.
struct Device {
    platform: SoftwarePlatform<PageServer>,
    pager: Pager,
}

impl Device {
    /// Starts a device on `package`: the pager verifies the signature of
    /// the manifest and accepts its sections.
    fn start(package: Package) -> Self {
        let signature = *package.signature();
        let pc = package.manifest().pc;
        let server = PageServer::new(package);
        let mut platform = SoftwarePlatform::with_test_keys(server).with_deterministic_random(1);
        let mut pager = Pager::new();
        let start = pager
            .start(&mut platform, &signature, &mut FlowSig::new())
            .expect("a device starts the package");
        assert_eq!(start.pc(), pc);
        Self { platform, pager }
    }

    /// The `len` bytes of guest memory at `addr`, as the device reads
    /// them: every page is verified on its way.
    fn read(&mut self, addr: u32, len: usize) -> Vec<u8> {
        let mut bytes = vec![0xee; len];
        self.pager
            .read(&mut self.platform, addr, &mut bytes)
            .expect("the device accepts the pages");
        bytes
    }
}

#[test]
fn a_device_starts_the_package_and_reads_the_file_back() {
    let package = elf::package(&guest(), &Options::default()).unwrap();
    let mut device = Device::start(package);
    assert_eq!(device.read(CODE_ADDR, 512), guest_code());
    assert_eq!(device.read(DATA_ADDR, 256), guest_data());
    // The zeroed memory, which the device creates.
    assert_eq!(device.read(DATA_ADDR + 256, 768), [0; 768]);
    // The first instruction, where the manifest says it is.
    let first = device.pager.fetch(&mut device.platform, CODE_ADDR);
    assert_eq!(first, Ok(get_u32(&guest_code(), 0)));
    // Past the end of the data there is nothing.
    let mut byte = [0];
    assert!(
        device
            .pager
            .read(&mut device.platform, DATA_ADDR + DATA_MEM_SIZE, &mut byte)
            .is_err()
    );

    let server = device.platform.into_transport();
    // Two pages of code, one of data, and three created.
    assert_eq!(server.page_requests(), 3);
    assert_eq!(server.pages().len(), 6);
}

/// What every file must get: an answer. If the file is accepted, the
/// packager accepts its specification, a device starts the package, and
/// the first instruction is one that the device can fetch. Returns
/// whether the file was accepted.
fn judge(file: &[u8]) -> bool {
    let Ok(image) = Image::parse(file) else {
        return false;
    };
    for segment in &image.segments {
        assert!(segment.data.len() as u64 <= u64::from(segment.mem_size));
        assert!(segment.addr.checked_add(segment.mem_size).is_some());
    }
    let Ok(layout) = image.layout(&Options::default()) else {
        return false;
    };
    let package =
        Package::build(&layout.spec()).expect("the packager accepts what the layout gives");
    // The pages are those of the plain model of what the file loads.
    Model::of_image(&image).assert_is(&package);

    let manifest = package.manifest().clone();
    let (code, data, stack) = (manifest.code, manifest.data, manifest.stack);
    for section in [code, data, stack] {
        assert!(section.start <= section.end);
        assert_eq!(section.start as usize % PAGE_SIZE, 0);
        assert_eq!(section.end as usize % PAGE_SIZE, 0);
    }
    assert!(code.end <= data.start);
    for section in [code, data] {
        assert!(stack.end <= section.start || section.end <= stack.start);
    }
    assert!(code.start <= manifest.pc && manifest.pc < code.end);
    assert!(data.start <= manifest.bss && manifest.bss <= data.end);

    let mut device = Device::start(package);
    device
        .pager
        .fetch(&mut device.platform, manifest.pc)
        .expect("the entry point is an instruction");
    true
}

#[test]
fn the_guests_are_accepted() {
    assert!(judge(&guest()));
    assert!(judge(&guest_without_data()));
}

/// The file cut at every length: each is refused, and none panics.
#[test]
fn no_truncated_file_panics() {
    for file in [guest(), guest_without_data()] {
        for len in 0..file.len() {
            assert!(!judge(&file[..len]), "{len} bytes of {}", file.len());
        }
        // Bytes after the last segment are not part of anything.
        let mut longer = file;
        longer.extend([0xa5; 300]);
        assert!(judge(&longer));
    }
}

/// A small generator, the same at every run: xorshift64*.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// A word that is likely to be at the edge of a check.
    fn word(&mut self, file_size: u32) -> u32 {
        const EDGES: [u32; 20] = [
            0,
            1,
            2,
            4,
            6,
            7,
            0x34,
            0xff,
            0x100,
            0x101,
            0x200,
            0x1_0000,
            0x1_0200,
            0x2_0000,
            0x7fff_0000,
            0x8000_0000,
            0xffff_fe00,
            0xffff_ff00,
            0xffff_fffe,
            0xffff_ffff,
        ];
        match self.below(4) {
            0 => self.next() as u32,
            1 => file_size.wrapping_add(self.below(5) as u32).wrapping_sub(2),
            _ => EDGES[self.below(EDGES.len())],
        }
    }
}

/// Every bit of the headers flipped, every byte of the headers set to
/// each of four values, then files with several fields changed at
/// random: none panics, and what is accepted is an application.
#[test]
fn no_mutated_file_panics() {
    let original = guest();
    let headers = header::SIZE + 3 * segment::SIZE;
    let mut accepted = 0;
    let mut refused = 0;
    let mut count = |file: &[u8]| {
        if judge(file) {
            accepted += 1;
        } else {
            refused += 1;
        }
    };

    for bit in 0..8 * headers {
        let mut file = original.clone();
        file[bit / 8] ^= 1 << (bit % 8);
        count(&file);
    }
    for at in 0..headers {
        for byte in [0x00, 0x01, 0x80, 0xff] {
            let mut file = original.clone();
            file[at] = byte;
            count(&file);
        }
    }

    // The 32-bit fields of the headers that the loader reads.
    let mut fields = vec![header::ENTRY, header::PHOFF, header::FLAGS];
    for index in 0..3 {
        for field in [
            segment::TYPE,
            segment::OFFSET,
            segment::VADDR,
            segment::FILESZ,
            segment::MEMSZ,
            segment::FLAGS,
        ] {
            fields.push(segment_field(index, field));
        }
    }
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for _ in 0..12_000 {
        let mut file = original.clone();
        // The length of the file, sometimes; then one to three fields.
        if random.below(6) == 0 {
            let len = random.below(file.len() + 1);
            file.truncate(len);
        }
        for _ in 0..1 + random.below(3) {
            let (at, size) = match random.below(6) {
                // A byte anywhere in the headers.
                0 => (random.below(headers), 1),
                // The number of program headers, their size, or the
                // kind of the file.
                1 => {
                    let at = [header::PHNUM, header::PHENTSIZE, header::TYPE][random.below(3)];
                    (at, 2)
                }
                _ => (fields[random.below(fields.len())], 4),
            };
            let value = random.word(original.len() as u32).to_le_bytes();
            if let Some(field) = file.get_mut(at..at + size) {
                field.copy_from_slice(&value[..size]);
            }
        }
        count(&file);
    }

    // Bytes at random after the magic, and after the fields that say
    // what kind of file this is.
    for keep in [4, 20] {
        for _ in 0..2_000 {
            let mut file = original[..headers].to_vec();
            for byte in &mut file[keep..] {
                *byte = random.next() as u8;
            }
            count(&file);
        }
    }

    // Most changes are refused, and some change nothing that matters.
    assert_eq!(
        accepted + refused,
        8 * headers + 4 * headers + 12_000 + 4_000
    );
    assert!(accepted > 1_000, "{accepted} accepted");
    assert!(refused > 5_000, "{refused} refused");
}

/// Changes that leave an application: the same checks, on files that
/// are accepted with other addresses and sizes.
#[test]
fn other_layouts_are_accepted() {
    // The data right after the code.
    let file = with_u32(segment_field(DATA_HEADER, segment::VADDR), 0x1_0200);
    assert!(judge(&file));
    // No zeroed memory.
    let file = with_u32(segment_field(DATA_HEADER, segment::MEMSZ), 256);
    assert!(judge(&file));
    // No initialized data.
    let file = with_u32(segment_field(DATA_HEADER, segment::FILESZ), 0);
    assert!(judge(&file));
    // One page of code, and the entry point in its last two bytes.
    let mut file = guest();
    set_u32(&mut file, segment_field(CODE_HEADER, segment::FILESZ), 256);
    set_u32(&mut file, segment_field(CODE_HEADER, segment::MEMSZ), 256);
    set_u32(&mut file, header::ENTRY, CODE_ADDR + 254);
    // A 16-bit instruction: c.nop.
    file[BODY as usize + 254..][..2].copy_from_slice(&[0x01, 0x00]);
    assert!(judge(&file));
}

/// The size of a page, as an address.
const PAGE: u64 = PAGE_SIZE as u64;

/// Guest memory as a file gives it, without any page: the plain model
/// that the pages of a package are compared with.
///
/// It is read off the segments, not off what the packager made of
/// them: a byte is the byte that the file has for its address, or zero,
/// and a page is of a section when a segment has a byte in it.
struct Model {
    code: Loaded,
    data: Option<Loaded>,
}

impl Model {
    /// The model of segments that a test wrote: the code, then the data
    /// if there is any.
    fn new(segments: &[Loaded]) -> Self {
        let (code, data) = match segments {
            [code] => (code, None),
            [code, data] => (code, Some(data)),
            _ => panic!("one or two segments, not {}", segments.len()),
        };
        assert_eq!(code.flags, PF_R | PF_X);
        assert!(data.is_none_or(|data| data.flags == PF_R | PF_W));
        Self {
            code: code.clone(),
            data: data.cloned(),
        }
    }

    /// The model of what the loader read from a file that the packager
    /// accepts.
    fn of_image(image: &Image<'_>) -> Self {
        let segments: Vec<Loaded> = image
            .segments
            .iter()
            .map(|segment| Loaded {
                addr: segment.addr,
                bytes: segment.data.to_vec(),
                mem_size: segment.mem_size,
                flags: segment.flags,
            })
            .collect();
        Self::new(&segments)
    }

    /// The byte of guest memory at `addr`: the one that the file has for
    /// it, or zero.
    fn byte(&self, addr: u64) -> u8 {
        let of = |segment: &Loaded| {
            let offset = addr.checked_sub(u64::from(segment.addr))?;
            segment.bytes.get(usize::try_from(offset).ok()?).copied()
        };
        of(&self.code)
            .or_else(|| self.data.as_ref().and_then(of))
            .unwrap_or(0)
    }

    /// The pages in which the `size` bytes at `addr` are: the address of
    /// the first, and the address after the last. No page for no byte.
    fn pages(addr: u32, size: u64) -> (u64, u64) {
        let start = u64::from(addr) / PAGE * PAGE;
        match size {
            0 => (start, start),
            _ => (start, (u64::from(addr) + size).div_ceil(PAGE) * PAGE),
        }
    }

    /// The pages of the code.
    fn code_pages(&self) -> (u64, u64) {
        Self::pages(self.code.addr, u64::from(self.code.mem_size))
    }

    /// The pages of the data, and where those in which the file has a
    /// byte end. `None` without a data segment.
    fn data_pages(&self) -> Option<(u64, u64, u64)> {
        let data = self.data.as_ref()?;
        let (start, end) = Self::pages(data.addr, u64::from(data.mem_size));
        let (_, initialized) = Self::pages(data.addr, data.bytes.len() as u64);
        Some((start, end, initialized))
    }

    /// Fails unless `package`, made with the default options, is this
    /// memory: its sections are the pages of the segments, the pages
    /// that it provisions are those in which the file has a byte, the
    /// code first, and each of their bytes is the byte of the model.
    fn assert_is(&self, package: &Package) {
        let manifest = package.manifest();
        let section = |section: Section| (u64::from(section.start), u64::from(section.end));

        let (code_start, code_end) = self.code_pages();
        assert_eq!(section(manifest.code), (code_start, code_end), "code");
        let (data_start, data_end, initialized) = match self.data_pages() {
            Some(pages) => pages,
            // An empty section, where the options put it.
            None => {
                let start = code_end.max(0x2_0000);
                (start, start, start)
            }
        };
        assert_eq!(section(manifest.data), (data_start, data_end), "data");
        assert_eq!(u64::from(manifest.bss), initialized, "bss");

        let pages = |start: u64, end: u64, read_only: bool| {
            (start..end)
                .step_by(PAGE_SIZE)
                .map(move |addr| (addr, read_only))
        };
        let expected: Vec<(u64, bool)> = pages(code_start, code_end, true)
            .chain(pages(data_start, initialized, false))
            .collect();
        let provisioned: Vec<(u64, bool)> = package
            .pages()
            .iter()
            .map(|page| (u64::from(page.addr), page.read_only))
            .collect();
        assert_eq!(provisioned, expected, "the pages");
        for page in package.pages() {
            for (addr, byte) in (u64::from(page.addr)..).zip(page.data) {
                assert_eq!(byte, self.byte(addr), "the byte at {addr:#x}");
            }
        }
    }

    /// Fails unless a device that is served `package` has this memory:
    /// every byte of its two sections is the byte of the model, there is
    /// nothing around them, the code cannot be written and the data
    /// can, from its first byte to its last.
    fn assert_is_read_by_a_device(&self, package: &Package) {
        let manifest = package.manifest().clone();
        let (code, data) = (manifest.code, manifest.data);
        let mut device = Device::start(package.clone());

        for section in [code, data] {
            let bytes = device.read(section.start, (section.end - section.start) as usize);
            for (addr, byte) in (u64::from(section.start)..).zip(bytes) {
                assert_eq!(byte, self.byte(addr), "the byte at {addr:#x}");
            }
        }

        // Around the sections there is nothing: no page that no segment
        // has a byte in.
        let mut around = BTreeSet::from([code.end, data.end]);
        around.extend(code.start.checked_sub(1));
        around.extend(data.start.checked_sub(1));
        for addr in around {
            let inside = [code, data]
                .iter()
                .any(|section| (section.start..section.end).contains(&addr));
            if inside {
                continue;
            }
            let outside = device.pager.read(&mut device.platform, addr, &mut [0]);
            assert_eq!(outside, Err(PagerError::OutOfSection), "{addr:#x}");
            let store = device
                .pager
                .store(&mut device.platform, addr, Width::Byte, 1);
            assert_eq!(store, Err(PagerError::OutOfSection), "{addr:#x}");
        }

        // The code is read-only, the zeros around the segment included.
        for addr in [code.start, code.end - 1] {
            let store = device
                .pager
                .store(&mut device.platform, addr, Width::Byte, 1);
            assert_eq!(store, Err(PagerError::ReadOnly), "{addr:#x}");
        }
        // The data is written, the zeros around the segment included.
        if data.start < data.end {
            for addr in [data.start, data.end - 1] {
                device
                    .pager
                    .store(&mut device.platform, addr, Width::Byte, 0xa5)
                    .unwrap_or_else(|error| panic!("a store at {addr:#x}: {error:?}"));
                assert_eq!(device.read(addr, 1), [0xa5], "{addr:#x}");
            }
        }
    }
}

/// Bytes that tell where they are from: no two neighbours are the same,
/// and none is zero.
fn filler(seed: u32, len: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 7 + seed * 13) % 255 + 1) as u8)
        .collect()
}

/// A file with `code_size` bytes of code at `code`, and the data that
/// `data` describes: its address, its size in the file and its size in
/// memory. The entry point is the first even address of the code.
fn shaped(code: u32, code_size: u32, data: Option<(u32, u32, u32)>) -> (Vec<Loaded>, Vec<u8>) {
    let mut segments = vec![Loaded::code(code, filler(1, code_size))];
    if let Some((addr, file_size, mem_size)) = data {
        segments.push(Loaded::data(addr, filler(2, file_size), mem_size));
    }
    let file = file_of(code + (code & 1), &segments);
    (segments, file)
}

/// Packages the file of [`shaped`], and compares the package with the
/// model of its segments, as it is and as a device reads it.
fn assert_is_laid_out(code: u32, code_size: u32, data: Option<(u32, u32, u32)>) -> Package {
    let (segments, file) = shaped(code, code_size, data);
    let context = format!("{code_size:#x} bytes of code at {code:#x}, data {data:x?}");
    let package = elf::package(&file, &Options::default())
        .unwrap_or_else(|error| panic!("{context}: {error}"));
    let model = Model::new(&segments);
    model.assert_is(&package);
    model.assert_is_read_by_a_device(&package);
    package
}

/// Why the file of [`shaped`] is not packaged.
fn why_not_laid_out(code: u32, code_size: u32, data: Option<(u32, u32, u32)>) -> ImageError {
    let (_, file) = shaped(code, code_size, data);
    match elf::package(&file, &Options::default()) {
        Err(PackageError::Image(error)) => error,
        other => panic!(
            "{code_size:#x} bytes of code at {code:#x}, data {data:x?}: {:?}",
            other.map(|package| package.manifest().clone())
        ),
    }
}

/// Segments that start and end inside pages: the sections are the
/// pages that they touch, and the rest of these pages is zero.
#[test]
fn segments_that_start_and_end_inside_pages() {
    // The layout of a guest of upstream's C SDK: the code from a page,
    // with the headers of the file, to where its last function ends,
    // and four bytes of zeroed memory at the same offset in a page
    // further up.
    let package = assert_is_laid_out(0x1_0000, 0x1e0, Some((0x1_11e0, 0, 4)));
    let manifest = package.manifest();
    assert_eq!(manifest.code, Section::new(0x1_0000, 0x1_0200));
    assert_eq!(manifest.data, Section::new(0x1_1100, 0x1_1200));
    assert_eq!((manifest.bss, manifest.tree_size), (0x1_1100, 0));
    assert_eq!(package.pages().len(), 2);
    // The bytes of the file, then zeros to the end of the page.
    let last = &package.pages()[1];
    assert_eq!(last.data[..0xe0], filler(1, 0x1e0)[0x100..]);
    assert_eq!(last.data[0xe0..], [0; 0x20]);

    // The code: its start, its end, and both, in one page and in three.
    for (code, size) in [
        (0x1_00b4, 0x14c),
        (0x1_00b4, 0x100),
        (0x1_0000, 1),
        (0x1_00fe, 2),
        (0x1_0010, 0x20),
        (0x1_00fd, 0x106),
    ] {
        assert_is_laid_out(code, size, Some((0x2_0000, 0x100, 0x300)));
        assert_is_laid_out(code, size, None);
    }

    // The data: the same, for its bytes in the file and for its memory.
    for (addr, file_size, mem_size) in [
        (0x2_0010, 0xf0, 0xf0),
        (0x2_00ff, 1, 1),
        (0x2_00ff, 2, 2),
        (0x2_0080, 0x100, 0x100),
        (0x2_0001, 0x2fe, 0x2fe),
        // Zeroed memory only.
        (0x2_00ff, 0, 1),
        (0x2_00ff, 0, 2),
        (0x2_0080, 0, 0x300),
        // No byte at all: an empty section at the page of the segment.
        (0x2_0080, 0, 0),
    ] {
        assert_is_laid_out(0x1_0000, 0x200, Some((addr, file_size, mem_size)));
    }
}

/// A data segment that is larger in memory than in the file: where the
/// bytes of the file end, and where the memory ends.
#[test]
fn zeroed_memory_that_ends_inside_a_page() {
    for (addr, file_size, mem_size) in [
        // The memory ends in the page of the last byte of the file: at
        // that byte, further, and at the end of the page.
        (0x2_0000, 0x10, 0x11),
        (0x2_0000, 0x10, 0x80),
        (0x2_0000, 0x10, 0x100),
        // In the next page, and three pages further.
        (0x2_0000, 0x10, 0x101),
        (0x2_0000, 0x10, 0x3f0),
        // The bytes of the file end at a page, and the memory inside
        // the next.
        (0x2_0000, 0x100, 0x104),
        // Everything inside pages.
        (0x2_0034, 0x100, 0x300),
        (0x2_00fe, 4, 0x206),
        (0x2_0001, 1, 2),
    ] {
        let package = assert_is_laid_out(0x1_0000, 0x1e0, Some((addr, file_size, mem_size)));
        // Every page that the file has no byte in is created by the
        // device, zeroed: the package has none of them.
        let manifest = package.manifest();
        let initialized = (manifest.bss - manifest.data.start) as usize / PAGE_SIZE;
        assert_eq!(package.pages().len(), 2 + initialized);
        assert_eq!(manifest.tree_size as usize, initialized);
    }

    // The guest of the tests: what the constants of its description say.
    let package = elf::package(&PageGuest::file(), &Options::default()).unwrap();
    let manifest = package.manifest();
    let (start, end) = PageGuest::CODE_PAGES;
    assert_eq!(manifest.code, Section::new(start, end));
    let (start, end) = PageGuest::DATA_PAGES;
    assert_eq!(manifest.data, Section::new(start, end));
    assert_eq!(manifest.bss, PageGuest::BSS);
    assert_eq!(manifest.pc, PageGuest::ENTRY);
    let model = Model::new(&PageGuest::segments());
    model.assert_is(&package);
    model.assert_is_read_by_a_device(&package);
}

/// The code and the data in one page, and one over the other: refused,
/// and for the reason that is theirs. From the next page on, accepted.
#[test]
fn segments_that_share_a_page_and_segments_that_overlap() {
    // The code ends at 0x101e0, inside the page at 0x10100.
    let code = (0x1_0000, 0x1e0);
    for (addr, file_size, mem_size) in [
        // In the rest of the last page of the code: right after it,
        // further, in its last byte.
        (0x1_01e0, 0, 4),
        (0x1_01e0, 0x20, 0x20),
        (0x1_01e4, 4, 0x400),
        (0x1_01ff, 1, 1),
        // A segment of no byte there would still start its section in
        // the code.
        (0x1_01f0, 0, 0),
    ] {
        let data = Some((addr, file_size, mem_size));
        assert_eq!(
            why_not_laid_out(code.0, code.1, data),
            ImageError::SharedPage,
            "{data:x?}"
        );
    }
    for (addr, file_size, mem_size) in [
        // Over the code: from its first byte, in its middle, over its
        // last byte only.
        (0x1_0000, 0x100, 0x100),
        (0x1_0080, 0, 0x1000),
        (0x1_01df, 1, 1),
        (0x1_01df, 0, 0),
    ] {
        let data = Some((addr, file_size, mem_size));
        assert_eq!(
            why_not_laid_out(code.0, code.1, data),
            ImageError::SegmentOverlap,
            "{data:x?}"
        );
    }
    // Below the code, with its end in the first page of the code or
    // over the code.
    for (addr, mem_size) in [(0xff80, 0x40), (0xff80, 0x100), (0x1_0000 - 1, 1)] {
        let data = Some((addr, 0, mem_size));
        assert_eq!(
            why_not_laid_out(0x1_0040, 0x1a0, data),
            ImageError::SegmentOrder,
            "{data:x?}"
        );
    }

    // The page after the code is the first that the data can have.
    for addr in [0x1_0200, 0x1_0201, 0x1_02ff] {
        let package = assert_is_laid_out(code.0, code.1, Some((addr, 1, 0x101)));
        assert_eq!(package.manifest().data.start, 0x1_0200);
    }
}

/// The first page of the address space is a page as any other. The last
/// one has no end that is an address, and no section can have a byte in
/// it.
#[test]
fn segments_at_the_edges_of_the_address_space() {
    // Code from the address 0, and inside the first page.
    let package = assert_is_laid_out(0, 0x1e0, Some((0x2_0034, 0x10, 0x200)));
    assert_eq!(package.manifest().code, Section::new(0, 0x200));
    let package = assert_is_laid_out(0x42, 0x10, None);
    assert_eq!(package.manifest().code, Section::new(0, 0x100));
    // The data right above it.
    assert_is_laid_out(0x42, 0x10, Some((0x1ff, 1, 2)));

    // Data up to the last page: its memory, and its bytes in the file.
    let package = assert_is_laid_out(0x1_0000, 0x1e0, Some((0xffff_fc34, 0x10, 0x2cc)));
    assert_eq!(
        package.manifest().data,
        Section::new(0xffff_fc00, 0xffff_ff00)
    );
    let package = assert_is_laid_out(0x1_0000, 0x1e0, Some((0xffff_fd80, 0x180, 0x180)));
    assert_eq!(package.manifest().bss, 0xffff_ff00);
    // One byte further is in the last page.
    for data in [
        (0xffff_fc34, 0x10, 0x2cd),
        (0xffff_fd80, 0x181, 0x181),
        (0xffff_ff00, 0, 1),
        (0xffff_ff80, 0, 0x7f),
        (0xffff_fffe, 1, 1),
    ] {
        assert_eq!(
            why_not_laid_out(0x1_0000, 0x1e0, Some(data)),
            ImageError::TooLarge,
            "{data:x?}"
        );
    }
    // A segment that ends above the last address is not loaded at all.
    let (_, file) = shaped(0x1_0000, 0x1e0, Some((0xffff_ff80, 0, 0x81)));
    assert_eq!(why(&file), ElfError::SegmentSize(2));

    // Code up to the last page. Without a data segment, the data
    // section is empty and follows the code: it is the page that no
    // section can have a byte in, and it has none.
    let package = assert_is_laid_out(0xffff_fd80, 0x180, None);
    assert_eq!(package.pages().len(), 2);
    assert_eq!(
        package.manifest().data,
        Section::new(0xffff_ff00, 0xffff_ff00)
    );
    let package = assert_is_laid_out(0xffff_fe10, 0x20, None);
    assert_eq!(
        package.manifest().code,
        Section::new(0xffff_fe00, 0xffff_ff00)
    );
    // One byte further is in the last page.
    for (addr, size) in [(0xffff_fe10, 0xf1), (0xffff_ff00, 4), (0xffff_fffc, 2)] {
        assert_eq!(
            why_not_laid_out(addr, size, None),
            ImageError::TooLarge,
            "{size:#x} bytes at {addr:#x}"
        );
    }
}

/// Layouts at random, the same at every run: where the two segments
/// start, how long they are, and how far apart. Each is refused for the
/// reason that the plain rule gives, or is the model.
#[test]
fn random_layouts_are_the_model_or_are_refused() {
    let mut random = Random(0x1234_5678_9abc_def1);
    let (mut accepted, mut shared, mut overlapping) = (0, 0, 0);
    for round in 0..1_500 {
        // The code: anywhere in a page, up to a little more than three
        // pages. Two bytes at least: one of them has an even address,
        // for the entry point.
        let code = 0x1_0000 + random.below(0x200) as u32;
        let code_size = 2 + random.below(0x320) as u32;
        let code_end = code + code_size;
        // The data: from 0x40 bytes inside the end of the code to two
        // pages after it.
        let data = code_end - 0x40.min(code_size) + random.below(0x240) as u32;
        let file_size = match random.below(4) {
            0 => 0,
            _ => random.below(0x280) as u32,
        };
        let mem_size = match random.below(3) {
            0 => file_size,
            _ => file_size + random.below(0x380) as u32,
        };
        let shape = Some((data, file_size, mem_size));
        let context = format!("{code_size:#x} bytes at {code:#x}, data {shape:x?}");

        // The rule, in terms of pages: the data starts in a page that
        // the code has no byte in.
        let (_, code_pages_end) = Model::pages(code, u64::from(code_size));
        let expected = if data < code_end {
            Some(ImageError::SegmentOverlap)
        } else if u64::from(data) / PAGE * PAGE < code_pages_end {
            Some(ImageError::SharedPage)
        } else {
            None
        };
        match expected {
            Some(error) => {
                assert_eq!(why_not_laid_out(code, code_size, shape), error, "{context}");
                match error {
                    ImageError::SharedPage => shared += 1,
                    _ => overlapping += 1,
                }
            }
            None => {
                let (segments, file) = shaped(code, code_size, shape);
                let package = elf::package(&file, &Options::default())
                    .unwrap_or_else(|error| panic!("{context}: {error}"));
                let model = Model::new(&segments);
                model.assert_is(&package);
                // A device reads one layout in five back.
                if round % 5 == 0 {
                    model.assert_is_read_by_a_device(&package);
                }
                accepted += 1;
            }
        }
    }
    // Each of the three answers was given many times.
    assert!(accepted > 500, "{accepted} accepted");
    assert!(shared > 100, "{shared} with a shared page");
    assert!(overlapping > 100, "{overlapping} overlapping");
}

/// A file that is laid out in pages gets the pages that it had before
/// the packager took any other: its bytes, and nothing else.
#[test]
fn a_file_in_whole_pages_is_packaged_as_it_is() {
    let package = elf::package(&guest(), &Options::default()).unwrap();
    Model::of_image(&Image::parse(&guest()).unwrap()).assert_is(&package);
    let mut bytes = guest_code();
    bytes.extend(guest_data());
    let pages: Vec<u8> = package.pages().iter().flat_map(|page| page.data).collect();
    assert_eq!(pages, bytes);
}

/// A run of a guest on the VM of this repository, as its host saw it.
#[derive(Debug, PartialEq, Eq)]
struct VmRun {
    outcome: Outcome,
    exit: Option<u32>,
    sent: Vec<u8>,
    page_requests: u64,
    page_commits: u64,
}

/// Runs the application of `package` on the streaming VM, on the
/// software platform, with the page server as its host.
fn run_on_the_vm(package: Package) -> VmRun {
    let server = PageServer::new(package);
    let signature = *server.signature();
    let platform = SoftwarePlatform::with_test_keys(server).with_deterministic_random(1);
    let mut vm: Box<Vm<SoftwarePlatform<PageServer>>> = Box::new(Vm::new(platform));
    let mut flow = FlowSig::new();
    vm.start(&signature, &mut flow)
        .expect("the VM starts the application");
    let verdict = vm.run(Syscall::UPSTREAM, Some(100_000), &mut flow);
    let outcome = verdict.outcome();
    if let Outcome::Exit(code) = outcome {
        assert_eq!(verdict.exited_with(code), GsBool::TRUE);
    }
    let server = vm.platform().transport();
    VmRun {
        outcome,
        exit: server.exit_code(),
        sent: server.sent().to_vec(),
        page_requests: server.page_requests(),
        page_commits: server.page_commits(),
    }
}

/// The guest that is not laid out in pages runs on the VM to its exit.
/// It reads zeros around its data segment, in the pages of that
/// segment, writes there, and its instruction at 0x100fe is in two
/// pages of code of which neither is whole in the file.
#[test]
fn a_guest_that_is_not_laid_out_in_pages_runs_to_its_exit() {
    let package = elf::package(&PageGuest::file(), &Options::default()).unwrap();
    let run = run_on_the_vm(package);
    assert_eq!(run.outcome, Outcome::Exit(PageGuest::EXIT_CODE));
    assert_eq!(run.exit, Some(PageGuest::EXIT_CODE));
    assert_eq!(run.sent, PageGuest::SENT);
    // The two pages of code and the two of initialized data are asked
    // for. The two pages of zeroed memory are created, and committed as
    // they are.
    assert_eq!((run.page_requests, run.page_commits), (4, 2));

    // The guest of three instructions, as before.
    let run = run_on_the_vm(elf::package(&guest(), &Options::default()).unwrap());
    assert_eq!(run.outcome, Outcome::Exit(elf_file::EXIT_CODE));
    assert_eq!((run.page_requests, run.page_commits), (1, 0));
}

/// The same guest with its data one page lower, where the data starts
/// in the last page of the code, is refused: the store that it makes
/// before its data would be a store to its code.
#[test]
fn a_guest_whose_data_starts_in_a_page_of_its_code_is_refused() {
    let [code, data] = PageGuest::segments();
    // The code ends at 0x1011a.
    let lower = Loaded {
        addr: 0x1_01e0,
        ..data
    };
    let file = file_of(PageGuest::ENTRY, &[code, lower]);
    assert_eq!(
        elf::package(&file, &Options::default()).unwrap_err(),
        PackageError::Image(ImageError::SharedPage)
    );
}
