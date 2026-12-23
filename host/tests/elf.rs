// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The loader of ELF files on whole files: what it takes from a file as
//! a linker writes it, each way a file can be wrong, and that no file
//! makes it panic, however it is cut or changed. What it accepts goes on
//! to the packager and to a device.

mod elf_file;

use elf_file::{
    BODY, CODE_ADDR, CODE_HEADER, DATA_ADDR, DATA_HEADER, DATA_MEM_SIZE, PT_LOAD, ProgramHeader,
    get_u32, guest, guest_code, guest_data, guest_without_data, header, segment, segment_field,
    set_u16, set_u32,
};
use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::pager::Pager;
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
    assert_eq!(image.app_spec(&Options::default()), Err(ImageError::NoCode));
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
    assert!(image.app_spec(&Options::default()).is_err());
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

    // The same as the two steps and the packager.
    let image = Image::parse(&file).unwrap();
    let spec = image.app_spec(&options).unwrap();
    let stepwise = Package::build(&spec).unwrap();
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
        assert_eq!(start.pc, pc);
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
    let Ok(spec) = image.app_spec(&Options::default()) else {
        return false;
    };
    let package = Package::build(&spec).expect("the packager accepts what the conversion gives");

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
