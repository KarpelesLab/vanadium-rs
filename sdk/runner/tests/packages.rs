// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The example guests as applications: from the ELF file of each guest
//! to its package, and to a device that is served the package and reads
//! the guest back. No C code is involved: the test `upstream` runs the
//! same packages on upstream's VM.
//!
//! Without the Rust target `riscv32imc-unknown-none-elf`, these tests
//! are ignored, as those of `guests`.

mod common;

use std::collections::HashSet;

use common::{Build, GUESTS, elf_of, image_of, package_of};
use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::pager::{Pager, PagerError};
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{Manifest, Section};
use vanadium_rs_host::elf::{
    self, DEFAULT_DATA_START, DEFAULT_STACK_END, DEFAULT_STACK_START, ElfError, Options, PF_R,
    PF_W, PF_X,
};
use vanadium_rs_host::package::Package;
use vanadium_rs_host::platform::{SoftwarePlatform, hmac_sha256, sha256};
use vanadium_rs_host::server::PageServer;
use vanadium_rs_host::test_keys::{test_static_page_key, test_verify_manifest};
use vanadium_rs_sdk_runner::{Image, Segment};

/// Every guest of every build.
fn every_guest() -> impl Iterator<Item = (Build, &'static str)> {
    [Build::Default, Build::PanicMessage]
        .into_iter()
        .flat_map(|build| GUESTS.into_iter().map(move |guest| (build, guest)))
}

/// A guest as its file gives it: where each section is, and its bytes.
struct Layout<'a> {
    entry: u32,
    code: Segment<'a>,
    /// Where the data section starts, and its bytes in the file.
    data_start: u32,
    data: &'a [u8],
    /// The memory of the data section, zeroed memory included.
    data_size: u32,
}

impl<'a> Layout<'a> {
    /// Reads the layout from the segments of the image: the code, which
    /// is all in the file, then the data, if the guest has any.
    fn of(image: &Image<'a>) -> Self {
        let (code, data) = match image.segments[..] {
            [code] => (code, None),
            [code, data] => (code, Some(data)),
            _ => panic!("one or two segments: {:?}", image.segments.len()),
        };
        assert_eq!(code.flags, PF_R | PF_X);
        assert_eq!(code.data.len(), code.mem_size as usize);
        let code_end = code.addr + code.mem_size;
        let (data_start, data, data_size) = match data {
            Some(data) => {
                assert_eq!(data.flags, PF_R | PF_W);
                (data.addr, data.data, data.mem_size)
            }
            // The data section of a guest without data is empty, where
            // the linker script would have put it.
            None => (DEFAULT_DATA_START.max(code_end), &[][..], 0),
        };
        Self {
            entry: image.entry,
            code,
            data_start,
            data,
            data_size,
        }
    }

    fn code_end(&self) -> u32 {
        self.code.addr + self.code.mem_size
    }

    /// Where the bytes of the file end in the data section.
    fn bss(&self) -> u32 {
        self.data_start + self.data.len() as u32
    }

    fn data_end(&self) -> u32 {
        self.data_start + self.data_size
    }

    /// The pages that the file holds: the address, the bytes, and whether
    /// the page is code. The code first, then the data.
    fn pages(&self) -> Vec<(u32, &'a [u8], bool)> {
        let of = |start: u32, bytes: &'a [u8], code: bool| {
            assert!(bytes.len().is_multiple_of(PAGE_SIZE));
            bytes
                .chunks(PAGE_SIZE)
                .zip((start..).step_by(PAGE_SIZE))
                .map(move |(page, addr)| (addr, page, code))
        };
        of(self.code.addr, self.code.data, true)
            .chain(of(self.data_start, self.data, false))
            .collect()
    }
}

/// A field of the manifest that holds `text` as a C string.
fn c_string<const N: usize>(text: &str) -> [u8; N] {
    let mut field = [0; N];
    field[..text.len()].copy_from_slice(text.as_bytes());
    field
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_manifest_of_a_guest_has_the_sections_of_its_file() {
    for (build, guest) in every_guest() {
        let image = image_of(build, guest);
        let layout = Layout::of(&image);
        let package = package_of(&image);
        let manifest = package.manifest();
        let context = format!("{guest} ({build:?})");

        assert_eq!(manifest.manifest_version, 1, "{context}");
        assert_eq!(manifest.name, c_string("app"), "{context}");
        assert_eq!(manifest.version, c_string("0.1"), "{context}");
        assert_eq!(manifest.pc, layout.entry, "{context}");
        assert_eq!(
            manifest.code,
            Section::new(layout.code.addr, layout.code_end()),
            "{context}"
        );
        assert_eq!(
            manifest.data,
            Section::new(layout.data_start, layout.data_end()),
            "{context}"
        );
        assert_eq!(manifest.bss, layout.bss(), "{context}");
        assert_eq!(
            manifest.stack,
            Section::new(DEFAULT_STACK_START, DEFAULT_STACK_END),
            "{context}"
        );

        // The hash of the application is over where it is and all the
        // bytes of the file that are loaded.
        let hash = sha256(&[
            &layout.code.addr.to_le_bytes(),
            &layout.code_end().to_le_bytes(),
            &layout.data_start.to_le_bytes(),
            &layout.bss().to_le_bytes(),
            layout.code.data,
            layout.data,
        ]);
        assert_eq!(manifest.app_hash, hash, "{context}");

        // Every guest is linked at the same place, and starts where its
        // code does.
        assert_eq!(manifest.code.start, 0x1_0000, "{context}");
        assert_eq!(manifest.pc, 0x1_0000, "{context}");
        assert_eq!(manifest.data.start, 0x2_0000, "{context}");
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_pages_of_a_package_are_the_bytes_of_the_file() {
    for (build, guest) in every_guest() {
        let file = elf_of(build, guest);
        let image = image_of(build, guest);
        let layout = Layout::of(&image);
        let package = package_of(&image);
        let context = format!("{guest} ({build:?})");

        // The image borrows the file: what is compared below is the file.
        for bytes in [layout.code.data, layout.data] {
            assert!(
                bytes.is_empty() || file.as_ptr_range().contains(&bytes.as_ptr()),
                "{context}"
            );
        }

        // Every page of the segments, and no other, in order, as
        // provisioned: at counter 0, with a MAC under the static key of
        // the application on the simulated device.
        let key = test_static_page_key(&package.manifest().app_hash);
        let expected = layout.pages();
        assert!(!expected.is_empty(), "{context}");
        assert_eq!(package.pages().len(), expected.len(), "{context}");
        for (page, (addr, bytes, code)) in package.pages().iter().zip(expected) {
            let context = format!("{context}, page {addr:#x}");
            assert_eq!(page.addr, addr, "{context}");
            assert_eq!(page.data[..], *bytes, "{context}");
            assert_eq!(page.counter, 0, "{context}");
            assert_eq!(page.read_only, code, "{context}");
            let mac = hmac_sha256(&key, &[bytes, &addr.to_le_bytes(), &0u32.to_le_bytes()]);
            assert_eq!(page.mac, mac, "{context}");
        }
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_manifest_is_signed_and_has_the_root_of_the_tree() {
    for (build, guest) in every_guest() {
        let image = image_of(build, guest);
        let layout = Layout::of(&image);
        let package = package_of(&image);
        let manifest = package.manifest();
        let context = format!("{guest} ({build:?})");

        // The manifest that the host serves parses to the same manifest.
        let bytes = manifest.to_bytes();
        assert_eq!(Manifest::parse(&bytes).as_ref(), Ok(manifest), "{context}");

        // The signature is of these bytes, and of no other: not one of
        // them can change.
        test_verify_manifest(&bytes, package.signature()).assert_true();
        for at in 0..bytes.len() {
            let mut changed = bytes;
            changed[at] ^= 1;
            test_verify_manifest(&changed, package.signature()).assert_false();
        }

        // The tree is over the pages of data of the file, in order, at
        // counter 0, and the manifest has its root, its size and its last
        // entry.
        let entries: Vec<Entry> = layout
            .pages()
            .iter()
            .filter(|(_, _, code)| !code)
            .map(|&(addr, _, _)| Entry::new(addr, 0))
            .collect();
        let tree = package.tree();
        assert_eq!(tree.entries(), entries, "{context}");
        assert_eq!(manifest.tree_root, tree.root(), "{context}");
        assert_eq!(manifest.tree_size as usize, entries.len(), "{context}");
        let last = entries.last().copied().unwrap_or(Entry::new(0, 0));
        assert_eq!(manifest.last_entry, last, "{context}");
    }
}

/// A device that is served a package: a pager, on the software platform
/// of the simulator, whose host is the page server.
struct Device {
    platform: SoftwarePlatform<PageServer>,
    pager: Pager,
}

impl Device {
    /// Starts a device on `package`: the pager verifies the signature of
    /// the manifest, and accepts its sections.
    fn start(package: Package) -> Self {
        let signature = *package.signature();
        let manifest = package.manifest().clone();
        let server = PageServer::new(package);
        let mut platform = SoftwarePlatform::with_test_keys(server).with_deterministic_random(1);
        let mut pager = Pager::new();
        let start = pager
            .start(&mut platform, &signature, &mut FlowSig::new())
            .expect("a device starts the package");
        assert_eq!(start.pc(), manifest.pc);
        // The stack pointer is in the last page of the stack.
        assert!(start.sp() < manifest.stack.end && manifest.stack.end - start.sp() <= 16);
        // The application that was started is the one of the package.
        assert_eq!(start.name(), &manifest.name);
        assert_eq!(start.version(), &manifest.version);
        assert_eq!(start.app_hash(), &manifest.app_hash);
        Self { platform, pager }
    }

    /// The `len` bytes of guest memory at `addr`, as the device reads
    /// them: each page is verified on its way, against its MAC and, for
    /// data, against the root of the tree.
    fn read(&mut self, addr: u32, len: u32) -> Vec<u8> {
        let mut bytes = vec![0xee; len as usize];
        self.pager
            .read(&mut self.platform, addr, &mut bytes)
            .unwrap_or_else(|error| panic!("{len} bytes at {addr:#x}: {error:?}"));
        bytes
    }
}

#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn a_device_reads_every_guest_back() {
    for (build, guest) in every_guest() {
        let image = image_of(build, guest);
        let layout = Layout::of(&image);
        let mut device = Device::start(package_of(&image));
        let context = format!("{guest} ({build:?})");

        // The code and the initialized data are the bytes of the file.
        let code = device.read(layout.code.addr, layout.code.mem_size);
        assert_eq!(code, layout.code.data, "{context}");
        let data = device.read(layout.data_start, layout.data.len() as u32);
        assert_eq!(data, layout.data, "{context}");

        // The rest of the data is zeroed memory: the host has none of it,
        // and the device creates it.
        let zeroed = layout.data_end() - layout.bss();
        let created = device.read(layout.bss(), zeroed);
        assert!(created.iter().all(|&byte| byte == 0), "{context}");

        // The first instruction is where the manifest says.
        let at = (layout.entry - layout.code.addr) as usize;
        let first = u32::from_le_bytes(layout.code.data[at..at + 4].try_into().unwrap());
        let fetched = device.pager.fetch(&mut device.platform, layout.entry);
        assert_eq!(fetched, Ok(first), "{context}");

        // Around the sections there is nothing.
        let mut byte = [0];
        for addr in [
            layout.code.addr - 1,
            layout.code_end(),
            layout.data_start - 1,
            layout.data_end(),
        ] {
            let outside = device.pager.read(&mut device.platform, addr, &mut byte);
            assert_eq!(
                outside,
                Err(PagerError::OutOfSection),
                "{context}: {addr:#x}"
            );
        }

        // The host served the pages of the file, and each of them once
        // at least.
        let served = device.platform.transport().page_requests();
        assert!(served >= layout.pages().len() as u64, "{context}: {served}");
    }
}

/// The allocation guest has the memory of upstream's allocation
/// application, as its `test_stream.c` provisions it: a page of data at
/// 0x20000, 100 KiB of zeroed memory after it, and the stack below
/// 0x80000000.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_allocation_guest_has_the_memory_of_upstreams_application() {
    for build in [Build::Default, Build::PanicMessage] {
        let package = package_of(&image_of(build, "alloc"));
        let manifest = package.manifest();
        assert_eq!(manifest.data, Section::new(0x2_0000, 0x3_9100));
        assert_eq!(manifest.bss, 0x2_0100);
        assert_eq!(manifest.stack, Section::new(0x7fff_0000, 0x8000_0000));
        assert_eq!(manifest.tree_size, 1);
        assert_eq!(manifest.last_entry, Entry::new(0x2_0000, 0));
        let data: Vec<u32> = package
            .pages()
            .iter()
            .filter(|page| !page.read_only)
            .map(|page| page.addr)
            .collect();
        assert_eq!(data, [0x2_0000]);
    }
}

/// The other guests have no data: their package is their code, and the
/// tree of an application that has no page of data yet.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn a_guest_without_data_has_an_empty_tree() {
    let empty = sha256(&[]);
    for (build, guest) in every_guest().filter(|(_, guest)| *guest != "alloc") {
        let image = image_of(build, guest);
        let package = package_of(&image);
        let manifest = package.manifest();
        let context = format!("{guest} ({build:?})");
        assert_eq!(image.segments.len(), 1, "{context}");
        assert!(package.pages().iter().all(|page| page.read_only));
        assert_eq!(manifest.data, Section::new(0x2_0000, 0x2_0000), "{context}");
        assert_eq!(manifest.bss, 0x2_0000, "{context}");
        assert_eq!(manifest.tree_size, 0, "{context}");
        assert_eq!(manifest.tree_root, empty, "{context}");
    }
}

/// The options that the file does not hold: a heap after its memory, a
/// name, another stack. The package changes with each of them, and the
/// device still reads the guest back.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn the_options_of_a_package() {
    let file = elf_of(Build::Default, "alloc");
    let plain = elf::package(file, &Options::default()).unwrap();
    assert_eq!(
        plain.manifest(),
        package_of(&image_of(Build::Default, "alloc")).manifest()
    );

    let options = Options {
        name: Some("alloc"),
        version: Some("1.2.3"),
        stack_start: 0x7000_0000,
        stack_end: 0x7000_1000,
        heap_size: 0x1000,
        ..Options::default()
    };
    let package = elf::package(file, &options).unwrap();
    let manifest = package.manifest();
    assert_eq!(manifest.name, c_string("alloc"));
    assert_eq!(manifest.version, c_string("1.2.3"));
    assert_eq!(manifest.stack, Section::new(0x7000_0000, 0x7000_1000));
    // The heap comes after the memory that the file asks for.
    assert_eq!(manifest.data, Section::new(0x2_0000, 0x3_a100));
    assert_eq!(manifest.bss, 0x2_0100);
    // The same bytes, where they were: the same application, and the
    // same pages.
    assert_eq!(manifest.app_hash, plain.manifest().app_hash);
    assert_eq!(package.pages(), plain.pages());
    assert_ne!(package.signature(), plain.signature());

    let mut device = Device::start(package);
    assert_eq!(device.read(0x3_9100, 0x1000), [0; 0x1000]);
    assert_eq!(device.read(0x7000_0000, 0x1000), [0; 0x1000]);
}

/// No two guests are the same application.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn every_guest_has_its_own_hash() {
    let mut hashes = HashSet::new();
    for guest in GUESTS {
        let package = package_of(&image_of(Build::Default, guest));
        assert!(hashes.insert(package.manifest().app_hash), "{guest}");
    }
}

/// The file of a guest, cut: what is left is the same application as
/// long as the segments are whole, and is refused before that. A linker
/// writes the segments first, then what a loader does not read.
#[test]
#[cfg_attr(
    not(guest_target),
    ignore = "needs the Rust target riscv32imc-unknown-none-elf"
)]
fn a_cut_file_is_the_same_application_or_none() {
    for guest in GUESTS {
        let file = elf_of(Build::Default, guest);
        let options = Options::default();
        let whole = Image::parse(file).unwrap();
        let layout = whole.layout(&options).unwrap();

        let mut accepted = 0;
        for len in 0..file.len() {
            match Image::parse(&file[..len]) {
                Ok(image) => {
                    let cut = image.layout(&options);
                    assert_eq!(cut.as_ref(), Ok(&layout), "{guest}: {len} bytes");
                    accepted += 1;
                }
                Err(error) => assert!(
                    matches!(
                        error,
                        ElfError::NotElf
                            | ElfError::TruncatedHeader
                            | ElfError::TruncatedProgramHeaders
                            | ElfError::TruncatedSegment(_)
                    ),
                    "{guest}: {len} bytes: {error}"
                ),
            }
        }
        // The symbols and the section headers are the larger part of
        // these files.
        assert!(accepted > 0 && accepted < file.len(), "{guest}: {accepted}");
    }
}
