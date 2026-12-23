// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The packager on any specification, and the pager on what it builds.
//!
//! # What is checked
//!
//! * `Package::build` never panics, and refuses exactly the
//!   specifications that its documentation refuses, with the first error
//!   in the documented order.
//! * A package that is built is coherent: its manifest has the fields
//!   that the specification gives, its signature verifies, its pages are
//!   the code and then the data, each with a MAC that is right under the
//!   static key, and the root, the size and the last entry of its
//!   manifest are those of the tree over its pages of data. The root is
//!   computed here from the definition of RFC 6962.
//! * A device starts the package exactly when its manifest passes the
//!   documented checks: the packager does not check them, since
//!   sections may wrap around the address space.
//! * Then, with the [`PageServer`] of the package as an honest host, the
//!   guest reads what the package provided and what it wrote: the checks
//!   of [`crate::honest`]. When two sections overlap, the package has two
//!   pages at one address, and the code is the one that counts.
//!
//! # The input
//!
//! As for `pager_layout`: each section is placed in one of four regions,
//! so that sections often touch or overlap, and the lengths are a few
//! pages. Each number that must be a multiple of the page size can be
//! made one more, to reach each refusal.

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{Manifest, Section};
use vanadium_rs_host::package::{AppSpec, Package, SpecError};
use vanadium_rs_host::platform::{hmac_sha256, sha256};
use vanadium_rs_host::server::PageServer;
use vanadium_rs_host::test_keys::{TEST_APP_HMAC_SEED, TEST_HSM_KEY, test_verify_manifest};

use crate::decided;
use crate::honest::{Session, Stats};
use crate::input::{Input, filler};
use crate::memory::{Layout, Memory, page_table};
use crate::merkle::root;

/// Size of the description of the specification in the input.
pub const HEADER: usize = 11;

/// Where a section can be.
const REGIONS: [u32; 4] = [0, 0x0001_0000, 0x7fff_f000, 0xffff_e000];

/// The names and the versions that the input chooses from: none, short,
/// empty, longer than the field, with a zero byte, and with characters of
/// several bytes that the field cuts.
const NAMES: [Option<&str>; 6] = [
    None,
    Some("fuzz"),
    Some(""),
    Some("a name that is longer than the field of the manifest"),
    Some("cut\0here"),
    Some("ééééééééééééééééééééééééé"),
];

/// A specification, with the buffers that it borrows.
pub struct Spec {
    code: Vec<u8>,
    data: Vec<u8>,
    name: Option<&'static str>,
    version: Option<&'static str>,
    entry_point: u32,
    code_start: u32,
    data_start: u32,
    stack_start: u32,
    stack_end: u32,
    heap_size: u32,
}

impl Spec {
    /// The specification that the input describes.
    ///
    /// In each byte, the three high bits all set make the number one more
    /// than a multiple of the page size.
    ///
    /// | Byte | Field |
    /// |---|---|
    /// | 0 | the region of the code, of the data and of the stack: two bits each; above, where the entry point is |
    /// | 1 | the page of the region where the code starts, modulo 32 |
    /// | 2 | the pages of the code, modulo 9: none is refused |
    /// | 3 | the page where the data starts |
    /// | 4 | the pages of initialized data, modulo 8 |
    /// | 5 | the pages of the heap, modulo 16 |
    /// | 6 | the page where the stack ends, less one |
    /// | 7 | the pages of the stack, modulo 8: none is refused; bits 3 and 4, the offset of its start |
    /// | 8 | the name, modulo 6, and above, the version |
    /// | 9 | the seed of the code and of the data |
    /// | 10 | the seed of the values that the guest writes and receives |
    pub fn read(header: [u8; HEADER]) -> Self {
        let [
            regions,
            code_at,
            code_len,
            data_at,
            data_len,
            heap,
            stack_at,
            stack_len,
            names,
            seed,
            _,
        ] = header;
        let page = PAGE_SIZE as u32;
        let region = |index: u8| REGIONS[usize::from(index & 3)];
        let at = |index: u8| u32::from(index % 32) * page;
        // One more than a multiple of the page size.
        let odd = |byte: u8| u32::from(byte >> 5 == 7);

        let code_start = region(regions) + at(code_at) + odd(code_at);
        let code_size = usize::from(code_len & 0x1f) % 9 * PAGE_SIZE + odd(code_len) as usize;
        let data_start = region(regions >> 2) + at(data_at) + odd(data_at);
        let data_size = usize::from(data_len & 0x1f) % 8 * PAGE_SIZE + odd(data_len) as usize;
        let heap_size = u32::from(heap & 0x1f) % 16 * page + odd(heap);
        let stack_end = (region(regions >> 4) + at(stack_at)).wrapping_add(page) + odd(stack_at);
        let offset = [0, 1, 0x80, 0xff][usize::from(stack_len >> 3 & 3)];
        let stack_size = (u32::from(stack_len & 7) * page).saturating_sub(offset);
        let stack_start = match odd(stack_len) {
            // Above its end.
            1 => stack_end.wrapping_add(stack_size),
            _ => stack_end.wrapping_sub(stack_size),
        };
        let entry_point = match regions >> 6 {
            0 => code_start,
            1 => code_start.wrapping_add(2),
            2 => 0,
            _ => u32::MAX,
        };
        Self {
            code: filler(u64::from(seed), code_size),
            data: filler(u64::from(seed) ^ 0x64, data_size),
            name: NAMES[usize::from(names) % NAMES.len()],
            version: NAMES[usize::from(names >> 4) % NAMES.len()],
            entry_point,
            code_start,
            data_start,
            stack_start,
            stack_end,
            heap_size,
        }
    }

    /// The specification, as the packager takes it.
    pub fn spec(&self) -> AppSpec<'_> {
        AppSpec {
            name: self.name,
            version: self.version,
            entry_point: self.entry_point,
            code_start: self.code_start,
            code: &self.code,
            data_start: self.data_start,
            data: &self.data,
            stack_start: self.stack_start,
            stack_end: self.stack_end,
            heap_size: self.heap_size,
        }
    }

    /// The refusal that the documentation of the packager gives for this
    /// specification: the first of its checks that fails.
    fn refusal(&self) -> Option<SpecError> {
        let page = PAGE_SIZE as u32;
        let checks = [
            (self.code.is_empty(), SpecError::NoCode),
            (
                !self.code.len().is_multiple_of(PAGE_SIZE),
                SpecError::CodeLength,
            ),
            (
                !self.data.len().is_multiple_of(PAGE_SIZE),
                SpecError::DataLength,
            ),
            (!self.code_start.is_multiple_of(page), SpecError::CodeStart),
            (!self.data_start.is_multiple_of(page), SpecError::DataStart),
            (!self.stack_end.is_multiple_of(page), SpecError::StackEnd),
            (self.stack_start >= self.stack_end, SpecError::StackRange),
            (!self.heap_size.is_multiple_of(page), SpecError::HeapSize),
        ];
        checks
            .into_iter()
            .find_map(|(failed, error)| failed.then_some(error))
    }
}

/// A field of the manifest that holds a string: its first bytes, one
/// less than the field at most, up to a zero byte, and zeros after them.
fn c_string<const N: usize>(text: &str) -> [u8; N] {
    let mut field = [0; N];
    let kept = text.bytes().take(N - 1).take_while(|byte| *byte != 0);
    field.iter_mut().zip(kept).for_each(|(to, from)| *to = from);
    field
}

/// The package is the one of the specification.
fn check_package(spec: &Spec, package: &Package) {
    let page = PAGE_SIZE as u32;
    let code_end = spec.code_start.wrapping_add(spec.code.len() as u32);
    let data_end = spec.data_start.wrapping_add(spec.data.len() as u32);
    let app_hash = sha256(&[
        &spec.code_start.to_le_bytes(),
        &code_end.to_le_bytes(),
        &spec.data_start.to_le_bytes(),
        &data_end.to_le_bytes(),
        &spec.code,
        &spec.data,
    ]);
    let entries: Vec<Entry> = (0..spec.data.len() / PAGE_SIZE)
        .map(|index| Entry::new(spec.data_start.wrapping_add(index as u32 * page), 0))
        .collect();
    let expected = Manifest {
        manifest_version: 1,
        name: c_string(spec.name.unwrap_or("app")),
        version: c_string(spec.version.unwrap_or("0.1")),
        app_hash,
        pc: spec.entry_point,
        bss: data_end,
        code: Section::new(spec.code_start, code_end),
        stack: Section::new(spec.stack_start, spec.stack_end),
        data: Section::new(spec.data_start, data_end.wrapping_add(spec.heap_size)),
        tree_root: root(&entries),
        tree_size: entries.len() as u32,
        last_entry: entries.last().copied().unwrap_or(Entry::new(0, 0)),
    };
    assert_eq!(*package.manifest(), expected, "the manifest");
    assert_eq!(package.tree().entries(), entries, "the tree");
    assert_eq!(package.tree().root(), expected.tree_root, "the root");

    // The signature: the HMAC, under the public test key, of the bytes
    // of the manifest. They are laid out here, each field where
    // upstream's struct has it: the code, the stack, then the data.
    let mut bytes = [&1u32.to_le_bytes()[..], &expected.name, &expected.version].concat();
    bytes.extend_from_slice(&app_hash);
    let sections = [expected.code, expected.stack, expected.data];
    let bounds = sections
        .iter()
        .flat_map(|section| [section.start, section.end]);
    let last = expected.last_entry;
    let words = [expected.pc, expected.bss].into_iter().chain(bounds);
    words.for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&expected.tree_root);
    [expected.tree_size, last.addr, last.counter]
        .iter()
        .for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    assert_eq!(
        expected.to_bytes()[..],
        bytes[..],
        "the bytes that are signed"
    );
    assert_eq!(*package.signature(), hmac_sha256(&TEST_HSM_KEY, &[&bytes]));
    assert!(decided(test_verify_manifest(&bytes, package.signature())));

    // The pages: the code, then the data, at counter 0, each with its
    // MAC under the static key of the application.
    let static_key = sha256(&[&TEST_APP_HMAC_SEED, &app_hash]);
    let (code, _) = spec.code.as_chunks::<PAGE_SIZE>();
    let (data, _) = spec.data.as_chunks::<PAGE_SIZE>();
    let code = code.iter().zip(0..).map(|(data, index)| {
        let addr = spec.code_start.wrapping_add(index * page);
        (addr, data, true)
    });
    let data = data.iter().zip(0..).map(|(data, index)| {
        let addr = spec.data_start.wrapping_add(index * page);
        (addr, data, false)
    });
    let expected: Vec<_> = code.chain(data).collect();
    assert_eq!(package.pages().len(), expected.len(), "the pages");
    for (page, (addr, data, read_only)) in package.pages().iter().zip(expected) {
        assert_eq!((page.addr, page.counter), (addr, 0));
        assert_eq!(page.data, *data);
        assert_eq!(page.read_only, read_only);
        let mac = hmac_sha256(&static_key, &[data, &Entry::new(addr, 0).to_bytes()]);
        assert_eq!(page.mac, mac, "the MAC of the page at {addr:#x}");
    }
}

/// Runs the session that `data` describes: a specification, then
/// operations. `None` if the packager refused, as it had to.
pub fn run_with_stats(data: &[u8]) -> Option<Stats> {
    let mut input = Input::new(data);
    let header = input.array::<HEADER>()?;
    let seed = header[10];
    let spec = Spec::read(header);
    let built = Package::build(&spec.spec());
    let package = match (built, spec.refusal()) {
        (Ok(package), None) => package,
        (Err(error), Some(expected)) => {
            assert_eq!(error, expected, "the refusal of the packager");
            return None;
        }
        (built, expected) => panic!("{:?}, where {expected:?} was expected", built.err()),
    };
    check_package(&spec, &package);

    // The device and the host of the package.
    let manifest = package.manifest().clone();
    let signature = *package.signature();
    let pages = package.pages().iter().map(|page| (page.addr, page.data));
    let layout = Layout::of(&manifest);
    let memory = Memory::new(layout, pages);
    let table = page_table(&layout, &[manifest.bss]);
    let server = PageServer::new(package);
    let session = Session::start(server, &manifest, &signature, memory, table, seed)?;
    Some(session.run(&mut input))
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    run_with_stats(data);
}
