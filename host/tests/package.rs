// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The packager against upstream's: for the specifications of
//! `host/testdata/`, the package built here is byte for byte the one that
//! `hsm_sim_create` of upstream's `hsm_sim.c` built, and what upstream
//! refuses is refused here.

mod common;

use common::{Fields, PackageData, PageData, SpecData, testdata};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::wire::Manifest;
use vanadium_rs_host::package::{Package, SpecError};
use vanadium_rs_host::platform::sha256;

/// Compares the package built here with upstream's, field by field.
fn assert_is_upstreams(id: &str) -> (PackageData, Package) {
    let upstream = PackageData::load(&testdata(), id);
    let package = upstream.build();

    // The manifest and its signature.
    let manifest = package.manifest();
    assert_eq!(
        manifest.to_bytes()[..],
        upstream.manifest[..],
        "{id}: manifest"
    );
    assert_eq!(&Manifest::parse(&upstream.manifest).unwrap(), manifest);
    assert_eq!(
        package.signature()[..],
        upstream.signature[..],
        "{id}: signature"
    );

    // The app hash and the initial tree, which are also in the manifest.
    assert_eq!(
        manifest.app_hash[..],
        upstream.app_hash[..],
        "{id}: app hash"
    );
    assert_eq!(manifest.tree_root[..], upstream.tree_root[..], "{id}: root");
    assert_eq!(package.tree().root()[..], upstream.tree_root[..]);
    assert_eq!(manifest.tree_size, upstream.tree_size, "{id}: tree size");
    assert_eq!(package.tree().entries(), upstream.entries, "{id}: entries");

    // Every page: where it is, what it is, and its MAC.
    let pages: Vec<PageData> = package
        .pages()
        .iter()
        .map(|page| PageData {
            addr: page.addr,
            counter: page.counter,
            read_only: page.read_only,
            mac: page.mac.to_vec(),
        })
        .collect();
    assert_eq!(pages, upstream.pages, "{id}: pages");

    // And its content: the code, then the data, cut in pages.
    let spec = &upstream.spec;
    let contents = spec
        .code
        .chunks(PAGE_SIZE)
        .chain(spec.data.chunks(PAGE_SIZE));
    assert_eq!(contents.clone().count(), package.pages().len());
    for (page, content) in package.pages().iter().zip(contents) {
        assert_eq!(page.data[..], *content, "{id}: page {:08x}", page.addr);
    }

    (upstream, package)
}

/// The specification of upstream's `test_stream.c`: the 100 KiB
/// allocation application of `alloc_app.h`.
#[test]
fn the_allocation_application() {
    let (upstream, package) = assert_is_upstreams("alloc100k");
    let manifest = package.manifest();
    assert_eq!(&manifest.name[..10], b"alloc100k\0");
    assert_eq!(upstream.spec.heap_size, 100 * 1024);
    assert_eq!(manifest.data.end - manifest.bss, 100 * 1024);
    assert_eq!((upstream.pages.len(), upstream.tree_size), (2, 1));
}

/// The same application with a heap of 8 KiB: other code, other data.
#[test]
fn the_allocation_application_with_a_small_heap() {
    let (upstream, package) = assert_is_upstreams("alloc8k");
    assert_eq!(upstream.spec.heap_size, 8 * 1024);
    let big = PackageData::load(&testdata(), "alloc100k");
    assert_ne!(package.manifest().app_hash[..], big.app_hash[..]);
}

/// No initialized data: an empty tree.
#[test]
fn an_application_without_initialized_data() {
    let (upstream, package) = assert_is_upstreams("echo");
    assert!(upstream.spec.data.is_empty());
    assert_eq!(upstream.tree_size, 0);
    assert_eq!(upstream.tree_root, sha256(&[]));
    assert!(upstream.entries.is_empty());
    assert_eq!(package.pages().len(), 1);
    // The last entry of an empty tree is zeros in upstream's manifest.
    assert_eq!(upstream.manifest[152..], [0; 8]);
}

/// Three pages of code and five of data: a tree whose size is not a power
/// of two. No name, and a version longer than its field.
#[test]
fn a_tree_of_five_pages() {
    let (upstream, package) = assert_is_upstreams("five");
    assert_eq!((upstream.pages.len(), upstream.tree_size), (8, 5));
    assert!(upstream.spec.name.is_none());
    let manifest = package.manifest();
    assert_eq!(&manifest.name[..4], b"app\0");
    assert_eq!(&manifest.version, b"a version longe\0");
}

/// What upstream accepts and no device would run: a stack that does not
/// start at a page, an entry point outside the code, a data section that
/// wraps around the address space and covers the code.
#[test]
fn a_specification_that_only_the_packager_accepts() {
    let (upstream, package) = assert_is_upstreams("odd");
    let manifest = package.manifest();
    assert_eq!(manifest.stack.start, 0x7fff_0123);
    assert_eq!(manifest.pc, 0xdead_beef);
    assert_eq!(
        (manifest.data.start, manifest.data.end),
        (0xffff_ff00, 0x500)
    );
    assert_eq!(manifest.bss, 0x200);
    assert!(upstream.spec.version.is_none());
    assert_eq!(&manifest.version[..4], b"0.1\0");
    assert_eq!(&manifest.name, b"a name that is longer than the \0");
    // Two pages are at the address 0: one of code, one of data.
    let at_zero = upstream.pages.iter().filter(|page| page.addr == 0);
    assert_eq!(at_zero.count(), 2);
}

/// Each specification that upstream refuses is refused, by the check that
/// it was written for.
#[test]
fn what_upstream_refuses() {
    let path = testdata().join("refused-specs.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let blocks = Fields::parse(&text).blocks("refused");
    assert_eq!(blocks.len(), 12);

    let mut seen = Vec::new();
    for block in &blocks {
        let why = block.get("refused");
        let expected = match why {
            "no-code" => SpecError::NoCode,
            "code-length" => SpecError::CodeLength,
            "data-length" => SpecError::DataLength,
            "code-start" => SpecError::CodeStart,
            "data-start" => SpecError::DataStart,
            "stack-end" => SpecError::StackEnd,
            "stack-range" => SpecError::StackRange,
            "heap-size" => SpecError::HeapSize,
            _ => panic!("unknown refusal: {why}"),
        };
        let spec = SpecData::from_fields(block);
        let error = Package::build(&spec.spec()).map(|_| ()).unwrap_err();
        assert_eq!(error, expected, "{why}");
        if !seen.contains(&expected) {
            seen.push(expected);
        }
    }
    // Every refusal that upstream has is there.
    assert_eq!(seen.len(), 8);
}
