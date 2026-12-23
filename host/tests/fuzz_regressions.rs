// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the fuzz targets of `fuzz/` found, each as a plain test that
//! needs no fuzzer. A test that still fails is ignored, with what is
//! wrong as the reason: `cargo test -- --ignored` runs them.

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::pager::{Pager, PagerError};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::server::PageServer;

/// A pager that is started on an honest host of the package of `spec`.
fn started(spec: &AppSpec<'_>) -> (Pager, SoftwarePlatform<PageServer>) {
    let package = Package::build(spec).expect("a specification that the packager accepts");
    let signature = *package.signature();
    let mut platform = SoftwarePlatform::with_test_keys(PageServer::new(package));
    let mut pager = Pager::new();
    let start = pager.start(&mut platform, &signature, &mut FlowSig::new());
    assert!(start.is_ok(), "the device accepts the manifest: {start:?}");
    (pager, platform)
}

/// Found by the targets `packager` and `pager_layout`, in less than a
/// second each. Minimized input of `packager`, 16 bytes:
/// `bf 00 04 00 03 04 14 04 01 01 01 01 00 0a ff ff`.
///
/// The heap of this application runs over its code: the data section is
/// `0x1_0000..0x1_0900`, of which one page is initialized, and the code is
/// the page at `0x1_0400`. The device accepts the manifest: sections may
/// overlap, and a page of two sections is of the first one that is tried,
/// the code. A load from the heap above the code must then give zeros, as
/// any page of the heap that was never written.
///
/// The pager creates the pages of the heap from the first one that does
/// not exist to the one that is accessed, finds the page of the code among
/// them, which is not a page of the data, and stops with
/// `PagerError::Inconsistent`: the error that is documented as "not
/// reached without a fault". The host is honest and nothing was faulted.
#[test]
#[ignore = "the pager stops with `Inconsistent`, on an honest host, when the heap grows over a page of the code"]
fn a_section_inside_the_range_that_another_grows_over() {
    let code = [0x13; PAGE_SIZE];
    let data = [0x44; PAGE_SIZE];
    let spec = AppSpec {
        name: None,
        version: None,
        entry_point: 0x0001_0400,
        code_start: 0x0001_0400,
        code: &code,
        data_start: 0x0001_0000,
        data: &data,
        stack_start: 0x7fff_f000,
        stack_end: 0x8000_0000,
        heap_size: 0x800,
    };
    let (mut pager, mut platform) = started(&spec);

    // Below the code, the heap grows as it does anywhere.
    let below = pager.load(&mut platform, 0x0001_0300, Width::Word);
    assert_eq!(below, Ok(0));
    // The page of the code is the code.
    let fetched = pager.fetch(&mut platform, 0x0001_0400);
    assert_eq!(fetched, Ok(0x1313_1313));

    // Above it, the heap is still the heap.
    let above = pager.load(&mut platform, 0x0001_0500, Width::Word);
    assert_ne!(above, Err(PagerError::Inconsistent));
    assert_eq!(above, Ok(0));
    assert_eq!(
        pager.store(&mut platform, 0x0001_0500, Width::Word, 7),
        Ok(())
    );
    assert_eq!(pager.load(&mut platform, 0x0001_0500, Width::Word), Ok(7));
}

/// The same with the stack: a page of the data lies in the stack section,
/// above the page that is accessed. The stack is created from the page
/// that is accessed up to the lowest one that exists, and the page of the
/// data is on the way.
#[test]
#[ignore = "the pager stops with `Inconsistent`, on an honest host, when the stack grows over a page of the data"]
fn a_page_of_the_data_inside_the_stack() {
    let code = [0x13; PAGE_SIZE];
    let data = [0x44; PAGE_SIZE];
    let spec = AppSpec {
        name: None,
        version: None,
        entry_point: 0x0001_0000,
        code_start: 0x0001_0000,
        code: &code,
        data_start: 0x0002_0200,
        data: &data,
        stack_start: 0x0002_0000,
        stack_end: 0x0002_0400,
        heap_size: 0,
    };
    let (mut pager, mut platform) = started(&spec);

    // Above the data, the stack grows down to the page that is accessed.
    let above = pager.load(&mut platform, 0x0002_0300, Width::Word);
    assert_eq!(above, Ok(0));
    // The page of the data is the data.
    let provided = pager.load(&mut platform, 0x0002_0200, Width::Word);
    assert_eq!(provided, Ok(0x4444_4444));

    // Below it, the stack is still the stack.
    let below = pager.load(&mut platform, 0x0002_0000, Width::Word);
    assert_ne!(below, Err(PagerError::Inconsistent));
    assert_eq!(below, Ok(0));
}
