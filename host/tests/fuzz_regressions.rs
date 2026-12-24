// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! What the fuzz targets of `fuzz/` found, each as a plain test that
//! needs no fuzzer.

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::pager::{Pager, PagerError, Start};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::SoftwarePlatform;
use vanadium_rs_host::server::PageServer;

/// The answer of a device to the start of the package of `spec`, on an
/// honest host.
fn start(spec: &AppSpec<'_>) -> Result<Start, PagerError> {
    let package = Package::build(spec).expect("a specification that the packager accepts");
    let signature = *package.signature();
    let mut platform = SoftwarePlatform::with_test_keys(PageServer::new(package));
    let mut pager: Pager = Pager::new();
    let started = pager.start(&mut platform, &signature, &mut FlowSig::new());
    if started.is_err() {
        // Refused: nothing of the application can be reached.
        let load = pager.load(&mut platform, spec.code_start, Width::Word);
        assert_eq!(load, Err(PagerError::NotStarted));
    }
    started
}

/// Found by the targets `packager` and `pager_layout`, in less than a
/// second each. Minimized input of `packager`, 16 bytes:
/// `bf 00 04 00 03 04 14 04 01 01 01 01 00 0a ff ff`.
///
/// The heap of this application runs over its code: the data section is
/// `0x1_0000..0x1_0900`, of which one page is initialized, and the code is
/// the page at `0x1_0400`. The device accepted the manifest. A load from
/// the heap above the code then made the pager create the pages of the
/// heap from the first one that did not exist to the one accessed; it
/// found the page of the code among them, which is not a page of the
/// data, and stopped with `PagerError::Inconsistent`: the error that is
/// documented as "not reached without a fault", on an honest host and
/// with nothing faulted.
///
/// The device now refuses the manifest: a page is in one section.
#[test]
fn a_section_inside_the_range_that_another_grows_over() {
    let code = [0x13; PAGE_SIZE];
    let data = [0x44; PAGE_SIZE];
    let mut spec = AppSpec {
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
    assert_eq!(start(&spec), Err(PagerError::Manifest));

    // With a heap that ends where the code starts, it is an application
    // as any other.
    spec.heap_size = 0x300;
    assert!(start(&spec).is_ok());
}

/// The same with the stack: a page of the data lay in the stack section,
/// above the page that was accessed. The stack is created from the page
/// that is accessed up to the lowest one that exists, and the page of the
/// data was on the way.
#[test]
fn a_page_of_the_data_inside_the_stack() {
    let code = [0x13; PAGE_SIZE];
    let data = [0x44; PAGE_SIZE];
    let mut spec = AppSpec {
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
    assert_eq!(start(&spec), Err(PagerError::Manifest));

    // With a stack that ends where the data starts, it is an application
    // as any other.
    spec.stack_end = 0x0002_0200;
    assert!(start(&spec).is_ok());
}
