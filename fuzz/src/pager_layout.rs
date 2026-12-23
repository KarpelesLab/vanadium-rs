// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The pager on any manifest, with an honest host: the guest reads what
//! the package provided and what it wrote, wherever the sections are.
//!
//! # What is checked
//!
//! * A start on a signed manifest succeeds exactly when the manifest
//!   passes the documented checks, which [`runnable`] does again, and is
//!   `PagerError::Manifest` otherwise.
//! * Then every operation of the guest gives what the model gives: the
//!   bytes, or the refusal of an address that is in no section, of a
//!   write to the code, of an access across two pages. A page is of the
//!   first section that holds its first byte: code, data, stack.
//! * The pager goes on running: an honest host is never refused.
//! * Nothing panics and the glitch handler is not called.
//!
//! The checks are those of [`crate::honest`].
//!
//! # The input
//!
//! The three sections of a real application are far from each other, and
//! random bounds are too: nothing would touch. The input places each
//! section in one of four regions of 32 pages, at a page of the region:
//! with two sections in one region they are next to each other, or one
//! is inside the other. Two regions are at the ends of the address space.
//! The ends of the code and of the data, the start of the stack and
//! `bss` can be inside a page, which the packager never makes: the host
//! is a [`PlainHost`], which serves any manifest.
//!
//! [`runnable`]: crate::memory::runnable

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{Manifest, Section};

use crate::honest::{PlainHost, Session, Stats};
use crate::input::{Input, filler};
use crate::memory::{Layout, page_table};

/// Size of the description of the manifest in the input.
pub const HEADER: usize = 12;

/// Where a section can be: the start of the address space, where a
/// linker script puts the code, the middle, and the end.
const REGIONS: [u32; 4] = [0, 0x0001_0000, 0x7fff_f000, 0xffff_e000];

/// Offsets in a page, for the bounds that need not be at one.
const OFFSETS: [u32; 4] = [0, 1, 0x80, 0xff];

/// The manifest that the input describes, before its tree is set.
///
/// | Byte | Field |
/// |---|---|
/// | 0 | the region of the code, of the data and of the stack: two bits each; the two bits above: 0 to 2, a manifest that is left as it is, 3, one field changed as bytes 10 and 11 say |
/// | 1 | the page of the region where the code starts, modulo 32 |
/// | 2 | the pages of the code, less one, modulo 8; above, the offset of its end in its last page |
/// | 3 | the page where the data starts |
/// | 4 | the pages of initialized data, modulo 8; above, the pages of the heap, modulo 16 |
/// | 5 | the offset of `bss` in its page, and the offset of the end of the data: two bits each; above, the entry point: the start of the code and two bits of offset |
/// | 6 | the page where the stack ends, less one |
/// | 7 | the pages of the stack, less one, modulo 8; above, the offset of its start |
/// | 8 | the seed of the hash of the application |
/// | 9 | the seed of the values that the guest writes and receives |
/// | 10–11 | which byte of the manifest is changed, and the byte that is XORed to it |
pub fn manifest(header: [u8; HEADER]) -> Manifest {
    let [
        regions,
        code_at,
        code_len,
        data_at,
        data_len,
        offsets,
        stack_at,
        stack_len,
        hash,
        _,
        change_at,
        change,
    ] = header;
    let page = PAGE_SIZE as u32;
    let region = |index: u8| REGIONS[usize::from(index & 3)];
    let offset = |index: u8| OFFSETS[usize::from(index & 3)];
    let at = |index: u8| u32::from(index % 32) * page;
    // An end that would be past the last address is the last address.
    let end = |start: u32, len: u32| start.saturating_add(len);

    let code_start = region(regions) + at(code_at);
    let code_size = (u32::from(code_len % 8) + 1) * page;
    let code_end = end(code_start, code_size - offset(code_len >> 4));

    let data_start = region(regions >> 2) + at(data_at);
    let provided = u32::from(data_len % 8) * page;
    let heap = u32::from((data_len >> 3) % 16) * page;
    let bss = end(data_start, provided + offset(offsets));
    let data_end = end(data_start, provided + heap + offset(offsets >> 2)).max(bss);

    let stack_end = (region(regions >> 4) + at(stack_at)).saturating_add(page) & !(page - 1);
    let stack_size = (u32::from(stack_len % 8) + 1) * page;
    let stack_start = stack_end.saturating_sub(stack_size - offset(stack_len >> 4));

    let app_hash: [u8; 32] = filler(u64::from(hash), 32).try_into().expect("a digest");
    let mut manifest = Manifest {
        manifest_version: 1,
        name: [0; 32],
        version: [0; 16],
        app_hash,
        pc: code_start + u32::from(offsets >> 4 & 3),
        bss,
        code: Section::new(code_start, code_end),
        stack: Section::new(stack_start, stack_end),
        data: Section::new(data_start, data_end),
        tree_root: [0; 32],
        tree_size: 0,
        last_entry: Entry::new(0, 0),
    };
    manifest.name[..4].copy_from_slice(b"fuzz");
    if regions >> 6 == 3 {
        // One byte of the fields that the start checks or uses.
        let mut bytes = manifest.to_bytes();
        const FIELDS: [usize; 36] = {
            let mut fields = [0; 36];
            let mut index = 0;
            while index < 36 {
                // The version, then the entry point, `bss` and the
                // sections.
                fields[index] = if index < 4 { index } else { 80 + index };
                index += 1;
            }
            fields
        };
        bytes[FIELDS[usize::from(change_at) % FIELDS.len()]] ^= change;
        manifest = Manifest::parse(&bytes).expect("the size of a manifest");
    }
    manifest
}

/// Runs the session that `data` describes: a manifest, then operations.
pub fn run_with_stats(data: &[u8]) -> Option<Stats> {
    let mut input = Input::new(data);
    let header = input.array::<HEADER>()?;
    let seed = header[9];
    let host = PlainHost::new(manifest(header))?;
    let manifest = host.manifest().clone();
    let signature = host.signature();
    let memory = host.memory();
    // The pages around the bounds of the sections, and around `bss`,
    // where the heap starts.
    let table = page_table(&Layout::of(&manifest), &[manifest.bss]);
    let session = Session::start(host, &manifest, &signature, memory, table, seed)?;
    Some(session.run(&mut input))
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    run_with_stats(data);
}
