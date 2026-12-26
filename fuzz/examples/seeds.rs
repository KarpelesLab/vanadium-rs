// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Writes the seed inputs of the targets: `seeds/<target>/<name>`.
//!
//! ```sh
//! cargo run --release --example seeds -- seeds
//! ```
//!
//! A seed is a small input that reaches far: an honest session, a replay,
//! a commit that is not acknowledged. Each is built here from the fields
//! of its format, so that it can be read and made again when a format
//! changes, and is run through its target before it is written.

use std::path::Path;

use vanadium_rs::cpu::reg;
use vanadium_rs::ecall::number;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{
    COMMIT_REQUEST_SIZE, CommitRequest, MAX_RESPONSE_SIZE, PageResponse, SendRequest, exit_request,
    fatal_request, manifest_request, page_request, recv_request, write_commit_response,
};
use vanadium_rs_fuzz::guest::{Program, Second, Shape};
use vanadium_rs_fuzz::honest::{self, PlainHost};
use vanadium_rs_fuzz::memory::{Layout, page_of, page_table};
use vanadium_rs_fuzz::{
    TARGETS, abort_on_glitch, merkle, model, packager, page_server, pager_host, pager_layout,
    pager_start, vm, vm_host,
};
use vanadium_rs_host::package::Package;
use vanadium_rs_host::tree::Tree;

/// The place of `addr` in `table`: the index of its page, then its
/// offset.
fn place(table: &[u32], addr: u32) -> u16 {
    let index = table.iter().position(|page| *page == page_of(addr));
    let index = index.unwrap_or_else(|| panic!("{addr:#x} is not in the table"));
    (index as u16) << 8 | (addr & 0xff) as u16
}

/// A session of `pager_host`.
struct Hosted {
    bytes: Vec<u8>,
    table: Vec<u32>,
}

/// An edit of a reply: the exchange, counted from 1, the action and its
/// parameters.
type Edit = (u8, u8, u16, u8);

/// No edit: an honest host.
const HONEST: Edit = (0, 0, 0, 0);

impl Hosted {
    /// `caches` is 0 for one slot in each cache, 1 for three, two and two.
    fn new(caches: u8, layout: usize) -> Self {
        let package = pager_host::package(layout);
        Self {
            bytes: vec![caches | (layout as u8) << 1, 0x5e],
            table: pager_host::page_table(&Layout::of(package.manifest())),
        }
    }

    /// The platform of the session reports the length that the host
    /// claims.
    fn any_length(mut self) -> Self {
        self.bytes[0] |= pager_host::ANY_LENGTH;
        self
    }

    fn op(&mut self, op: u8, addr: u32, arg: u16, (at, action, a, b): Edit) -> &mut Self {
        let operation = pager_host::Operation {
            op,
            place: place(&self.table, addr),
            arg,
            at,
            action,
            a,
            b,
        };
        self.bytes.extend(operation.to_bytes());
        self
    }
}

fn pager_host_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use pager_host::op::*;
    let (code, data, heap, stack) = (0x0001_0000, 0x0002_0000, 0x0002_0300, 0x7fff_fc00);

    // Every operation, with an honest host.
    let mut honest = Hosted::new(1, 0);
    honest
        .op(FETCH, code, 0, HONEST)
        .op(FETCH, code + 0xfe, 0, HONEST)
        .op(FETCH, code + 0x3fe, 0, HONEST)
        .op(FETCH | 0x10, code + 1, 0, HONEST)
        .op(LOAD_WORD, data + 4, 0, HONEST)
        .op(LOAD_HALF, data + 0x1fe, 0, HONEST)
        .op(LOAD_BYTE, data + 0x2ff, 0, HONEST)
        .op(LOAD_WORD, data + 0xfe, 0, HONEST)
        .op(STORE_WORD, data + 0x10, 1, HONEST)
        .op(STORE_BYTE, data + 0x100, 2, HONEST)
        .op(STORE_HALF, stack + 0x3f0, 3, HONEST)
        .op(STORE_WORD, heap, 4, HONEST)
        .op(STORE_WORD, code, 5, HONEST)
        .op(READ, data + 0x80, 600, HONEST)
        .op(WRITE, data + 0x90, 700, HONEST)
        .op(READ, data + 0x80, 767, HONEST)
        .op(SEND, data, 300, HONEST)
        .op(SEND, data, 599, HONEST)
        .op(RECEIVE, data + 0x100, 400, HONEST)
        .op(RECEIVE | 0x10, stack + 0x200, 0xffff, HONEST)
        .op(WRITE, code + 0x3f0, 32, HONEST)
        .op(READ, data + 0x6f0, 600, HONEST)
        .op(NOTICE, 0, 7, HONEST)
        .op(START, 0, 0, HONEST)
        .op(RESTART, 0, 0, HONEST)
        .op(LOAD_WORD, data + 0x10, 0, HONEST)
        .op(NOTICE | 0x10, 0, 0, HONEST);

    // One slot in each cache: every access of another page commits one.
    let mut evictions = Hosted::new(0, 0);
    for page in 0..7 {
        evictions.op(STORE_WORD, data + page * 0x100 + 8, page as u16, HONEST);
    }
    for page in 0..4 {
        evictions.op(STORE_HALF, stack + page * 0x100 + 0x40, page as u16, HONEST);
    }
    for page in 0..7 {
        evictions.op(LOAD_WORD, data + page * 0x100 + 8, 0, HONEST);
    }
    evictions
        .op(WRITE, data + 0xf0, 700, HONEST)
        .op(FETCH, code + 0x1fe, 0, HONEST)
        .op(READ, stack, 768, HONEST);

    // Old versions of a page, each with the proof it had, and each half
    // of one with the other half of the current one.
    let (a, b) = (data, data + 0x100);
    let mut replay = Hosted::new(0, 0);
    replay
        .op(STORE_WORD, a, 1, HONEST)
        .op(LOAD_WORD, b, 0, HONEST)
        .op(LOAD_WORD, a, 0, HONEST)
        .op(STORE_WORD, a, 2, HONEST)
        .op(LOAD_WORD, b, 0, HONEST)
        .op(LOAD_WORD, a, 0, (2, 6, 0, 0))
        .op(LOAD_WORD, a, 0, (2, 6, 1, 0))
        .op(LOAD_WORD, a, 0, (2, 7, 1, 0))
        // Its data and its MAC at the counter of the current one, then
        // the page of another address.
        .op(LOAD_WORD, a, 0, (2, 7, 1, 2))
        .op(LOAD_WORD, a, 0, (2, 7, 1, 3))
        .op(LOAD_WORD, a, 0, (2, 8, 1, 0))
        .op(LOAD_WORD, a, 0, (2, 5, 3, 0))
        .op(LOAD_WORD, a, 0, HONEST)
        .op(READ, a, 512, HONEST);

    // A page of an earlier launch, and a manifest that is not the one
    // that was signed.
    let mut launches = Hosted::new(0, 0);
    launches
        .op(STORE_WORD, a, 1, HONEST)
        .op(LOAD_WORD, b, 0, HONEST)
        .op(LOAD_WORD, a, 0, HONEST)
        .op(RESTART, 0, 0, HONEST)
        .op(LOAD_WORD, a, 0, (1, 6, 1, 0))
        .op(LOAD_WORD, b, 0, (1, 5, 0, 0))
        .op(RESTART, 0, 0, (1, 2, 700, 0))
        .op(LOAD_WORD, a, 0, HONEST)
        .op(RESTART, 0, 0, (1, 3, 100, 0))
        .op(RESTART, 0, 0, (1, 1, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(LOAD_WORD, a, 0, HONEST);

    // Counters that no host can authenticate, forged with the keys of the
    // launch, and the plain edits of a page.
    let mut forged = Hosted::new(1, 0);
    forged
        .op(FETCH, code, 0, (1, 11, 0, 0))
        .op(FETCH, code, 0, (1, 11, 0, 4))
        .op(FETCH, code, 0, (1, 11, 7, 2))
        .op(LOAD_WORD, a, 0, (1, 11, 0, 0))
        .op(LOAD_WORD, a, 0, (1, 11, 0, 3))
        .op(FETCH, code, 0, (1, 2, 5, 0))
        .op(FETCH, code, 0, (1, 2, 256 * 8 + 1, 0))
        .op(FETCH, code, 0, (1, 3, 291, 0))
        .op(FETCH, code, 0, (1, 4, 0, 0))
        .op(FETCH, code, 0, (1, 15, 0, 0))
        .op(LOAD_WORD, a, 0, (1, 12, 0, 0))
        .op(LOAD_WORD, a, 0, (1, 13, 1, 0))
        .op(LOAD_WORD, a, 0, (1, 13, 0, 1))
        .op(LOAD_WORD, a, 0, (1, 14, 0, b'L'))
        .op(LOAD_WORD, a, 0, (1, 14, 1, b'x'))
        .op(LOAD_WORD, a, 0, (1, 10, 292, 9))
        .op(LOAD_WORD, a, 0, (1, 9, 300, 1))
        .op(FETCH, code, 0, HONEST)
        .op(LOAD_WORD, a, 0, HONEST);

    // Commits that are not acknowledged: the pager stops, and a reset
    // starts it again.
    let mut stops = Hosted::new(0, 0);
    stops
        .op(STORE_WORD, a, 1, HONEST)
        .op(LOAD_WORD, b, 0, (1, 2, 9, 0))
        .op(LOAD_WORD, a, 0, HONEST)
        .op(STORE_WORD, a, 2, HONEST)
        .op(NOTICE, 0, 1, HONEST)
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, a, 3, HONEST)
        .op(LOAD_WORD, b, 0, (1, 1, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, heap + 0x200, 4, (3, 3, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(WRITE, a + 0x80, 600, (2, 12, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, a, 5, HONEST)
        .op(LOAD_WORD, b, 0, (1, 6, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(WRITE, a + 0x80, 600, (2, 2, 3, 0))
        .op(READ, a, 768, HONEST)
        .op(SEND, a, 100, (1, 4, 0, 0))
        .op(RECEIVE, a, 100, (1, 4, 60, 0))
        .op(RECEIVE, a, 100, (1, 3, 50, 0))
        .op(NOTICE, 0, 0, (1, 4, 0, 0))
        .op(LOAD_WORD, a, 0, HONEST);

    // Operations that fail halfway, each followed by a read of what they
    // must have left: a buffer write whose second page is refused, a
    // receive of more than was asked, a send whose second page is cut.
    // Then a page with its proof of one node taken away, and a new page
    // whose first commit is not acknowledged.
    let mut halfway = Hosted::new(0, 0);
    halfway
        .op(WRITE, a + 0x80, 600, (3, 2, 5, 0))
        .op(READ, a, 768, HONEST)
        .op(RECEIVE, a + 0xf0, 300, (1, 4, 20, 9))
        .op(READ, a, 768, HONEST)
        .op(SEND, a + 0x80, 400, (4, 3, 100, 0))
        .op(SEND, a, 100, HONEST)
        .op(LOAD_WORD, a + 0x200, 0, (2, 12, 0, 0))
        .op(LOAD_WORD, a + 0x200, 0, HONEST)
        .op(STORE_WORD, heap, 7, (2, 2, 41, 0))
        .op(LOAD_WORD, a, 0, HONEST)
        .op(RESTART, 0, 0, HONEST)
        .op(READ, a, 768, HONEST);

    // The three sections next to each other, from address 0.
    let mut adjacent = Hosted::new(1, 1);
    adjacent
        .op(FETCH, 0x2fc, 0, HONEST)
        .op(FETCH, 0x2fe, 0, HONEST)
        .op(READ, 0x2f0, 768, HONEST)
        .op(WRITE, 0x7c0, 600, HONEST)
        .op(READ, 0x700, 768, HONEST)
        .op(WRITE, 0x2f0, 100, HONEST)
        .op(READ, 0xb80, 300, HONEST)
        .op(LOAD_WORD, 0, 0, HONEST)
        .op(STORE_WORD, 0xbfc, 1, HONEST);

    // No initialized data: the tree starts empty. A stack that starts in
    // the middle of a page.
    let mut empty = Hosted::new(0, 2);
    empty
        .op(STORE_WORD, 0x8000_0000, 1, HONEST)
        .op(STORE_WORD, 0x8000_0200, 2, HONEST)
        .op(STORE_WORD, 0xffff_fe00, 3, HONEST)
        .op(LOAD_WORD, 0xffff_fb80, 0, HONEST)
        .op(LOAD_WORD, 0xffff_fc00, 0, HONEST)
        .op(LOAD_WORD, 0x8000_0000, 0, HONEST)
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, 0x8000_0000, 1, (1, 4, 32, 7))
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, 0x8000_0100, 1, (2, 12, 0, 0))
        .op(FETCH, 0x41fe, 0, HONEST);

    // A platform that reports the length that the host claims, and a
    // reply that is longer than the buffer of the device to each kind of
    // exchange: the manifest, a page, the commit of a page that the tree
    // has, the commit that creates the second page of the heap, a
    // receive, a send and the two notices. The lengths are the reply's
    // own and the three larger ones.
    let mut lengths = Hosted::new(0, 0).any_length();
    lengths
        .op(RESTART, 0, 0, (1, 15, 0, 0))
        .op(RESTART, 0, 0, (1, 15, 0, 3))
        .op(RESTART, 0, 0, HONEST)
        .op(FETCH, code, 0, (1, 15, 0, 1))
        .op(LOAD_WORD, a, 0, (1, 15, 3, 2))
        .op(STORE_WORD, a, 1, HONEST)
        .op(LOAD_WORD, b, 0, (1, 15, 0, 3))
        .op(RESTART, 0, 0, HONEST)
        .op(STORE_WORD, heap + 0x200, 4, (2, 15, 0, 0))
        .op(RESTART, 0, 0, HONEST)
        .op(RECEIVE, a, 100, (1, 15, 0, 1))
        .op(SEND, a, 100, (1, 15, 0, 2))
        .op(NOTICE, 0, 0, (1, 15, 0, 3))
        .op(NOTICE | 0x10, 0, 0, (1, 15, 9, 0))
        .op(LOAD_WORD, a, 0, HONEST);

    vec![
        ("honest", honest.bytes),
        ("evictions", evictions.bytes),
        ("replay", replay.bytes),
        ("launches", launches.bytes),
        ("forged", forged.bytes),
        ("stops", stops.bytes),
        ("halfway", halfway.bytes),
        ("adjacent", adjacent.bytes),
        ("empty_tree", empty.bytes),
        ("lengths", lengths.bytes),
    ]
}

/// The first byte of a guest of `vm` and `vm_host`: one slot in each
/// cache, or three, two and two.
const SMALL: u8 = 0;
const LARGE: u8 = 1;
/// The application: sections apart, sections that touch from address 0,
/// and no initialized data.
const APART: u8 = 0;
const TOUCHING: u8 = 1 << 1;
const EMPTY: u8 = 2 << 1;
/// The entry point is two bytes after the start of the code.
const SHIFTED: u8 = 1 << 3;
/// For `vm_host`: the platform reports the length that the host claims.
const ANY_LENGTH: u8 = 1 << 7;

/// The sections of the application whose sections are apart.
const CODE: u32 = 0x0001_0000;
const DATA: u32 = 0x0002_0000;
const HEAP: u32 = 0x0002_0200;
const STACK: u32 = 0x7fff_fc00;

/// A guest that does what a small application does: prints, sends,
/// computes with the host, keeps a word, and exits with a code.
fn hello(program: &mut Program) {
    program
        .call(number::DEBUG, DATA + 0x10, Second::Value(32))
        .call(number::SEND, DATA, Second::Value(64))
        .value(reg::A0, 7)
        .ecall(number::HOST_ADD)
        .address(reg::S0, HEAP)
        .store(2, reg::A0, reg::S0, 0)
        .load(2, reg::A1, reg::S0, 0)
        .call(number::SEND, HEAP, Second::Value(4))
        .value(reg::A0, 42)
        .ecall(number::EXIT);
}

/// Stores and loads of every width at the bounds of the pages of the
/// data and of the stack, then a store over two pages.
fn widths(program: &mut Program) {
    program
        .address(reg::S0, DATA + 0x100)
        .address(reg::S1, STACK + 0x300)
        .value(reg::A1, 0xffff_fffe)
        .store(2, reg::A1, reg::S0, 0)
        .store(1, reg::A1, reg::S0, 0xfe)
        .store(0, reg::A1, reg::S0, 0xff)
        .store(2, reg::A1, reg::S0, -4)
        .store(2, reg::A1, reg::S1, 0xfc)
        .store(1, reg::A1, reg::S1, -0x200)
        .load(0, reg::A2, reg::S0, 0xff)
        .load(3, reg::A3, reg::S0, 0xff)
        .load(1, reg::A4, reg::S0, 0xfe)
        .load(4, reg::A5, reg::S0, 0xfe)
        .load(2, reg::T3, reg::S1, 0xfc)
        .load(2, reg::T6, reg::S0, -0x100)
        .address(reg::A3, CODE + 0x80)
        .load(2, reg::T1, reg::A3, 0)
        .call(number::SEND, DATA + 0xf0, Second::Value(0x120))
        .store(2, reg::A1, reg::S0, 0xfe);
}

/// A loop that stores to five pages of the data and four of the stack,
/// a loop that loads them back, and sends of what they hold: with one
/// slot in each cache, every access of another page commits one.
fn evictions(program: &mut Program) {
    program
        .address(reg::S0, DATA)
        .address(reg::S1, STACK)
        .value(reg::T1, 5)
        // The loop: 16 bytes.
        .store(2, reg::T1, reg::S0, 8)
        .store(1, reg::T1, reg::S1, 0x42)
        .advance(reg::S0, 16, 16)
        .op_imm(0, reg::T1, reg::T1, -1)
        .branch(1, reg::T1, reg::ZERO, -16)
        .address(reg::S0, DATA)
        .value(reg::T1, 5)
        .load(2, reg::A2, reg::S0, 8)
        .advance(reg::S0, 16, 16)
        .op_imm(0, reg::T1, reg::T1, -1)
        .branch(1, reg::T1, reg::ZERO, -12)
        .address(reg::S1, STACK + 0x100)
        .store(2, reg::A2, reg::S1, 0)
        .address(reg::S1, STACK + 0x200)
        .store(2, reg::A2, reg::S1, 0)
        .call(number::SEND, DATA, Second::Value(512))
        .call(number::SEND, STACK, Second::Value(400))
        .call(number::SEND, DATA + 0x300, Second::Value(512))
        .call(number::RECV, DATA + 0x80, Second::Value(600))
        .call(number::SEND, DATA + 0x80, Second::Value(64))
        .value(reg::A0, 3)
        .ecall(number::EXIT);
}

/// A hash of messages of every size around a block, its digest sent,
/// then a second end of the same hash.
fn keccak(program: &mut Program) {
    let (context, digest) = (HEAP, HEAP + 0x1c0);
    program.call(number::KECCAK256_INIT, context, Second::Value(0));
    for size in [0, 1, 135, 136, 137, 400] {
        program.update(context, DATA + 0x30, size);
    }
    program
        .call(number::KECCAK256_FINAL, context, Second::Address(digest))
        .call(number::SEND, digest, Second::Value(32))
        .update(context, CODE, 272)
        .call(
            number::KECCAK256_FINAL,
            context,
            Second::Address(STACK + 0xf0),
        )
        .call(number::SEND, STACK + 0xf0, Second::Value(32))
        // The hash of no byte, in a context that is over two pages of
        // the stack.
        .call(number::KECCAK256_INIT, STACK + 0x180, Second::Value(0))
        .call(
            number::KECCAK256_FINAL,
            STACK + 0x180,
            Second::Address(digest),
        )
        .call(number::SEND, digest, Second::Value(32))
        .call(number::SEND, context, Second::Value(400));
}

/// A context that the guest writes itself: every value of the state and
/// of the block is data, and 135 waiting bytes are one less than a
/// block. Then the context that `spoil` makes of it, and a call that
/// must refuse it.
fn context(program: &mut Program, spoil: (u8, bool, u32), then: u32) {
    let (context, digest) = (HEAP, DATA + 0x40);
    program
        .call(number::KECCAK256_INIT, context, Second::Value(0))
        .update(context, DATA, 7)
        .poke(context, 5, false, 0xffff_fffe)
        .poke(context, 4, false, 0x8000_0000)
        .poke(context, 0, false, 135)
        .update(context, DATA, 1)
        .call(number::KECCAK256_FINAL, context, Second::Address(digest))
        .call(number::SEND, digest, Second::Value(32))
        .call(number::SEND, context, Second::Value(400))
        .poke(context, spoil.0, spoil.1, spoil.2);
    match then {
        number::KECCAK256_UPDATE => program.update(context, DATA, 1),
        _ => program.call(then, context, Second::Address(digest)),
    };
}

/// A hash whose context is in the scratch area of the guest, where the
/// records that say so meet without naming an address: a whole block,
/// then half of one, the digest, and the same context with a block size
/// that is not the rate.
fn scratch(program: &mut Program) {
    let digest = DATA + 0x40;
    program
        .call(number::KECCAK256_INIT, 0, Second::Value(0))
        .at_scratch()
        .update(0, DATA, 136)
        .at_scratch()
        .update(0, DATA + 0x88, 64)
        .at_scratch()
        .call(number::KECCAK256_FINAL, 0, Second::Address(digest))
        .at_scratch()
        .call(number::SEND, digest, Second::Value(32))
        .poke(0, 1, true, 0)
        .at_scratch()
        .call(number::KECCAK256_FINAL, 0, Second::Address(digest))
        .at_scratch();
}

/// Sends of every size up to the largest, a send of no byte at an
/// address that is in no section, and a send of one byte too many.
fn sends(program: &mut Program) {
    for size in [1, 511, 512] {
        program.call(number::SEND, DATA + 0x7f, Second::Value(size));
    }
    program
        .call(number::SEND, CODE + 0x500, Second::Value(256))
        .call(number::SEND, 0, Second::Value(0))
        .call(number::SEND, DATA, Second::Value(513));
}

/// Receives of every size, into the data, the stack and the code, and
/// over the end of the data: what came is sent back.
fn receives(program: &mut Program) {
    program
        .call(number::RECV, DATA + 0x10, Second::Value(100))
        .call(number::SEND, DATA, Second::Value(128))
        .call(number::RECV, HEAP + 0x20, Second::Value(300))
        .call(number::RECV, STACK + 0x10, Second::Value(4096))
        .call(number::RECV, STACK + 0x10, Second::Value(64))
        .call(number::RECV, DATA, Second::Value(0))
        .call(number::RECV, DATA + 0x80, Second::Value(1))
        .call(number::RECV, DATA, Second::Value(1349))
        .call(number::RECV, DATA, Second::Value(1350))
        .call(number::SEND, DATA + 0x300, Second::Value(512))
        .call(number::RECV, CODE + 0x100, Second::Value(64))
        .store(2, reg::A0, reg::SP, 0)
        .call(number::RECV, DATA + 0x480, Second::Value(512))
        .store(2, reg::A0, reg::SP, 4)
        .call(number::SEND, DATA + 0x400, Second::Value(256))
        .call(number::RECV, 0xffff_ff00, Second::Value(0xffff_ffff))
        .call(number::SEND, STACK + 0x3f0, Second::Value(16));
}

/// Reverses of one byte, of two, of an odd and an even number of rounds
/// and of the whole data, then one of a byte too many.
fn reverses(program: &mut Program) {
    for (at, size) in [
        (0, 1),
        (1, 2),
        (0x10, 129),
        (0x80, 128),
        (0xff, 65),
        (0, 1279),
    ] {
        program.call(number::REVERSE, DATA + at, Second::Value(size));
    }
    program
        .call(number::REVERSE, STACK + 0x100, Second::Value(512))
        .call(number::SEND, DATA, Second::Value(512))
        .call(number::SEND, DATA + 0x300, Second::Value(512))
        .call(number::REVERSE, DATA, Second::Value(4097));
}

/// Debug texts of every size up to the largest, then one byte too many.
fn texts(program: &mut Program) {
    for size in [1, 100, 1023] {
        program.call(number::DEBUG, DATA + 0xf0, Second::Value(size));
    }
    program
        .call(number::DEBUG, CODE, Second::Value(256))
        .call(number::DEBUG, 0, Second::Value(0))
        .call(number::DEBUG, DATA, Second::Value(1024));
}

/// The sections that touch: buffers over the code and the data, over
/// the data and the stack, and a context over both.
fn touching(program: &mut Program) {
    let (data, stack) = (0x600, 0xb00);
    program
        .call(number::SEND, data - 0x40, Second::Value(200))
        .call(number::REVERSE, stack - 0x80, Second::Value(256))
        .call(number::KECCAK256_INIT, stack - 0x100, Second::Value(0))
        .update(stack - 0x100, data - 0x20, 64)
        .call(
            number::KECCAK256_FINAL,
            stack - 0x100,
            Second::Address(stack - 0x10),
        )
        .call(number::SEND, stack - 0x10, Second::Value(32))
        .call(number::RECV, stack - 0x20, Second::Value(64))
        .call(number::DEBUG, data - 1, Second::Value(2))
        .address(reg::S0, 0)
        .load(2, reg::A2, reg::S0, 0)
        .address(reg::S1, stack)
        .store(2, reg::A2, reg::S1, 0)
        .load(2, reg::A3, reg::S1, -4)
        .call(number::RECV, data - 0x10, Second::Value(64))
        .call(number::SEND, stack + 0x3e0, Second::Value(32));
}

/// No initialized data: the first commits are of pages that the tree
/// does not have. Then a load in the page that the start of the stack
/// cuts, which is not of the stack.
fn empty(program: &mut Program) {
    let (data, stack) = (0x8000_0000, 0xffff_fc00);
    program
        .address(reg::S0, data)
        .address(reg::S1, stack)
        .value(reg::A1, 0x1_0000)
        .store(2, reg::A1, reg::S0, 0)
        .store(2, reg::A1, reg::S0, 0x100)
        .store(2, reg::A1, reg::S1, 0)
        .store(2, reg::A1, reg::S0, 0x1fc)
        .store(2, reg::A1, reg::S1, 0x1fc)
        .load(2, reg::A2, reg::S0, 0)
        .load(2, reg::A3, reg::S0, 0x100)
        .call(number::SEND, data, Second::Value(512))
        .call(number::RECV, data + 0x300, Second::Value(200))
        .call(number::SEND, stack, Second::Value(512))
        .load(2, reg::A4, reg::S1, -0x80);
}

/// Twelve calls, with the entry point two bytes into the code: an
/// instruction lies over the first two pages of the code, and one slot
/// of the cache serves its two halves.
fn straddle(program: &mut Program) {
    for _ in 0..12 {
        program.call(number::HOST_ADD, DATA, Second::Value(1));
    }
    program
        .address(reg::S0, CODE + 0xfc)
        .load(2, reg::A1, reg::S0, 0)
        .load(1, reg::A2, reg::S0, 4)
        .call(number::SEND, CODE + 0xf0, Second::Value(32));
}

/// Guests that are stopped by their first instruction, or nearly.
fn stops() -> Vec<(&'static str, Vec<u8>)> {
    let guest = |build: &dyn Fn(&mut Program)| {
        let mut program = Program::new(Shape(LARGE | APART));
        build(&mut program);
        program.input(&[LARGE | APART, 1, 0, 3])
    };
    vec![
        (
            "illegal",
            guest(&|program| {
                program.raw(0xffff_ffff);
            }),
        ),
        (
            "breakpoint",
            guest(&|program| {
                program.raw(0x0010_0073);
            }),
        ),
        (
            "short_breakpoint",
            guest(&|program| {
                program.halves(0x0001, 0x9002);
            }),
        ),
        (
            "unknown_call",
            guest(&|program| {
                program.ecall(13);
            }),
        ),
        (
            "jump_to_data",
            guest(&|program| {
                program.address(reg::S0, DATA).jump(3, false, reg::S0, 0);
            }),
        ),
        (
            "jump_past_code",
            guest(&|program| {
                program
                    .address(reg::S0, CODE + 0x5fe)
                    .jump(4, false, reg::S0, 0);
            }),
        ),
        (
            "store_to_code",
            guest(&|program| {
                program.address(reg::S0, CODE).store(2, reg::A0, reg::S0, 0);
            }),
        ),
        (
            "load_nowhere",
            guest(&|program| {
                program
                    .address(reg::S0, 0xffff_ff00)
                    .load(0, reg::A0, reg::S0, 0xff);
            }),
        ),
        (
            "reverse_nothing",
            guest(&|program| {
                program.call(number::REVERSE, DATA, Second::Value(0));
            }),
        ),
        (
            "reverse_code",
            guest(&|program| {
                program.call(number::REVERSE, CODE + 0x5c0, Second::Value(200));
            }),
        ),
        // One byte is its own reverse, and is written all the same.
        (
            "reverse_code_byte",
            guest(&|program| {
                program.call(number::REVERSE, CODE + 0x5c0, Second::Value(1));
            }),
        ),
        (
            "hash_past_memory",
            guest(&|program| {
                program
                    .call(number::KECCAK256_INIT, DATA, Second::Value(0))
                    .update(DATA, 0xffff_ff00, 512);
            }),
        ),
        // A loop that does not end: the run is cut, and goes on.
        (
            "spin",
            guest(&|program| {
                program.raw(0x0000_006f);
            }),
        ),
    ]
}

/// A loop that does not end, and stores to two pages of the data in
/// turn: with one slot in each cache, every store commits a page and
/// asks for the other one.
fn grind(program: &mut Program) {
    program
        .address(reg::S0, DATA + 0x100)
        .store(2, reg::S0, reg::S0, 0)
        .store(2, reg::S0, reg::S0, -0x100)
        .jump(0, false, reg::S0, -8);
}

/// The guests of `vm` and of `vm_host`, each with its first byte, how
/// the host answers its receives, and its name.
#[allow(clippy::type_complexity)]
fn guests() -> Vec<(&'static str, u8, u8, Box<dyn Fn(&mut Program)>)> {
    let spoiled =
        |spoil, then| Box::new(move |program: &mut Program| context(program, spoil, then));
    vec![
        ("hello", LARGE | APART, 0, Box::new(hello)),
        ("widths", LARGE | APART, 0, Box::new(widths)),
        ("evictions", SMALL | APART, 0, Box::new(evictions)),
        ("keccak", SMALL | APART, 0, Box::new(keccak)),
        (
            "context_rest",
            LARGE | APART,
            0,
            spoiled((0, false, 136), number::KECCAK256_UPDATE),
        ),
        (
            "context_block_size",
            LARGE | APART,
            0,
            spoiled((1, false, 137), number::KECCAK256_FINAL),
        ),
        (
            "context_tail",
            LARGE | APART,
            0,
            spoiled((3, true, 1), number::KECCAK256_FINAL),
        ),
        ("scratch", SMALL | APART, 0, Box::new(scratch)),
        ("sends", LARGE | APART, 0, Box::new(sends)),
        ("receives", SMALL | APART, 0b1110_0100, Box::new(receives)),
        // The same, from a host that always has what is asked for.
        ("receives_whole", LARGE | APART, 0, Box::new(receives)),
        ("reverses", SMALL | APART, 0, Box::new(reverses)),
        ("texts", LARGE | APART, 0, Box::new(texts)),
        ("touching", LARGE | TOUCHING, 0, Box::new(touching)),
        (
            "touching_shifted",
            SMALL | TOUCHING | SHIFTED,
            0b0100_0100,
            Box::new(touching),
        ),
        ("empty_tree", SMALL | EMPTY, 0, Box::new(empty)),
        ("straddle", SMALL | APART | SHIFTED, 0, Box::new(straddle)),
        ("grind", SMALL | APART, 0, Box::new(grind)),
    ]
}

fn vm_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let mut seeds = stops();
    for (index, (name, shape, feed, build)) in guests().into_iter().enumerate() {
        let mut program = Program::new(Shape(shape));
        build(&mut program);
        // One guest in two runs its second launch in one slice.
        let slices = (index % 2 * (index + 4)) as u8;
        seeds.push((name, program.input(&[shape, 0x5e, feed, slices])));
    }
    seeds
}

/// A lie of `vm_host`: the class of the exchange, its rank, the action
/// and its two parameters.
type Lie = (u8, u8, u8, u16, u8);

/// No lie.
const NONE: Lie = (0, 0, 0, 0, 0);

fn vm_host_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use vanadium_rs::cpu::Trap::{Fetch, Load, Store, Syscall};
    use vanadium_rs::pager::PagerError::{Counter, Mac, Proof, Response, Transport};
    use vm_host::End;

    let guests = guests();
    let seed = |guest: &str, more: u8, lies: [Lie; vm_host::LIES]| {
        let (_, shape, feed, build) = guests
            .iter()
            .find(|(name, ..)| *name == guest)
            .expect("a guest of the list");
        let shape = shape | more;
        let mut program = Program::new(Shape(shape));
        build(&mut program);
        let mut header = vec![shape, 0x5e, *feed, 0];
        for (class, index, action, a, b) in lies {
            let [a0, a1] = a.to_le_bytes();
            header.extend([class, index, action, a0, a1, b]);
        }
        program.input(&header)
    };
    // The session of `guest` with a host that tells one lie, to the
    // first exchange of its class that makes the session end as `wanted`
    // says. The rank is found here, not written: it follows what the
    // device asks for, and when.
    let found = |guest: &str,
                 more: u8,
                 lie: (u8, u8, u16, u8),
                 wanted: &dyn Fn(&vm_host::Stats) -> bool| {
        let (class, action, a, b) = lie;
        let at = |index| {
            let bytes = seed(guest, more, [(class, index, action, a, b), NONE, NONE]);
            let stats = vm_host::run_with_stats(&bytes).expect("a whole header");
            wanted(&stats).then_some(bytes)
        };
        let bytes = (0..96).find_map(at);
        bytes.unwrap_or_else(|| panic!("no lie {lie:?} ends {guest} as wanted"))
    };
    let stopped = |guest: &str, more: u8, lie: (u8, u8, u16, u8), end: End| {
        found(guest, more, lie, &|stats| stats.end == end)
    };
    // The classes of the exchanges.
    let (any, manifest, code, page, commit, send, receive, exit) = (0, 1, 2, 3, 4, 5, 6, 7);
    // Every guest on an honest host: what the fuzzer makes its lies
    // from.
    let plain = guests.iter().map(|(name, ..)| {
        let named: &'static str = Box::leak(format!("plain_{name}").into_boxed_str());
        (named, seed(name, 0, [NONE; 3]))
    });
    let mut seeds: Vec<(&'static str, Vec<u8>)> = plain.collect();
    // And the guests that are stopped at once: no lie, after the first
    // three bytes of their header.
    seeds.extend(stops().into_iter().map(|(name, bytes)| {
        let named: &'static str = Box::leak(format!("plain_{name}").into_boxed_str());
        let (header, records) = bytes.split_at(vm::HEADER);
        let lies = [0; vm_host::HEADER - 3];
        (named, [&header[..3], &lies, records].concat())
    }));
    seeds.extend([
        // Three starts that are refused, then the run.
        (
            "manifest",
            seed(
                "hello",
                0,
                [
                    (manifest, 0, 2, 700, 0),
                    (manifest, 1, 3, 100, 0),
                    (any, 2, 1, 0, 0),
                ],
            ),
        ),
        // A page of the code with a bit flipped, under a fetch and under
        // a load.
        (
            "code_mac",
            stopped("hello", 0, (code, 2, 5, 0), End::Stopped(Fetch, Mac)),
        ),
        (
            "code_load",
            stopped("straddle", 0, (code, 2, 5, 0), End::Stopped(Load, Mac)),
        ),
        // A page of the code at a counter that the host cannot
        // authenticate, forged with the key of the launch, and one that
        // is cut short.
        (
            "code_counter",
            stopped(
                "straddle",
                0,
                (code, 11, 0, 0),
                End::Stopped(Fetch, Counter),
            ),
        ),
        (
            "code_cut",
            stopped(
                "straddle",
                0,
                (code, 3, 291, 0),
                End::Stopped(Fetch, Response),
            ),
        ),
        // An older version of a page of the data, with the proof it had.
        (
            "old_page",
            stopped("evictions", 0, (page, 6, 0, 0), End::Stopped(Load, Proof)),
        ),
        // The page of another address.
        (
            "other_page",
            stopped("evictions", 0, (page, 7, 0, 3), End::Stopped(Load, Mac)),
        ),
        // A page without a node of its proof, in the buffer of a send.
        (
            "page_proof",
            stopped(
                "evictions",
                0,
                (page, 12, 0, 0),
                End::Stopped(Syscall, Proof),
            ),
        ),
        // Commits that are not acknowledged: under a store, a load, and
        // a system call.
        (
            "commit_store",
            stopped(
                "evictions",
                0,
                (commit, 2, 9, 0),
                End::Stopped(Store, Proof),
            ),
        ),
        (
            "commit_load",
            stopped(
                "evictions",
                0,
                (commit, 12, 0, 0),
                End::Stopped(Load, Proof),
            ),
        ),
        (
            "commit_call",
            stopped(
                "evictions",
                0,
                (commit, 1, 0, 0),
                End::Stopped(Syscall, Transport),
            ),
        ),
        // The first commit of a page that the tree does not have.
        (
            "commit_new",
            stopped(
                "empty_tree",
                0,
                (commit, 4, 32, 7),
                End::Stopped(Store, Response),
            ),
        ),
        // A reply to a send that is not empty.
        (
            "send_reply",
            stopped(
                "evictions",
                0,
                (send, 4, 0, 0),
                End::Stopped(Syscall, Response),
            ),
        ),
        // A page of the buffer of a hash and of a reverse, and a commit
        // under them.
        (
            "hash_page",
            stopped("keccak", 0, (page, 10, 256, 9), End::Stopped(Syscall, Mac)),
        ),
        (
            "hash_commit",
            stopped(
                "keccak",
                0,
                (commit, 13, 1, 1),
                End::Stopped(Syscall, Proof),
            ),
        ),
        (
            "reverse_page",
            stopped(
                "reverses",
                0,
                (page, 12, 0, 0),
                End::Stopped(Syscall, Proof),
            ),
        ),
        // A receive that fails, one that gives more than was asked for,
        // and one whose destination is refused.
        (
            "receive_fails",
            stopped(
                "receives",
                0,
                (receive, 1, 0, 0),
                End::Stopped(Syscall, Transport),
            ),
        ),
        (
            "receive_more",
            stopped(
                "receives",
                0,
                (receive, 4, 65, 3),
                End::Stopped(Syscall, Response),
            ),
        ),
        (
            "receive_page",
            stopped(
                "receives",
                0,
                (page, 2, 2100, 0),
                End::Stopped(Syscall, Mac),
            ),
        ),
        // The reply to the exit request is not read.
        (
            "exit_reply",
            seed("hello", 0, [(exit, 0, 4, 9, 9), NONE, NONE]),
        ),
        (
            "exit_fails",
            seed("evictions", 0, [(exit, 0, 1, 0, 0), NONE, NONE]),
        ),
        // An edit that the pager must accept: the side of a node of a
        // proof, spelled otherwise.
        (
            "accepted",
            found("evictions", 0, (page, 14, 0, b'x'), &|stats| {
                stats.accepted == 1 && matches!(stats.end, End::Honest(_))
            }),
        ),
        (
            "accepted_commit",
            found("evictions", 0, (commit, 14, 1, b'r'), &|stats| {
                stats.accepted == 1 && matches!(stats.end, End::Honest(_))
            }),
        ),
        // A length that the buffer of the device does not hold, which
        // the platform reports as it is: the manifest, a page, the two
        // kinds of commits, a send, a receive and the exit request. The
        // lengths are the reply's own and the three larger ones.
        (
            "long_manifest",
            seed(
                "hello",
                ANY_LENGTH,
                [(manifest, 0, 15, 0, 1), (manifest, 1, 15, 9, 2), NONE],
            ),
        ),
        (
            "long_code",
            stopped(
                "hello",
                ANY_LENGTH,
                (code, 15, 0, 3),
                End::Stopped(Fetch, Response),
            ),
        ),
        (
            "long_page",
            stopped(
                "evictions",
                ANY_LENGTH,
                (page, 15, 1, 0),
                End::Stopped(Load, Response),
            ),
        ),
        (
            "long_commit",
            stopped(
                "evictions",
                ANY_LENGTH,
                (commit, 15, 0, 2),
                End::Stopped(Load, Response),
            ),
        ),
        (
            "long_first_commit",
            stopped(
                "empty_tree",
                ANY_LENGTH,
                (commit, 15, 0, 1),
                End::Stopped(Store, Response),
            ),
        ),
        (
            "long_send",
            stopped(
                "sends",
                ANY_LENGTH,
                (send, 15, 0, 3),
                End::Stopped(Syscall, Response),
            ),
        ),
        (
            "long_receive",
            stopped(
                "receives",
                ANY_LENGTH,
                (receive, 15, 0, 1),
                End::Stopped(Syscall, Response),
            ),
        ),
        (
            "long_exit",
            seed("hello", ANY_LENGTH, [(exit, 0, 15, 0, 2), NONE, NONE]),
        ),
        // The same without that platform: a transport error.
        (
            "long_page_refused",
            stopped(
                "evictions",
                0,
                (page, 15, 1, 0),
                End::Stopped(Load, Transport),
            ),
        ),
    ]);
    seeds
}

/// The operations of an honest session, on the pages of `table`.
fn guest(table: &[u32], operations: &[(u8, u32, u16)]) -> Vec<u8> {
    let bytes = operations.iter().flat_map(|(op, addr, arg)| {
        let operation = honest::Operation {
            op: *op,
            place: place(table, *addr),
            arg: *arg,
        };
        operation.to_bytes()
    });
    bytes.collect()
}

/// Operations that go through the sections of `layout`: around the
/// start of each, and where the data and the stack grow.
fn tour(layout: &Layout, bss: u32) -> Vec<(u8, u32, u16)> {
    use honest::op::*;
    let (code, data, stack) = (layout.code.start, layout.data.start, layout.stack.end);
    let heap = page_of(bss);
    vec![
        (FETCH, code, 0),
        (FETCH, code + 0xfe, 0),
        (FETCH_ANY, code + 1, 0),
        (LOAD + 2, data, 0),
        (STORE + 2, data + 8, 1),
        (STORE, heap, 2),
        (STORE + 1, heap.wrapping_add(0x100), 3),
        (STORE + 2, stack.wrapping_sub(0x100), 4),
        (STORE + 2, stack.wrapping_sub(0x200), 5),
        (WRITE, data + 0x80, 300),
        (READ, data, 512),
        (READ, code + 0x80, 300),
        (SEND, data, 200),
        (RECEIVE, data + 2, 300),
        (WRITE, stack.wrapping_sub(0x180), 500),
        (READ, stack.wrapping_sub(0x200), 599),
        (LOAD + 2, heap, 0),
        (STORE + 2, code, 6),
    ]
}

fn pager_layout_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let seed = |header: [u8; pager_layout::HEADER]| {
        let host = PlainHost::new(pager_layout::manifest(header)).expect("a small application");
        let manifest = host.manifest();
        let layout = Layout::of(manifest);
        let table = page_table(&layout, &[manifest.bss]);
        let operations = guest(&table, &tour(&layout, manifest.bss));
        [&header[..], &operations].concat()
    };
    // The regions of the code, of the data and of the stack, and what is
    // done to the manifest.
    let regions =
        |code: u8, data: u8, stack: u8, mode: u8| code | data << 2 | stack << 4 | mode << 6;
    vec![
        // As a linker script places them.
        (
            "apart",
            seed([regions(1, 2, 3, 0), 0, 3, 0, 0x1b, 0, 20, 3, 1, 2, 0, 0]),
        ),
        // One after the other.
        (
            "adjacent",
            seed([regions(1, 1, 1, 0), 0, 1, 2, 0x1a, 0, 9, 2, 1, 2, 0, 0]),
        ),
        // At the end of the address space: the code holds its last page.
        (
            "top",
            seed([regions(3, 3, 3, 0), 31, 0, 8, 0x12, 0, 6, 2, 1, 2, 0, 0]),
        ),
        // Ends that are inside a page, and a `bss` that is.
        (
            "inside_a_page",
            seed([
                regions(1, 2, 3, 0),
                0,
                0x13,
                0,
                0x1b,
                0x0a,
                20,
                0x23,
                1,
                2,
                0,
                0,
            ]),
        ),
        // A manifest that the device refuses: its version.
        (
            "refused",
            seed([regions(1, 2, 3, 3), 0, 3, 0, 0x1b, 0, 20, 3, 1, 2, 0, 3]),
        ),
    ]
}

fn packager_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let seed = |header: [u8; packager::HEADER]| {
        let spec = packager::Spec::read(header);
        let Ok(package) = Package::build(&spec.spec()) else {
            return header.to_vec();
        };
        let manifest = package.manifest();
        let layout = Layout::of(manifest);
        let table = page_table(&layout, &[manifest.bss]);
        let operations = guest(&table, &tour(&layout, manifest.bss));
        [&header[..], &operations].concat()
    };
    let regions = |code: u8, data: u8, stack: u8| code | data << 2 | stack << 4;
    vec![
        (
            "apart",
            seed([regions(1, 2, 3), 0, 4, 0, 3, 4, 20, 4, 1, 7, 2]),
        ),
        (
            "adjacent",
            seed([regions(1, 1, 1), 0, 2, 2, 2, 3, 9, 3, 0x21, 7, 2]),
        ),
        // The data starts inside the code: two pages at one address.
        (
            "data_in_the_code",
            seed([regions(1, 1, 3), 0, 4, 2, 4, 2, 20, 4, 0x43, 7, 2]),
        ),
        // The heap grows over the code: no device starts it. The input
        // on which the targets found a pager that did.
        (
            "heap_over_the_code",
            seed([0xbf, 0, 4, 0, 3, 4, 20, 4, 1, 1, 1]),
        ),
        // One of each refusal that a number can cause.
        (
            "no_code",
            seed([regions(1, 2, 3), 0, 0, 0, 3, 4, 20, 4, 1, 7, 2]),
        ),
        (
            "code_length",
            seed([regions(1, 2, 3), 0, 0xe4, 0, 3, 4, 20, 4, 1, 7, 2]),
        ),
        (
            "stack_range",
            seed([regions(1, 2, 3), 0, 4, 0, 3, 4, 20, 0, 1, 7, 2]),
        ),
        (
            "heap_size",
            seed([regions(1, 2, 3), 0, 4, 0, 3, 0xe4, 20, 4, 1, 7, 2]),
        ),
        // Two at once, a stack of no page that does not end at a page:
        // the refusal is the first of the documented order.
        (
            "stack_end",
            seed([regions(1, 2, 3), 0, 4, 0, 3, 4, 0xf4, 0, 1, 7, 2]),
        ),
        // The code wraps around the address space: built, and refused by
        // the device.
        (
            "wraps",
            seed([regions(3, 2, 1), 31, 4, 0, 3, 4, 20, 4, 1, 7, 2]),
        ),
    ]
}

fn pager_start_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use pager_start::flag::*;
    let valid = pager_start::valid_manifest().to_bytes();
    let zeros = [0; 160];
    // The operations of the guest, then the script of the host.
    let layout = Layout::of(&pager_start::valid_manifest());
    let table = page_table(&layout, &[0x0002_0000]);
    let guest = |operations: &[(u8, u32, u8)]| -> Vec<u8> {
        let bytes = operations.iter().flat_map(|(kind, addr, arg)| {
            let [p0, p1] = place(&table, *addr).to_le_bytes();
            [*kind, p0, p1, *arg]
        });
        bytes.collect()
    };
    let operations = guest(&[
        (0, 0x0001_0000, 1),
        (0, 0x0001_00fe, 1),
        (1, 0x0001_0010, 2),
        (2, 0x0002_0000, 2),
        (1, 0x0002_0000, 2),
        (2, 0x7fff_ff00, 2),
        (2, 0x0002_0100, 2),
        (3, 0x0001_0080, 100),
        (1, 0x0002_0000, 2),
        (0, 0x0001_0200, 1),
        (1, 0, 0),
        (2, 0x0001_0000, 0),
    ]);
    let start = |flags: u8, length: u8, a: u8, manifest: &[u8], rest: &[u8]| {
        let count = (rest.len() / pager_start::RECORD).min(12) as u8;
        [&[flags, length, a, 0, count, 1][..], manifest, rest].concat()
    };
    let mut version = zeros;
    version[0] = 3;
    let mut stack_end = zeros;
    stack_end[104] = 0x10;
    // Above the end of the data.
    let mut bss = zeros;
    bss[91] = 0x40;
    let script = [0, 0, 3, 7, 0, 5, 0, 0, 1, 0, 0, 4, 200, 0, 2, 0, 6, 7, 0, 0];
    vec![
        // The difference from the valid manifest is nothing.
        ("honest", start(0, 0, 0, &zeros, &operations)),
        ("raw", start(RAW, 0, 0, &valid, &operations)),
        (
            "scripted",
            start(0, 0, 0, &zeros, &[&operations[..], &script].concat()),
        ),
        ("signature_bit", start(2, 0, 77, &zeros, &[])),
        ("signature_bytes", start(4, 0, 31, &zeros, &[])),
        ("signature_of_another", start(6, 0, 0, &version, &[])),
        ("transport", start(TRANSPORT, 0, 0, &zeros, &[])),
        ("no_seed", start(NO_SEED, 0, 0, &zeros, &[])),
        ("short", start(LENGTH, 26, 0, &zeros, &[])),
        ("long", start(LENGTH, 250, 0, &zeros, &[])),
        ("version", start(0, 0, 0, &version, &[])),
        ("stack_end", start(0, 0, 0, &stack_end, &[])),
        ("bss", start(0, 0, 0, &bss, &[])),
    ]
}

fn merkle_seeds() -> Vec<(&'static str, Vec<u8>)> {
    use merkle::op::*;
    let session = |header: [u8; 4], operations: &[(u8, u8, u16, u8, u8)]| {
        let records = operations
            .iter()
            .flat_map(|(op, which, counter, spoil, a)| {
                let operation = merkle::Operation {
                    op: *op,
                    which: *which,
                    counter: *counter,
                    spoil: *spoil,
                    a: *a,
                    b: 1,
                    c: 2,
                };
                operation.to_bytes()
            });
        [&header[..], &records.collect::<Vec<u8>>()].concat()
    };
    // Every way to spoil, on each operation.
    let spoiled: Vec<_> = (1..=merkle::SPOILS)
        .flat_map(|spoil| {
            [
                (VERIFY, spoil, 0, spoil, 3),
                (UPDATE, spoil, 9, spoil, 3),
                (INSERT, spoil, 1, spoil, 3),
            ]
        })
        .collect();
    let honest = [
        (VERIFY, 0, 0, 0, 0),
        (VERIFY, 4, 0, 0, 0),
        (INSERT, 1, 1, 0, 0),
        (INSERT, 2, 1, 0, 0),
        (UPDATE, 5, 2, 0, 0),
        (UPDATE, 6, 3, 0, 0),
        (INSERT, 3, 1, 0, 0),
        (VERIFY, 7, 0, 0, 0),
        (UPDATE, 0, 9, 0, 0),
        // The entry and the proof of before the update.
        (VERIFY, 0, 0, 9, 8),
        (UPDATE, 0, 10, 9, 8),
    ];
    // An update to the entry that is there already, which is refused:
    // with the proof of the tree, and with each spoiled one.
    let same: Vec<_> = (0..=merkle::SPOILS)
        .flat_map(|spoil| {
            [
                (UPDATE, 0, 9, 0, 0),
                (UPDATE, 0, 9, spoil, 3),
                (VERIFY, 0, 0, 0, 0),
                (UPDATE, 0, 10, 0, 0),
            ]
        })
        .collect();
    let growing: Vec<_> = (0..20).map(|turn| (INSERT, turn, 1, 0, 0)).collect();
    let large = [
        (VERIFY, 0, 0, 0, 0),
        (UPDATE, 0, 3, 0, 0),
        (INSERT, 0, 1, 0, 0),
        (UPDATE, 0, 4, 0, 0),
        (INSERT, 0, 1, 0, 0),
        (INSERT, 0, 1, 0, 0),
        (INSERT, 0, 1, 0, 0),
        (UPDATE, 0, 5, 0, 0),
        // The proof of before the insertions.
        (VERIFY, 0, 0, 5, 0),
    ];
    let large_spoiled: Vec<_> = (1..=6)
        .flat_map(|spoil| {
            [
                (VERIFY, 0, 0, spoil, 3),
                (UPDATE, 0, 9, spoil, 3),
                (INSERT, 0, 1, spoil, 3),
                (INSERT, 0, 1, 0, 0),
            ]
        })
        .collect();
    vec![
        ("honest", session([5, 1, 0, 0], &honest)),
        ("from_nothing", session([0, 1, 0, 0], &growing)),
        ("spoiled", session([7, 2, 0, 0], &spoiled)),
        ("spoiled_larger", session([33, 2, 0, 0], &spoiled)),
        ("update_to_the_same_entry", session([5, 1, 0, 0], &same)),
        (
            "update_to_the_same_entry_larger",
            session([33, 2, 0, 0], &same),
        ),
        // A device that was given another size than that of the tree.
        ("size_at_its_end", session([6, 3, 4, 5], &honest)),
        ("size_of_nothing", session([6, 3, 5, 2], &honest)),
        ("size_one_more", session([6, 3, 6, 5], &honest)),
        ("size_one_less", session([7, 3, 7, 6], &honest)),
        // Trees too large to hold: the last sizes, where the third
        // insertion is refused, and a size where subtrees close.
        ("large_last_sizes", session([0, 1, 10, 0], &large)),
        ("large_closing", session([0xfd, 0xff, 14, 0xff], &large)),
        ("large_spoiled", session([0, 2, 11, 0], &large_spoiled)),
    ]
}

fn wire_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let package = pager_host::package(0);
    let entry = Entry::new(0x0002_0100, 3);

    let mut commit = [0; COMMIT_REQUEST_SIZE];
    let mut request = CommitRequest::new(&mut commit, entry).expect("the size of a commit");
    request.data_mut().fill(0x11);
    request.mac_mut().fill(0x22);

    let mut send = [0; 64];
    let mut request = SendRequest::new(&mut send, 14).expect("a short send");
    request.push(b"hello, device!").expect("the size announced");
    let send = request.finish().expect("a complete send").to_vec();
    // The size that it announces, after the command, is one more.
    let mut send_of_another_size = send.clone();
    send_of_another_size[2] += 1;

    // A page, alone and with proofs of several lengths.
    let page = &package.pages()[5];
    let response = PageResponse {
        data: &page.data,
        counter: page.counter,
        mac: &page.mac,
    };
    let proof = |entries: u32| {
        let mut tree = Tree::new();
        for index in 0..entries {
            tree.insert(Entry::new(index << 8, 0))
                .expect("a new address");
        }
        tree.proof(0).expect("an entry")
    };
    let writeable = |entries: u32| {
        let mut out = [0; MAX_RESPONSE_SIZE];
        let len = response.write_writeable(&mut out, proof(entries).nodes());
        out[..len.expect("room for any proof")].to_vec()
    };
    let mut read_only = [0; 292];
    response
        .write_read_only(&mut read_only)
        .expect("the size of a page");
    let mut committed = [0; 100];
    let len = write_commit_response(&mut committed, proof(5).nodes()).expect("room");

    vec![
        ("manifest", package.manifest().to_bytes().to_vec()),
        ("request_manifest", manifest_request().to_vec()),
        ("request_page", page_request(0x0002_0100).to_vec()),
        ("request_commit", commit.to_vec()),
        ("request_send", send),
        ("request_send_of_another_size", send_of_another_size),
        ("request_receive", recv_request(1349).to_vec()),
        ("request_exit", exit_request(7).to_vec()),
        ("request_fatal", fatal_request().to_vec()),
        ("page_of_the_code", read_only.to_vec()),
        ("page_without_a_node", writeable(1)),
        ("page_with_a_proof", writeable(6)),
        ("commit_reply", committed[..len].to_vec()),
        ("no_node", vec![0]),
    ]
}

fn page_server_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let header = [0x39, 0, 4, 0, 3, 4, 20, 4, 1, 7, 2];
    let spec = packager::Spec::read(header);
    let package = Package::build(&spec.spec()).expect("a plain specification");
    let manifest = package.manifest();
    let table = page_table(&Layout::of(manifest), &[manifest.bss]);
    let page = |addr: u32| (place(&table, addr) >> 8) as u8;
    let (code, data, heap) = (manifest.code.start, manifest.data.start, manifest.bss);
    let session =
        |records: &[[u8; page_server::RECORD]]| [&header[..], records.as_flattened()].concat();

    // What a pager sends: the manifest, pages, commits of the next
    // version, the first commits of new pages.
    let honest = session(&[
        [0, 0, 0, 0, 0, 0, 0, 0],
        [1, 0, page(code), 0, 0, 0, 0, 0],
        [1, 0, page(data), 0, 0, 0, 0, 0],
        [3, 0, page(data), 0, 0, 0, 1, 0],
        [1, 0, page(data), 0, 0, 0, 0, 0],
        [3, 0, page(data), 0, 0, 0, 2, 0],
        [3, 0, page(heap), 0, 0, 0, 3, 0],
        [3, 0, page(heap + 0x100), 0, 0, 0, 4, 0],
        [1, 0, page(heap), 0, 0, 0, 0, 0],
        [5, 100, 0, 0, 0, 2, 5, 0],
        [9, 200, 0, 0, 0, 0, 6, 0],
        [6, 0, 0, 150, 0, 0, 0, 0],
        [6, 0, 0, 150, 0, 0, 0, 0],
        [7, 0, 0, 3, 0, 0, 0, 0],
        [8, 0, 0, 0, 0, 0, 0, 0],
    ]);
    // What it never sends: each refusal of the table.
    let refusals = session(&[
        [2, 1, page(code), 0, 0, 0, 0, 0],
        [1, 0, page(heap), 0, 0, 0, 0, 0],
        [3, 0, page(code), 0, 0, 0, 1, 0],
        [4, 0, page(data), 0, 0, 1, 1, 0],
        [4, 0, page(data), 0, 0, 2, 1, 0],
        [4, 0, page(heap), 9, 0, 3, 1, 0],
        [3, 0xc0, page(data), 0, 0, 0, 1, 0],
        [0, 0, 0, 0, 0, 0, 0, 0xe0],
        [1, 0, page(code), 0, 0, 0, 0, 0xe1],
        [1, 0, page(data), 0, 0, 0, 0, 0xe3],
        [3, 0, page(data), 0, 0, 0, 1, 0xe2],
        [1, 0, page(data), 0, 0, 0, 0, 0xc3],
        [5, 0, 2, 0, 0, 47, 5, 0],
        [5, 0, 2, 0, 0, 47, 5, 0],
        [5, 0, 2, 0, 0, 47, 5, 0],
        [9, 0xff, 0xff, 0, 0, 0, 6, 0],
        [9, 0xff, 0xff, 0, 0, 0, 6, 0],
        [6, 0, 0, 0xff, 0xff, 0, 0, 0xfc],
        [11, 0, page(code), 0, 0, 1, 0, 0],
        [11, 1, page(code), 0, 0, 5, 0, 0],
        [11, 3, 1, 0, 2, 6, 0, 0],
        [11, 3, 1, 0, 0, 7, 0, 0],
    ]);
    // A hook of each kind, and a request under it.
    let hooks: Vec<_> = (0..5)
        .flat_map(|hook| {
            [
                [10, 0, 0, 0, 0, hook, 0, 0],
                [1, 0, page(data), 0, 0, 0, 0, 0],
                [3, 0, page(data), 0, 0, 0, 1, 0],
                [11, 3, 0, 0, 0, 7, 0, 0],
            ]
        })
        .collect();
    vec![
        ("honest", honest),
        ("refusals", refusals),
        ("hooks", session(&hooks)),
    ]
}

/// The hash of the model is Keccak-256: the digests of no byte and of
/// `abc`, as everyone computes them.
fn check_model() {
    let digest = |message: &[u8]| {
        let bytes = model::keccak256(message);
        bytes.map(|byte| format!("{byte:02x}")).concat()
    };
    assert_eq!(
        digest(b""),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        digest(b"abc"),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    // More than a block.
    assert_eq!(
        digest(&[b'a'; 200]),
        "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"
    );
}

fn main() -> std::io::Result<()> {
    let directory = std::env::args().nth(1).unwrap_or_else(|| "seeds".into());
    abort_on_glitch();
    check_model();
    let seeds = [
        ("pager_host", pager_host_seeds()),
        ("pager_layout", pager_layout_seeds()),
        ("packager", packager_seeds()),
        ("pager_start", pager_start_seeds()),
        ("merkle", merkle_seeds()),
        ("wire", wire_seeds()),
        ("page_server", page_server_seeds()),
        ("vm", vm_seeds()),
        ("vm_host", vm_host_seeds()),
    ];
    for (target, seeds) in seeds {
        let (_, run) = TARGETS
            .iter()
            .find(|(name, _)| *name == target)
            .expect("a target of the library");
        let directory = Path::new(&directory).join(target);
        std::fs::create_dir_all(&directory)?;
        for (name, bytes) in seeds {
            // A seed that fails is not written.
            println!("{target}/{name}: {} bytes", bytes.len());
            run(&bytes);
            if target == "pager_host" {
                println!("  {:?}", pager_host::run_with_stats(&bytes));
            }
            if target == "pager_layout" {
                println!("  {:?}", pager_layout::run_with_stats(&bytes));
            }
            if target == "packager" {
                println!("  {:?}", packager::run_with_stats(&bytes));
            }
            if target == "vm" {
                println!("  {:?}", vm::run_with_stats(&bytes));
            }
            if target == "vm_host" {
                println!("  {:?}", vm_host::run_with_stats(&bytes));
            }
            std::fs::write(directory.join(name), bytes)?;
        }
    }
    Ok(())
}
