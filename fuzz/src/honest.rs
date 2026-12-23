// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A guest and an honest host: what the pager must give when nobody
//! cheats, whatever the layout of the application.
//!
//! Two targets share this session: `pager_layout`, where the host is a
//! [`PlainHost`] that serves any manifest, and `packager`, where it is
//! the [`PageServer`] of a package. The input gives the operations of the
//! guest; each must give what the model ([`Memory`]) gives, and the pager
//! must go on running.
//!
//! # Pages that do not exist yet
//!
//! The first access of a page of the heap or of the stack creates the
//! pages between those that exist and that one: one commit for each. The
//! session knows how far each section goes, as the documentation of the
//! pager says it, and leaves out an operation that would create more
//! than [`MAX_GROWTH`] pages: the fuzzer is not there to wait for a
//! million commits.
//!
//! # A known defect
//!
//! When a page of another section lies in the range that an access makes
//! the pager create, the pager stops with `PagerError::Inconsistent`,
//! which its documentation says is not reached without a fault. Sections
//! that overlap that way are accepted at the start: the regression test
//! `a_section_inside_the_range_that_another_grows_over` of
//! `host/tests/fuzz_regressions.rs` shows it. Until that is decided, the
//! session expects this refusal where the model says that it comes, and
//! nowhere else: see [`KNOWN_GROWTH_OVER_ANOTHER_SECTION`].

use std::collections::HashMap;

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::pager::{Pager, PagerError, RECEIVE_MAX_SIZE, STEP_START, Start};
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{
    Manifest, PageResponse, Request, SEND_MAX_SIZE, SectionId, write_commit_response,
};
use vanadium_rs_host::platform::{SoftwarePlatform, Transport, hmac_sha256};
use vanadium_rs_host::server::PageServer;
use vanadium_rs_host::test_keys::{test_sign_manifest, test_static_page_key};
use vanadium_rs_host::tree::{Tree, TreeProof};

use crate::input::{Input, filler};
use crate::memory::{Layout, Memory, Plan, initial_sp, page_of, provided_page, runnable};
use crate::{flow_after, same_flow};

/// Size of one operation in the input.
pub const RECORD: usize = 5;

/// Most operations that one input runs.
pub const MAX_OPERATIONS: usize = 96;

/// Most pages that one operation may create.
pub const MAX_GROWTH: u32 = 24;

/// Most pages of initialized data of a [`PlainHost`].
pub const MAX_PROVIDED: u32 = 48;

/// Whether the session expects the refusal that the
/// [module documentation](self) describes. `false` makes it a failure
/// again: for the day the pager or its documentation changes.
pub const KNOWN_GROWTH_OVER_ANOTHER_SECTION: bool = true;

/// What `read` must leave in the part of a buffer that it did not fill.
const UNTOUCHED: u8 = 0xa5;

/// A host that a session can feed.
pub trait Host: Transport {
    /// Gives bytes for the guest to receive, and returns how many the
    /// host took.
    fn feed(&mut self, bytes: &[u8]) -> usize;
}

impl Host for PageServer {
    fn feed(&mut self, bytes: &[u8]) -> usize {
        PageServer::feed(self, bytes)
    }
}

/// A version of a page that the device committed.
struct Committed {
    counter: u32,
    data: [u8; PAGE_SIZE],
    mac: [u8; 32],
}

/// An honest host that needs no package: it serves the application that
/// a manifest describes.
///
/// The packager makes sections that start and end at a page. A manifest
/// may say more: a code or a data section that ends in the middle of a
/// page, a `bss` that is not at a page, a section that holds the last
/// page of the address space. This host serves any of them. Its pages are
/// [`provided_page`]: every page of the code, and the pages of the data
/// below the page of `bss`. They are made when they are asked for, so a
/// section can be of any size.
///
/// It follows the protocol as the documentation of
/// `PageServer::handle` gives it, without the limits of sizes.
pub struct PlainHost {
    manifest: Manifest,
    layout: Layout,
    /// The pages of the data below this address are provided.
    data_top: u32,
    static_key: [u8; 32],
    committed: HashMap<u32, Committed>,
    tree: Tree,
    feed: Vec<u8>,
}

impl PlainHost {
    /// A host for `manifest`, whose tree is set here: over the pages of
    /// initialized data, at counter 0. `None` if there are more than
    /// [`MAX_PROVIDED`] of them.
    ///
    /// A manifest that the device refuses gets an empty tree: no page of
    /// it is ever asked for.
    pub fn new(mut manifest: Manifest) -> Option<Self> {
        let data_top = page_of(manifest.bss);
        let mut tree = Tree::new();
        if runnable(&manifest) {
            let pages = (data_top - manifest.data.start) / PAGE_SIZE as u32;
            if pages > MAX_PROVIDED {
                return None;
            }
            for index in 0..pages {
                let addr = manifest.data.start + index * PAGE_SIZE as u32;
                tree.insert(Entry::new(addr, 0)).expect("a new address");
            }
        }
        manifest.tree_root = tree.root();
        manifest.tree_size = tree.len() as u32;
        manifest.last_entry = tree.last().unwrap_or(Entry::new(0, 0));
        Some(Self {
            layout: Layout::of(&manifest),
            data_top,
            static_key: test_static_page_key(&manifest.app_hash),
            manifest,
            committed: HashMap::new(),
            tree,
            feed: Vec::new(),
        })
    }

    /// The manifest that the host serves.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The signature of the manifest, under the public test key.
    pub fn signature(&self) -> [u8; 32] {
        test_sign_manifest(&self.manifest.to_bytes())
    }

    /// The memory of the application before it runs.
    pub fn memory(&self) -> Memory {
        Memory::patterned(self.layout, self.data_top)
    }

    /// The page at `addr` as the host has it: its data, its counter, its
    /// MAC, and whether it is writeable.
    fn stored(&self, addr: u32) -> Option<([u8; PAGE_SIZE], u32, [u8; 32], bool)> {
        if let Some(page) = self.committed.get(&addr) {
            return Some((page.data, page.counter, page.mac, true));
        }
        let writeable = match self.layout.section(addr)? {
            SectionId::Code => false,
            SectionId::Data if addr < self.data_top => true,
            _ => return None,
        };
        let data = provided_page(addr);
        let mac = hmac_sha256(&self.static_key, &[&data, &Entry::new(addr, 0).to_bytes()]);
        Some((data, 0, mac, writeable))
    }

    /// The proof of the entry of the page at `addr`.
    fn proof(&self, addr: u32) -> Result<TreeProof, TransportError> {
        let index = self.tree.position(addr).ok_or(TransportError)?;
        self.tree.proof(index).ok_or(TransportError)
    }
}

impl Transport for PlainHost {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let refused = |_| TransportError;
        match Request::parse(request).map_err(refused)? {
            Request::RequestManifest => self.manifest.write(response).map_err(refused),
            Request::RequestPage { addr } => {
                if addr != page_of(addr) {
                    return Err(TransportError);
                }
                let (data, counter, mac, writeable) = self.stored(addr).ok_or(TransportError)?;
                let page = PageResponse {
                    data: &data,
                    counter,
                    mac: &mac,
                };
                if !writeable {
                    return page.write_read_only(response).map_err(refused);
                }
                let proof = self.proof(addr)?;
                page.write_writeable(response, proof.nodes())
                    .map_err(refused)
            }
            Request::CommitPage { entry, data, mac } => {
                if entry.addr != page_of(entry.addr) {
                    return Err(TransportError);
                }
                let proof = match self.stored(entry.addr) {
                    // A page that the host has: its next version, and the
                    // proof of its entry as it was.
                    Some((_, counter, _, true)) if counter.wrapping_add(1) == entry.counter => {
                        let proof = self.proof(entry.addr)?;
                        let updated = self.tree.update(entry.addr, entry.counter);
                        updated.map_err(|_| TransportError)?;
                        proof
                    }
                    // A new page: the proof of the last entry.
                    None if entry.counter == 1 => {
                        let proof = match self.tree.len().checked_sub(1) {
                            Some(last) => self.tree.proof(last).ok_or(TransportError)?,
                            None => TreeProof::default(),
                        };
                        self.tree.insert(entry).map_err(|_| TransportError)?;
                        proof
                    }
                    _ => return Err(TransportError),
                };
                let page = Committed {
                    counter: entry.counter,
                    data: *data,
                    mac: *mac,
                };
                self.committed.insert(entry.addr, page);
                write_commit_response(response, proof.nodes()).map_err(refused)
            }
            Request::RecvBuffer { max_size } => {
                let len = self.feed.len().min(usize::from(max_size));
                let to = response.get_mut(..len).ok_or(TransportError)?;
                to.copy_from_slice(&self.feed[..len]);
                self.feed.drain(..len);
                Ok(len)
            }
            Request::SendBuffer { .. } | Request::Exit { .. } | Request::Fatal => Ok(0),
        }
    }
}

impl Host for PlainHost {
    fn feed(&mut self, bytes: &[u8]) -> usize {
        self.feed.extend(bytes);
        bytes.len()
    }
}

/// One operation of the input: [`RECORD`] bytes.
///
/// | Bytes | Field |
/// |---|---|
/// | 0 | `op`, modulo 12: a fetch, loads and stores of one, two and four bytes, a buffer read, a buffer write, a send, a receive, a fetch at an address that may be odd |
/// | 1–2 | `place`: a page of the table of the session in the high byte, an offset in the low one |
/// | 3–4 | `arg`: a length, or the seed of a value |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Operation {
    /// The operation.
    pub op: u8,
    /// Where.
    pub place: u16,
    /// How much, or which value.
    pub arg: u16,
}

/// The operations, as [`Operation::op`] names them.
pub mod op {
    /// An instruction fetch, at an even address.
    pub const FETCH: u8 = 0;
    /// A load of one byte. Two and four bytes follow.
    pub const LOAD: u8 = 1;
    /// A store of one byte. Two and four bytes follow.
    pub const STORE: u8 = 4;
    /// A buffer read of `arg % 600` bytes.
    pub const READ: u8 = 7;
    /// A buffer write of `arg % 600` bytes.
    pub const WRITE: u8 = 8;
    /// A send of `arg % 600` bytes.
    pub const SEND: u8 = 9;
    /// A receive of at most `arg % 1500` bytes.
    pub const RECEIVE: u8 = 10;
    /// An instruction fetch, at the address as it is.
    pub const FETCH_ANY: u8 = 11;
}

impl Operation {
    /// Reads one operation.
    pub fn read(input: &mut Input<'_>) -> Option<Self> {
        let [op, p0, p1, a0, a1] = input.array::<RECORD>()?;
        Some(Self {
            op,
            place: u16::from_le_bytes([p0, p1]),
            arg: u16::from_le_bytes([a0, a1]),
        })
    }

    /// The operation as the input has it.
    pub fn to_bytes(self) -> [u8; RECORD] {
        let [p0, p1] = self.place.to_le_bytes();
        let [a0, a1] = self.arg.to_le_bytes();
        [self.op, p0, p1, a0, a1]
    }
}

/// What the pages that an operation creates make of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Growth {
    /// Every page that it needs exists, or is created.
    Clear,
    /// It would create more pages than the session waits for.
    TooFar,
    /// A page of another section is among those to create: the known
    /// defect.
    Blocked,
}

/// Counts of what a session did: for the seeds and the report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Operations run.
    pub operations: usize,
    /// Of which the model refused.
    pub refused: usize,
    /// Operations left out for the pages that they would create.
    pub too_far: usize,
    /// Pages created.
    pub created: u32,
    /// Sessions that ended on the known defect.
    pub blocked: usize,
    /// Exchanges with the host.
    pub exchanges: u64,
}

/// A pager on an honest host, and the model of its guest.
pub struct Session<T> {
    pager: Box<Pager<2, 1, 2>>,
    platform: SoftwarePlatform<T>,
    memory: Memory,
    table: Vec<u32>,
    /// First page of the data that does not exist yet.
    data_top: u32,
    /// Lowest page of the stack that exists.
    stack_bottom: u32,
    /// What the host has for the guest to receive.
    pending: Vec<u8>,
    seed: u64,
    stopped: bool,
    stats: Stats,
}

impl<T: Host> Session<T> {
    /// Starts a pager on `host`, which serves `manifest`, and checks the
    /// answer: the place where the guest starts if the manifest is one
    /// that the VM runs, `PagerError::Manifest` otherwise, and then no
    /// session.
    pub fn start(
        host: T,
        manifest: &Manifest,
        signature: &[u8],
        memory: Memory,
        table: Vec<u32>,
        seed: u8,
    ) -> Option<Self> {
        let mut platform = SoftwarePlatform::with_test_keys(host).with_deterministic_random(1);
        let mut pager = Box::new(Pager::new());
        let mut flow = FlowSig::new();
        let started = pager.start(&mut platform, signature, &mut flow);
        let expected = match runnable(manifest) {
            true => Ok(Start {
                pc: manifest.pc,
                sp: initial_sp(manifest),
            }),
            false => Err(PagerError::Manifest),
        };
        assert_eq!(started, expected, "the start");
        let granted = flow_after(&[(STEP_START, true)]);
        assert_eq!(same_flow(&flow, &granted), started.is_ok(), "the flow");
        let probe = pager.read(&mut platform, 0, &mut []);
        if started.is_err() {
            assert_eq!(probe, Err(PagerError::NotStarted));
            return None;
        }
        assert_eq!(probe, Ok(()));
        Some(Self {
            pager,
            platform,
            memory,
            table,
            data_top: page_of(manifest.bss),
            stack_bottom: manifest.stack.end,
            pending: Vec::new(),
            seed: u64::from(seed),
            stopped: false,
            stats: Stats::default(),
        })
    }

    /// The address that `place` names.
    fn address(&self, place: u16) -> u32 {
        let page = self.table[usize::from(place >> 8) % self.table.len()];
        page | u32::from(place & 0xff)
    }

    /// What the first access of the page at `page` creates, as the
    /// documentation of the pager says: the pages of the data from the
    /// first one that does not exist to this one, or the pages of the
    /// stack from this one to the lowest one that exists.
    fn grow(&mut self, page: u32) -> Growth {
        let layout = self.memory.layout;
        let size = PAGE_SIZE as u32;
        let (section, first, count) = match layout.section(page) {
            Some(SectionId::Data) if page >= self.data_top => {
                let count = (page - self.data_top) / size + 1;
                (SectionId::Data, self.data_top, count)
            }
            Some(SectionId::Stack) if page < self.stack_bottom => {
                let count = (self.stack_bottom - page) / size;
                (SectionId::Stack, page, count)
            }
            _ => return Growth::Clear,
        };
        if count > MAX_GROWTH {
            return Growth::TooFar;
        }
        let mut created = (0..count).map(|index| first + index * size);
        if created.any(|page| layout.section(page) != Some(section)) {
            return Growth::Blocked;
        }
        match section {
            SectionId::Data => self.data_top = page.saturating_add(size),
            _ => self.stack_bottom = page,
        }
        self.stats.created += count;
        Growth::Clear
    }

    /// What the pages that the buffer of `plan` goes through create.
    /// After `TooFar`, nothing has changed.
    fn grow_over(&mut self, plan: &Plan) -> Growth {
        let before = (self.data_top, self.stack_bottom, self.stats.created);
        for span in plan.spans.iter().take(plan.allowed) {
            match self.grow(span.page) {
                Growth::Clear => {}
                Growth::TooFar => {
                    (self.data_top, self.stack_bottom, self.stats.created) = before;
                    return Growth::TooFar;
                }
                Growth::Blocked => return Growth::Blocked,
            }
        }
        Growth::Clear
    }

    /// The answer of the pager to an operation, against the model's.
    /// Returns whether the operation did what the model says.
    #[track_caller]
    fn judge<R: PartialEq + core::fmt::Debug>(
        &mut self,
        growth: Growth,
        result: Result<R, PagerError>,
        expected: Result<R, PagerError>,
    ) -> bool {
        if growth == Growth::Blocked && KNOWN_GROWTH_OVER_ANOTHER_SECTION {
            assert_eq!(result, Err(PagerError::Inconsistent), "the known defect");
            let probe = self.pager.read(&mut self.platform, 0, &mut []);
            assert_eq!(probe, Err(PagerError::Stopped), "the known defect");
            self.stopped = true;
            self.stats.blocked += 1;
            return false;
        }
        assert_eq!(result, expected, "the pager and the model");
        if expected.is_err() {
            self.stats.refused += 1;
        }
        // An honest host never stops the pager.
        let probe = self.pager.read(&mut self.platform, 0, &mut []);
        assert_eq!(probe, Ok(()), "the pager does not run any more");
        true
    }

    fn fetch(&mut self, pc: u32) {
        let expected = self.memory.fetch(pc);
        let result = self.pager.fetch(&mut self.platform, pc);
        self.judge(Growth::Clear, result, expected);
    }

    fn load(&mut self, addr: u32, width: Width) {
        let expected = self.memory.load(addr, width);
        let growth = match expected {
            Ok(_) => self.grow(page_of(addr)),
            Err(_) => Growth::Clear,
        };
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        let result = self.pager.load(&mut self.platform, addr, width);
        self.judge(growth, result, expected);
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) {
        let expected = self.memory.storable(addr, width);
        let growth = match expected {
            Ok(()) => self.grow(page_of(addr)),
            Err(_) => Growth::Clear,
        };
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        let result = self.pager.store(&mut self.platform, addr, width, value);
        if self.judge(growth, result, expected) && expected.is_ok() {
            self.memory
                .store(addr, width, value)
                .expect("a store that the model accepts");
        }
    }

    fn read(&mut self, addr: u32, len: usize) {
        let plan = self.memory.plan(addr, len, false);
        let growth = self.grow_over(&plan);
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        let mut buf = vec![UNTOUCHED; len];
        let result = self.pager.read(&mut self.platform, addr, &mut buf);
        if self.judge(growth, result, plan.outcome) {
            // The pages before the refused one, and nothing else.
            let expected = self.memory.read(&plan, plan.allowed);
            let (head, tail) = buf.split_at(expected.len());
            assert_eq!(head, expected, "read of {len} at {addr:#x}");
            assert!(tail.iter().all(|byte| *byte == UNTOUCHED));
        }
    }

    fn write(&mut self, addr: u32, bytes: &[u8]) {
        let plan = self.memory.plan(addr, bytes.len(), true);
        let growth = self.grow_over(&plan);
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        let result = self.pager.write(&mut self.platform, addr, bytes);
        if self.judge(growth, result, plan.outcome) {
            // The bytes before the page that is refused are written.
            self.memory.write(&plan, plan.allowed, bytes);
        }
    }

    fn send(&mut self, addr: u32, size: u32) {
        let plan = self.memory.plan(addr, size as usize, false);
        let too_long = size as usize > SEND_MAX_SIZE;
        let growth = match too_long {
            true => Growth::Clear,
            false => self.grow_over(&plan),
        };
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        let expected = match too_long {
            true => Err(PagerError::TooLong),
            false => plan.outcome,
        };
        let result = self.pager.send(&mut self.platform, addr, size);
        self.judge(growth, result, expected);
    }

    fn receive(&mut self, addr: u32, size: u32, fed: usize) {
        let max = (size as usize).min(RECEIVE_MAX_SIZE);
        let bytes = filler(self.seed ^ u64::from(addr) << 8 ^ u64::from(size), fed);
        let taken = self.platform.transport_mut().feed(&bytes);
        self.pending.extend(&bytes[..taken]);
        // What the host gives: the next bytes, at most what is asked.
        let came = self.pending[..self.pending.len().min(max)].to_vec();
        let plan = self.memory.plan(addr, came.len(), true);
        let growth = self.grow_over(&plan);
        if growth == Growth::TooFar {
            self.stats.too_far += 1;
            return;
        }
        self.pending.drain(..came.len());
        let result = self.pager.receive(&mut self.platform, addr, size);
        let expected = plan.outcome.map(|()| came.len() as u32);
        if self.judge(growth, result, expected) {
            self.memory.write(&plan, plan.allowed, &came);
        }
    }

    fn step(&mut self, operation: Operation) {
        let addr = self.address(operation.place);
        let arg = operation.arg;
        let seed = self.seed ^ u64::from(arg) << 8 ^ u64::from(operation.place) << 24;
        const WIDTHS: [Width; 3] = [Width::Byte, Width::Half, Width::Word];
        match operation.op % 12 {
            op::FETCH => self.fetch(addr & !1),
            kind @ op::LOAD..op::STORE => self.load(addr, WIDTHS[usize::from(kind - op::LOAD)]),
            kind @ op::STORE..op::READ => {
                let value = u32::from_le_bytes(filler(seed, 4).try_into().expect("four bytes"));
                self.store(addr, WIDTHS[usize::from(kind - op::STORE)], value);
            }
            op::READ => self.read(addr, usize::from(arg) % 600),
            op::WRITE => self.write(addr, &filler(seed, usize::from(arg) % 600)),
            op::SEND => self.send(addr, u32::from(arg) % 600),
            op::RECEIVE => {
                let size = u32::from(arg) % 1500;
                // Sometimes less than is asked for, sometimes nothing.
                let fed = match operation.place & 3 {
                    0 => 0,
                    1 => size as usize / 2,
                    _ => size as usize,
                };
                self.receive(addr, size, fed);
            }
            _ => self.fetch(addr),
        }
        self.stats.operations += 1;
    }

    /// Every page of the table that exists is what the model has.
    fn sweep(&mut self) {
        for page in self.table.clone() {
            let exists = match self.memory.layout.section(page) {
                Some(SectionId::Code) => true,
                Some(SectionId::Data) => page < self.data_top,
                Some(SectionId::Stack) => page >= self.stack_bottom,
                None => false,
            };
            if exists {
                self.read(page, PAGE_SIZE);
            }
        }
    }

    /// Runs the operations of `input`, then reads back what exists.
    pub fn run(mut self, input: &mut Input<'_>) -> Stats {
        for _ in 0..MAX_OPERATIONS {
            if self.stopped {
                break;
            }
            let Some(operation) = Operation::read(input) else {
                break;
            };
            self.step(operation);
        }
        if !self.stopped {
            self.sweep();
        }
        self.stats.exchanges = self.platform.exchanges();
        self.stats
    }
}
