// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The pager against a host that the fuzzer drives: whatever the host
//! answers, the guest reads the bytes that were provided or that it wrote,
//! or the access is refused.
//!
//! # The session
//!
//! A pager with few cache slots runs an application of a dozen pages. The
//! host is an honest [`PageServer`] whose tamper hook belongs to the
//! input. The input is a list of operations of the guest (fetch, load and
//! store of each width, buffer read and write, send, receive, the notices
//! of the end of a run, a reset followed by a new start) and, for each,
//! what the host does to the reply of one of its exchanges: see
//! [`Operation`] and [`Host::tampered`].
//!
//! # What is checked
//!
//! A model ([`Memory`]) holds what guest memory must contain. For every
//! exchange the target works out, from the documentation of the pager and
//! without its state, whether the reply that the host delivered must be
//! accepted, and with which error it must be refused otherwise:
//!
//! * a transport error is `Transport`;
//! * a reply that does not have the form of the reply to its request is
//!   `Response`;
//! * a page whose MAC is not right for its data, the address asked and its
//!   counter is `Mac`. The target has the keys of the launch for this: the
//!   random source of the platform is deterministic, and a copy of it
//!   gives the same bytes;
//! * a page of the code that is authentic at a counter that is not 0 is
//!   `Counter`. No host can make one: the target forges it with the
//!   dynamic key, to reach the check;
//! * a writeable page that is authentic and is not the one that the honest
//!   host serves now, with its proof, is `Proof`: an older version, a
//!   forged counter, the proof of another moment or of another page. So is
//!   a reply to a commit that is not the honest one. The honest host and
//!   the pager hold the same tree as long as the pager runs, and an entry
//!   has one proof, up to the spelling of the side of a node;
//! * anything else is accepted.
//!
//! Then, after every operation:
//!
//! * an operation whose exchanges were all accepted gives what the model
//!   gives: the same bytes, or the same refusal of what the guest asked;
//! * an operation that met a refused reply fails with the error of that
//!   reply, and made no exchange after it;
//! * the pager is in the state that the documentation gives: stopped
//!   after a refused reply to a commit, running after any other refusal,
//!   and every operation of a stopped pager is `Stopped` without an
//!   exchange;
//! * what the device sends is right: a page request is for a page of a
//!   section, a commit is of a writeable page, at a counter that the
//!   launch has not used for it, its MAC is right and it decrypts to the
//!   page of the model, a send carries the bytes of the model;
//! * nothing panics and the glitch handler is not called.
//!
//! At the end the host is honest again, and every page of every section
//! is read and compared with the model.
//!
//! # What the model counts as written when an operation fails
//!
//! From the documentation of [`Pager`]:
//!
//! * `store` writes after its page is in the cache: a store that fails
//!   wrote nothing, a store whose page was cached cannot fail on the
//!   host;
//! * `write`, and the copy of `receive`, go page after page, and "the
//!   bytes before [the page that is refused] are written". The error does
//!   not say which page that was. The target takes it from the exchange
//!   that was refused: a page request names its page. When the refused
//!   exchange is a commit, the pager has stopped and guest memory cannot
//!   be read any more, until a reset, which forgets it;
//! * `read` leaves the bytes of the pages before the refused one in the
//!   buffer. The target also requires the rest of the buffer untouched:
//!   nothing of a refused reply may reach the guest;
//! * a commit that the host received and whose reply was tampered with
//!   changes nothing in guest memory: the page is still in its slot, but
//!   the pager has stopped;
//! * a `receive` whose reply is refused, or longer than asked, copies
//!   nothing.
//!
//! # A new launch
//!
//! After a reset the pager starts again on a new honest host of the same
//! package, with new keys. The replies that were recorded before stay
//! available to the tamper hook: a page that an earlier launch committed
//! has a MAC under keys that are gone, and must be refused.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::Width;
use vanadium_rs::pager::{Pager, PagerError, RECEIVE_MAX_SIZE, STEP_START};
use vanadium_rs::platform::{AES_BLOCK_SIZE, Platform, TransportError};
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{
    Command, MANIFEST_SIZE, PAGE_RESPONSE_SIZE, PageResponse, Request, SEND_MAX_SIZE, SectionId,
    parse_commit_response,
};
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform, hmac_sha256};
use vanadium_rs_host::server::PageServer;
use vanadium_rs_host::test_keys::test_static_page_key;

use crate::input::{Input, filler};
use crate::memory::{Layout, Memory, Plan, page_of, provided_byte};
use crate::tamper::{self, Reply};
use crate::{flow_after, said, same_flow};

/// Size of one operation in the input.
pub const RECORD: usize = 10;

/// Most operations that one input runs: a longer input is cut.
pub const MAX_OPERATIONS: usize = 160;

/// Number of applications that the input chooses from.
pub const LAYOUTS: usize = 3;

/// Number of edits that a host can make to a reply: see [`Host::tampered`].
pub const ACTIONS: u8 = 16;

/// Seed of the random source of the device. The keys of a launch are its
/// next 64 bytes.
const DEVICE_SEED: u64 = 0x7061_6765_725f_686f;

/// What `read` must leave in the part of a buffer that it did not fill.
const UNTOUCHED: u8 = 0xa5;

/// Most replies that are kept for the tamper hook to serve again.
const MAX_RECORDED: usize = 512;

/// The pages of the package from `start`: `pages` of them.
fn content(start: u32, pages: usize) -> Vec<u8> {
    (0..(pages * PAGE_SIZE) as u32)
        .map(|index| provided_byte(start.wrapping_add(index)))
        .collect()
}

/// The application number `layout`.
///
/// * 0: the three sections apart, as a linker script places them. The
///   code ends with a 16-bit instruction.
/// * 1: the code at address 0, then the data, then the stack, with
///   nothing between them: a buffer runs from one section into the next.
///   The code ends with the first half of a 32-bit instruction.
/// * 2: no initialized data, so that the tree starts empty, and a stack
///   that starts in the middle of a page, which is then not of the stack.
pub fn package(layout: usize) -> Package {
    let (code_start, code_pages, last) = match layout {
        0 => (0x0001_0000, 4, [0x01, 0x00]),
        1 => (0, 3, [0x13, 0x05]),
        _ => (0x4000, 2, [0x01, 0x00]),
    };
    let mut code = content(code_start, code_pages);
    let end = code.len();
    code[end - 2..].copy_from_slice(&last);
    let (data_start, data_pages, heap_size) = match layout {
        0 => (0x0002_0000, 3, 0x400),
        1 => (0x300, 2, 0x300),
        _ => (0x8000_0000, 0, 0x500),
    };
    let data = content(data_start, data_pages);
    let (stack_start, stack_end) = match layout {
        0 => (0x7fff_fc00, 0x8000_0000),
        1 => (0x800, 0xc00),
        _ => (0xffff_fb80, 0xffff_ff00),
    };
    let spec = AppSpec {
        name: Some("fuzz"),
        version: None,
        entry_point: code_start,
        code_start,
        code: &code,
        data_start,
        data: &data,
        stack_start,
        stack_end,
        heap_size,
    };
    Package::build(&spec).expect("a specification that the packager accepts")
}

/// The pages that an address of the input can name: every page of each
/// section, the page before it and the page after it, the page that its
/// start cuts, and the two ends of the address space. Most of them are in
/// a section: an access that is in none says little.
pub fn page_table(layout: &Layout) -> Vec<u32> {
    let mut table = vec![0, 0xffff_ff00];
    for id in SectionId::ALL {
        let bounds = layout.bounds(id);
        let first = page_of(bounds.start);
        let around = [first.wrapping_sub(PAGE_SIZE as u32), first, bounds.end];
        for page in around.into_iter().chain(layout.pages(id, 32)) {
            if !table.contains(&page) {
                table.push(page);
            }
        }
    }
    table
}

/// One operation of the input: [`RECORD`] bytes.
///
/// | Bytes | Field |
/// |---|---|
/// | 0 | `op`: the operation in the low four bits, its variant above |
/// | 1–2 | `place`: a page of [`page_table`] in the high byte, an offset in the low one |
/// | 3–4 | `arg`: a length, a size, or the seed of a value |
/// | 5 | `at`: 0 for an honest host, or one more than the index of the exchange of this operation that is tampered with |
/// | 6 | `action`: what is done to its reply |
/// | 7–8 | `a`, and 9: `b`: the parameters of the action |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Operation {
    /// The operation and its variant.
    pub op: u8,
    /// Where: a page of the table and an offset.
    pub place: u16,
    /// How much, or which value.
    pub arg: u16,
    /// Which exchange is tampered with, if any.
    pub at: u8,
    /// How.
    pub action: u8,
    /// First parameter of the action.
    pub a: u16,
    /// Second parameter of the action.
    pub b: u8,
}

/// The operations, as the low four bits of [`Operation::op`] name them.
pub mod op {
    /// An instruction fetch. Variant 1: at the address as it is, which
    /// may be odd.
    pub const FETCH: u8 = 0;
    /// Loads of one, two and four bytes.
    pub const LOAD_BYTE: u8 = 1;
    /// See [`LOAD_BYTE`].
    pub const LOAD_HALF: u8 = 2;
    /// See [`LOAD_BYTE`].
    pub const LOAD_WORD: u8 = 3;
    /// Stores of one, two and four bytes.
    pub const STORE_BYTE: u8 = 4;
    /// See [`STORE_BYTE`].
    pub const STORE_HALF: u8 = 5;
    /// See [`STORE_BYTE`].
    pub const STORE_WORD: u8 = 6;
    /// A buffer read of `arg % 768` bytes.
    pub const READ: u8 = 7;
    /// A buffer write of `arg % 768` bytes.
    pub const WRITE: u8 = 8;
    /// A send of `arg % 600` bytes.
    pub const SEND: u8 = 9;
    /// A receive of at most `arg % 1500` bytes, or of 4 GiB less one if
    /// `arg` is `0xffff`. Variant 1: the host has half of that to give.
    /// Variant 2: it has nothing more than what is left.
    pub const RECEIVE: u8 = 10;
    /// The notice of an exit. Variant 1: of a fatal stop.
    pub const NOTICE: u8 = 11;
    /// A reset, a new honest host, and a start.
    pub const RESTART: u8 = 12;
    /// A start without a reset.
    pub const START: u8 = 13;
}

impl Operation {
    /// Reads one operation.
    pub fn read(input: &mut Input<'_>) -> Option<Self> {
        let [op, p0, p1, g0, g1, at, action, a0, a1, b] = input.array::<RECORD>()?;
        Some(Self {
            op,
            place: u16::from_le_bytes([p0, p1]),
            arg: u16::from_le_bytes([g0, g1]),
            at,
            action,
            a: u16::from_le_bytes([a0, a1]),
            b,
        })
    }

    /// The operation as the input has it.
    pub fn to_bytes(self) -> [u8; RECORD] {
        let [p0, p1] = self.place.to_le_bytes();
        let [g0, g1] = self.arg.to_le_bytes();
        let [a0, a1] = self.a.to_le_bytes();
        [
            self.op,
            p0,
            p1,
            g0,
            g1,
            self.at,
            self.action,
            a0,
            a1,
            self.b,
        ]
    }

    /// The edit of the reply, and the index of the exchange that gets it.
    fn tamper(self) -> Option<Tamper> {
        let at = usize::from(self.at.checked_sub(1)?) % 8;
        Some(Tamper {
            at,
            action: self.action % ACTIONS,
            a: usize::from(self.a),
            b: self.b,
        })
    }
}

/// What the host does to one reply.
#[derive(Clone, Copy, Debug)]
struct Tamper {
    /// Index of the exchange, among those of the operation.
    at: usize,
    action: u8,
    a: usize,
    b: u8,
}

/// What a request is, without the bytes that it borrows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Manifest,
    Page(u32),
    Commit(Entry),
    Send,
    Receive(u16),
    Exit(u32),
    Fatal,
}

impl Kind {
    fn of(request: &Request<'_>) -> Self {
        match *request {
            Request::RequestManifest => Self::Manifest,
            Request::RequestPage { addr } => Self::Page(addr),
            Request::CommitPage { entry, .. } => Self::Commit(entry),
            Request::SendBuffer { .. } => Self::Send,
            Request::RecvBuffer { max_size } => Self::Receive(max_size),
            Request::Exit { code } => Self::Exit(code),
            Request::Fatal => Self::Fatal,
            _ => unreachable!("a request that the model does not know"),
        }
    }

    /// What tells two requests of the same kind apart for a replay: the
    /// command and the address of the page.
    fn key(self) -> (Command, u32) {
        match self {
            Self::Manifest => (Command::RequestManifest, 0),
            Self::Page(addr) => (Command::RequestPage, addr),
            Self::Commit(entry) => (Command::CommitPage, entry.addr),
            Self::Send => (Command::SendBuffer, 0),
            Self::Receive(_) => (Command::RecvBuffer, 0),
            Self::Exit(_) => (Command::Exit, 0),
            Self::Fatal => (Command::Fatal, 0),
        }
    }
}

/// One exchange, and what the pager must make of the reply.
#[derive(Clone, Debug)]
struct Exchange {
    kind: Kind,
    /// What the device got.
    delivered: Reply,
    /// `None` if the reply must be accepted, or the error that it must be
    /// refused with.
    refusal: Option<PagerError>,
}

/// What the operation in progress may exchange.
#[derive(Clone, Debug)]
enum Context {
    /// Nothing.
    Quiet,
    /// The manifest.
    Start,
    /// Pages.
    Memory,
    /// Pages, then these bytes.
    Send(Vec<u8>),
    /// A receive of at most that many bytes, to this address, then pages.
    Receive(u16, u32),
    Exit(u32),
    Fatal,
}

/// The keys that the device drew at its last start.
#[derive(Clone, Copy)]
struct LaunchKeys {
    aes: [u8; 32],
    hmac: [u8; 32],
}

/// Counts of what a session did: for the seeds and the report, not for
/// the checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Operations run.
    pub operations: usize,
    /// Exchanges with the host.
    pub exchanges: usize,
    /// Page requests among them.
    pub page_requests: usize,
    /// Commits among them.
    pub commits: usize,
    /// Replies that the host changed and that had to be refused.
    pub refused: usize,
    /// Of which with each error: transport, response, MAC, counter, proof,
    /// signature.
    pub refused_as: [usize; 6],
    /// Replies that the host changed and that still had to be accepted.
    pub changed_and_accepted: usize,
    /// Times the pager stopped.
    pub stops: usize,
    /// Starts that were accepted.
    pub starts: usize,
    /// Operations that a pager that was not running refused.
    pub not_running: usize,
}

/// The host: the model of guest memory, what was exchanged, and what the
/// tamper hook does. Shared between the hook, which the server owns, and
/// the session.
struct Host {
    memory: Memory,
    /// The package's pages, to start the model again.
    package: Package,
    static_key: [u8; 32],
    keys: Option<LaunchKeys>,
    /// AES for the check of what the device commits.
    crypto: SoftwarePlatform<Disconnected>,
    /// The tree of the device has no entry: the proof of the reply to the
    /// next commit is not read.
    tree_empty: bool,
    /// The entries that the device committed since its last start.
    committed: HashSet<(u32, u32)>,
    /// Honest replies of the whole session, with what they answered.
    recorded: Vec<((Command, u32), Vec<u8>)>,
    /// The input, for the replies of raw bytes.
    raw: Vec<u8>,
    context: Context,
    tamper: Option<Tamper>,
    /// The exchanges of the operation in progress.
    log: Vec<Exchange>,
    /// The buffer that the operation in progress writes, if it does.
    writing: Option<(Plan, Vec<u8>)>,
    stats: Stats,
}

impl Host {
    fn new(package: Package, raw: &[u8]) -> Self {
        let layout = Layout::of(package.manifest());
        Self {
            memory: Self::memory_of(&package, layout),
            static_key: test_static_page_key(&package.manifest().app_hash),
            package,
            keys: None,
            crypto: SoftwarePlatform::with_test_keys(Disconnected),
            tree_empty: true,
            committed: HashSet::new(),
            recorded: Vec::new(),
            raw: raw.to_vec(),
            context: Context::Quiet,
            tamper: None,
            log: Vec::new(),
            writing: None,
            stats: Stats::default(),
        }
    }

    fn memory_of(package: &Package, layout: Layout) -> Memory {
        let pages = package.pages().iter().map(|page| (page.addr, page.data));
        Memory::new(layout, pages)
    }

    /// A launch starts: guest memory is the package's again, and the
    /// device has drawn `keys`.
    fn launch(&mut self, keys: LaunchKeys) {
        self.memory = Self::memory_of(&self.package, self.memory.layout);
        self.keys = Some(keys);
        self.tree_empty = self.package.manifest().tree_size == 0;
        self.committed.clear();
    }

    /// The tamper hook: sees every request after the honest server
    /// answered it, checks it, and decides what the device gets.
    fn exchange(
        &mut self,
        request: &[u8],
        response: &mut [u8],
        honest: Result<usize, TransportError>,
    ) -> Result<usize, TransportError> {
        let parsed = Request::parse(request).expect("a request of the device parses");
        let kind = Kind::of(&parsed);
        let honest: Reply = honest.map(|len| response[..len].to_vec());
        self.check_request(&parsed, &honest);

        let delivered = match self.tamper {
            Some(tamper) if tamper.at == self.log.len() => {
                self.tampered(tamper, kind, &honest, response.len())
            }
            _ => honest.clone(),
        };
        let refusal = self.refusal(kind, &honest, &delivered, response.len());
        self.count(kind, &honest, &delivered, refusal);

        if let Ok(reply) = &honest {
            self.record(kind, reply);
        }
        if refusal.is_none() {
            match (kind, &self.context, &delivered) {
                (Kind::Commit(_), _, _) => self.tree_empty = false,
                // What came is what the rest of the receive writes.
                (Kind::Receive(_), Context::Receive(_, addr), Ok(bytes)) => {
                    let plan = self.memory.plan(*addr, bytes.len(), true);
                    self.writing = Some((plan, bytes.clone()));
                }
                _ => {}
            }
        }
        self.log.push(Exchange {
            kind,
            delivered: delivered.clone(),
            refusal,
        });

        let reply = delivered?;
        // A length that the buffer does not hold is a transport error: the
        // server sees to it.
        if let Some(to) = response.get_mut(..reply.len()) {
            to.copy_from_slice(&reply);
        }
        Ok(reply.len())
    }

    /// What the device sends is what the operation in progress may send,
    /// and a page that it commits is the page of the model.
    fn check_request(&mut self, request: &Request<'_>, honest: &Reply) {
        let first = self.log.is_empty();
        let layout = self.memory.layout;
        match (request, &self.context) {
            (Request::RequestManifest, Context::Start) => {
                assert!(first, "a manifest request after another exchange");
            }
            (
                Request::RequestPage { addr },
                Context::Memory | Context::Send(_) | Context::Receive(..),
            ) => {
                assert_eq!(*addr, page_of(*addr), "a request for {addr:#x}");
                assert!(
                    layout.section(*addr).is_some(),
                    "a request for {addr:#x}, which is in no section"
                );
            }
            (
                Request::CommitPage { entry, data, mac },
                Context::Memory | Context::Send(_) | Context::Receive(..),
            ) => self.check_commit(*entry, data, mac),
            (Request::SendBuffer { data }, Context::Send(bytes)) => {
                assert!(
                    *data == &bytes[..],
                    "a send of other bytes than the guest's"
                );
            }
            (Request::RecvBuffer { max_size }, Context::Receive(max, _)) => {
                assert!(first, "a receive after another exchange");
                assert_eq!(max_size, max, "a receive of another size");
            }
            (Request::Exit { code }, Context::Exit(expected)) => assert_eq!(code, expected),
            (Request::Fatal, Context::Fatal) => {}
            (request, context) => panic!("{:?} during {context:?}", request.command()),
        }
        // A send is the last exchange of its operation, a receive the
        // first of its own.
        if let Some(last) = self.log.last() {
            assert_ne!(last.kind, Kind::Send, "an exchange after a send");
        }
        if let Context::Receive(..) = self.context {
            let received = matches!(request, Request::RecvBuffer { .. });
            assert_eq!(first, received, "a receive starts with its request");
        }
        // The pager and the honest host hold the same pages and the same
        // tree: what the pager asks for, the host can do.
        if let Request::RequestPage { .. } | Request::CommitPage { .. } | Request::RequestManifest =
            request
        {
            assert!(
                honest.is_ok(),
                "the honest host refused {:?}",
                Kind::of(request)
            );
        }
    }

    /// A commit is of a writeable page, at a counter that this launch has
    /// not used for it, authenticated under the dynamic key, and decrypts
    /// to the page that the guest has.
    fn check_commit(&mut self, entry: Entry, data: &[u8; PAGE_SIZE], mac: &[u8; 32]) {
        let keys = self.keys.expect("a commit of a pager that has keys");
        assert!(
            self.memory.layout.writeable(entry.addr).is_ok() && entry.addr == page_of(entry.addr),
            "a commit of {:#x}, which is not a writeable page",
            entry.addr
        );
        assert_ne!(entry.counter, 0, "a commit at counter 0");
        assert!(
            self.committed.insert((entry.addr, entry.counter)),
            "{entry:?} was committed twice"
        );
        let expected = hmac_sha256(&keys.hmac, &[data, &entry.to_bytes()]);
        assert!(*mac == expected, "the MAC of the commit of {entry:?}");

        let mut clear = *data;
        self.crypto
            .aes256_cbc_decrypt(&keys.aes, &page_iv(entry), &mut clear);
        // The page as the guest has it, before or after the write in
        // progress: the page that leaves may be one that the write has
        // filled already, or one that it has not reached.
        let now = self.memory.page(entry.addr);
        let written = self
            .writing
            .as_ref()
            .map(|(plan, bytes)| self.memory.page_after(plan, bytes, entry.addr));
        assert!(
            clear == now || Some(clear) == written,
            "the commit of {entry:?} is not the page of the guest"
        );
    }

    /// Is the MAC of this page right, for the page at `addr`? The static
    /// key at counter 0, the dynamic key of the launch otherwise.
    fn authentic(&self, addr: u32, page: &PageResponse<'_>) -> bool {
        let dynamic = self.keys.map(|keys| keys.hmac);
        let key = match page.counter {
            0 => Some(self.static_key),
            _ => dynamic,
        };
        let entry = page.entry(addr).to_bytes();
        key.is_some_and(|key| hmac_sha256(&key, &[page.data, &entry]) == *page.mac)
    }

    /// The error that the pager must refuse `delivered` with, or `None`
    /// if it must accept it: the order of the checks is that of the
    /// documentation of the pager.
    fn refusal(
        &self,
        kind: Kind,
        honest: &Reply,
        delivered: &Reply,
        capacity: usize,
    ) -> Option<PagerError> {
        let Ok(reply) = delivered else {
            return Some(PagerError::Transport);
        };
        if reply.len() > capacity {
            return Some(PagerError::Transport);
        }
        let honest = honest.as_deref().unwrap_or_default();
        match kind {
            Kind::Manifest => {
                if reply.len() != MANIFEST_SIZE {
                    Some(PagerError::Response)
                } else if reply != honest {
                    // The signature is that of the honest manifest.
                    Some(PagerError::Signature)
                } else {
                    None
                }
            }
            Kind::Page(addr) if self.memory.layout.section(addr) == Some(SectionId::Code) => {
                let Ok(page) = PageResponse::parse_read_only(reply) else {
                    return Some(PagerError::Response);
                };
                if !self.authentic(addr, &page) {
                    return Some(PagerError::Mac);
                }
                if page.counter != 0 {
                    return Some(PagerError::Counter);
                }
                assert!(
                    reply == honest,
                    "an authentic page that is not the package's"
                );
                None
            }
            Kind::Page(addr) => {
                let Ok((page, _)) = PageResponse::parse_writeable(reply) else {
                    return Some(PagerError::Response);
                };
                if !self.authentic(addr, &page) {
                    return Some(PagerError::Mac);
                }
                let same = tamper::spelled(reply, PAGE_RESPONSE_SIZE)
                    == tamper::spelled(honest, PAGE_RESPONSE_SIZE);
                (!same).then_some(PagerError::Proof)
            }
            Kind::Commit(_) => {
                if parse_commit_response(reply).is_err() {
                    return Some(PagerError::Response);
                }
                let same = tamper::spelled(reply, 0) == tamper::spelled(honest, 0);
                (!self.tree_empty && !same).then_some(PagerError::Proof)
            }
            Kind::Send | Kind::Exit(_) | Kind::Fatal => {
                (!reply.is_empty()).then_some(PagerError::Response)
            }
            Kind::Receive(max) => (reply.len() > usize::from(max)).then_some(PagerError::Response),
        }
    }

    /// What the host makes of the honest reply.
    ///
    /// | Action | The device gets |
    /// |---|---|
    /// | 0 | the honest reply |
    /// | 1 | a transport error |
    /// | 2 | the reply with bit `a` flipped |
    /// | 3 | its first `a` bytes |
    /// | 4 | the reply and up to 66 bytes `b` |
    /// | 5 | the honest reply number `a` of the session, whatever it answered |
    /// | 6 | the earlier honest reply number `a` to this request: for a page, an older version with the proof it had |
    /// | 7 | the page of that earlier reply with the proof of this one |
    /// | 7, `b` % 4 = 2 | its data and its MAC with the counter and the proof of this one: what a MAC that did not cover the counter would let through |
    /// | 7, `b` % 4 = 3 | the page of reply number `a` to any page request, with the proof of this one: the same for the address |
    /// | 8 | the page of this reply with the proof of that earlier one |
    /// | 9 | `a` bytes of the input |
    /// | 10 | the reply with byte `a` set to `b` |
    /// | 11 | a page at another counter, with a MAC that is right for it: forged with the key of the launch, or with the static key |
    /// | 12 | the reply without node `a` of its proof |
    /// | 13 | with two nodes exchanged, or one twice |
    /// | 14 | with the side of node `a` spelled `b` |
    /// | 15 | a length that the buffer of the device does not hold |
    ///
    /// Indexes are taken modulo what there is. An action that does not
    /// apply to the reply leaves it honest.
    fn tampered(&self, tamper: Tamper, kind: Kind, honest: &Reply, capacity: usize) -> Reply {
        let Tamper { action, a, b, .. } = tamper;
        let mut reply = honest.clone().unwrap_or_default();
        let writeable_page = matches!(kind, Kind::Page(addr)
            if self.memory.layout.section(addr) != Some(SectionId::Code));
        let proof_at = match kind {
            Kind::Page(_) if writeable_page => Some(PAGE_RESPONSE_SIZE),
            Kind::Commit(_) => Some(0),
            _ => None,
        };
        let earlier: Vec<&Vec<u8>> = self
            .recorded
            .iter()
            .filter(|(key, _)| *key == kind.key())
            .map(|(_, reply)| reply)
            .collect();
        let earlier = (!earlier.is_empty()).then(|| earlier[a % earlier.len()]);
        match action {
            1 => return Err(TransportError),
            2 => tamper::flip(&mut reply, a),
            3 => reply.truncate(a % (reply.len() + 1)),
            4 => reply.extend(std::iter::repeat_n(b, 1 + a % 66)),
            5 if !self.recorded.is_empty() => {
                reply = self.recorded[a % self.recorded.len()].1.clone();
            }
            6 => reply = earlier.unwrap_or(&reply).clone(),
            7 if b % 4 == 3 && matches!(kind, Kind::Page(_)) => {
                let pages: Vec<&Vec<u8>> = self
                    .recorded
                    .iter()
                    .filter(|((command, _), page)| {
                        *command == Command::RequestPage && page.len() >= PAGE_RESPONSE_SIZE
                    })
                    .map(|(_, page)| page)
                    .collect();
                if !pages.is_empty() && reply.len() >= PAGE_RESPONSE_SIZE {
                    let page = &pages[a % pages.len()][..PAGE_RESPONSE_SIZE];
                    reply[..PAGE_RESPONSE_SIZE].copy_from_slice(page);
                }
            }
            7 | 8 if writeable_page => {
                let earlier = earlier.unwrap_or(&reply);
                let whole = earlier.len().min(reply.len()) >= PAGE_RESPONSE_SIZE;
                reply = match (action, b % 4) {
                    (7, 2) if whole => {
                        // The counter is between the data and the MAC.
                        let counter = PAGE_SIZE..PAGE_SIZE + 4;
                        let mut mixed = tamper::splice(earlier, &reply, PAGE_RESPONSE_SIZE);
                        mixed[counter.clone()].copy_from_slice(&reply[counter]);
                        mixed
                    }
                    (7, _) => tamper::splice(earlier, &reply, PAGE_RESPONSE_SIZE),
                    _ => tamper::splice(&reply, earlier, PAGE_RESPONSE_SIZE),
                };
            }
            9 if !self.raw.is_empty() => {
                let bytes = self.raw.iter().cycle().skip(usize::from(b) * 8);
                reply = bytes.take(a % 1400).copied().collect();
            }
            10 => tamper::set(&mut reply, a, b),
            11 => {
                if let (Kind::Page(addr), Some(keys)) = (kind, self.keys)
                    && reply.len() >= PAGE_RESPONSE_SIZE
                {
                    let (data, rest) = reply.split_at_mut(PAGE_SIZE);
                    let (counter, rest) = rest.split_at_mut(4);
                    let honest = u32::from_le_bytes(counter.try_into().expect("four bytes"));
                    let forged = match b % 4 {
                        0 => honest.wrapping_add(1),
                        1 => honest.wrapping_sub(1),
                        2 => (a & 0xff) as u32,
                        _ => u32::MAX,
                    };
                    let key = match b & 4 {
                        0 => keys.hmac,
                        _ => self.static_key,
                    };
                    let entry = Entry::new(addr, forged).to_bytes();
                    counter.copy_from_slice(&forged.to_le_bytes());
                    rest[..32].copy_from_slice(&hmac_sha256(&key, &[data, &entry]));
                }
            }
            12 | 13 => {
                if let Some(proof_at) = proof_at {
                    tamper::edit_nodes(&mut reply, proof_at, |nodes| {
                        if nodes.is_empty() {
                            return;
                        }
                        let (first, second) = (a % nodes.len(), (a >> 8) % nodes.len());
                        match (action, b & 1) {
                            (12, _) => drop(nodes.remove(first)),
                            (_, 0) => nodes.swap(first, second),
                            _ => nodes.push(nodes[first]),
                        }
                    });
                }
            }
            14 => {
                if let Some(proof_at) = proof_at {
                    tamper::set_side(&mut reply, proof_at, a, b);
                }
            }
            15 => reply = vec![b; capacity + 1 + a % 64],
            _ => {}
        }
        // The honest host may have refused: an action that changed nothing
        // then leaves the refusal.
        match honest {
            Err(error) if reply.is_empty() => Err(*error),
            _ => Ok(reply),
        }
    }

    /// Keeps an honest reply for the tamper hook to serve again.
    fn record(&mut self, kind: Kind, reply: &[u8]) {
        let key = kind.key();
        let known = self
            .recorded
            .iter()
            .any(|(other, earlier)| *other == key && earlier == reply);
        if !known && self.recorded.len() < MAX_RECORDED {
            self.recorded.push((key, reply.to_vec()));
        }
    }

    fn count(
        &mut self,
        kind: Kind,
        honest: &Reply,
        delivered: &Reply,
        refusal: Option<PagerError>,
    ) {
        let stats = &mut self.stats;
        stats.exchanges += 1;
        match kind {
            Kind::Page(_) => stats.page_requests += 1,
            Kind::Commit(_) => stats.commits += 1,
            _ => {}
        }
        if delivered == honest {
            return;
        }
        let Some(error) = refusal else {
            stats.changed_and_accepted += 1;
            return;
        };
        stats.refused += 1;
        let index = match error {
            PagerError::Transport => 0,
            PagerError::Response => 1,
            PagerError::Mac => 2,
            PagerError::Counter => 3,
            PagerError::Proof => 4,
            _ => 5,
        };
        stats.refused_as[index] += 1;
    }
}

/// The IV of a page, as the documentation of the pager gives it:
/// `address ‖ counter ‖ 0…`.
fn page_iv(entry: Entry) -> [u8; AES_BLOCK_SIZE] {
    let mut iv = [0; AES_BLOCK_SIZE];
    iv[..Entry::SIZE].copy_from_slice(&entry.to_bytes());
    iv
}

/// What the model knows of the state of the pager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Not started, or reset.
    Idle,
    Running,
    /// Stopped on a commit that was not acknowledged.
    Stopped,
}

/// What became of an operation on memory, once what holds for every such
/// operation is checked.
enum Outcome<T> {
    /// The pager was not running: it refused, without an exchange.
    NotRunning,
    /// The host made it fail, at this exchange.
    Refused(Kind),
    /// The host was honest, or changed nothing that matters: the result
    /// is the model's to judge.
    Passed(Result<T, PagerError>),
}

/// A device, its host and the model.
struct Session<const C: usize, const S: usize, const D: usize> {
    pager: Box<Pager<C, S, D>>,
    platform: SoftwarePlatform<PageServer>,
    /// The same random source as the platform's, to know the keys.
    mirror: SoftwarePlatform<Disconnected>,
    host: Rc<RefCell<Host>>,
    package: Package,
    table: Vec<u32>,
    state: State,
    seed: u64,
}

impl<const C: usize, const S: usize, const D: usize> Session<C, S, D> {
    fn new(layout: usize, seed: u8, raw: &[u8]) -> Self {
        let package = package(layout);
        let host = Rc::new(RefCell::new(Host::new(package.clone(), raw)));
        let server = Self::server(&package, &host);
        let platform =
            SoftwarePlatform::with_test_keys(server).with_deterministic_random(DEVICE_SEED);
        let mirror =
            SoftwarePlatform::with_test_keys(Disconnected).with_deterministic_random(DEVICE_SEED);
        let table = page_table(&Layout::of(package.manifest()));
        Self {
            pager: Box::new(Pager::new()),
            platform,
            mirror,
            host,
            package,
            table,
            state: State::Idle,
            seed: u64::from(seed),
        }
    }

    /// An honest server of the package, as provisioned, whose tamper hook
    /// is the host of the session.
    fn server(package: &Package, host: &Rc<RefCell<Host>>) -> PageServer {
        let mut server = PageServer::new(package.clone());
        let host = Rc::clone(host);
        server.set_tamper(move |request, response, honest| {
            host.borrow_mut().exchange(request, response, honest)
        });
        server
    }

    /// The address that `place` names.
    fn address(&self, place: u16) -> u32 {
        let page = self.table[usize::from(place >> 8) % self.table.len()];
        page | u32::from(place & 0xff)
    }

    /// Runs `call` as one operation, and returns its result and its
    /// exchanges.
    fn operate<T>(
        &mut self,
        context: Context,
        tamper: Option<Tamper>,
        call: impl FnOnce(&mut Pager<C, S, D>, &mut SoftwarePlatform<PageServer>) -> T,
    ) -> (T, Vec<Exchange>) {
        {
            let mut host = self.host.borrow_mut();
            host.context = context;
            host.tamper = tamper;
            host.log.clear();
        }
        let result = call(&mut self.pager, &mut self.platform);
        let mut host = self.host.borrow_mut();
        host.context = Context::Quiet;
        host.tamper = None;
        host.writing = None;
        (result, std::mem::take(&mut host.log))
    }

    /// The refused exchange of an operation, if it has one: the last one,
    /// since the pager goes no further.
    fn refused(log: &[Exchange]) -> Option<(Kind, PagerError)> {
        let index = log.iter().position(|exchange| exchange.refusal.is_some())?;
        assert_eq!(index + 1, log.len(), "an exchange after a refused reply");
        let exchange = &log[index];
        Some((exchange.kind, exchange.refusal?))
    }

    /// An operation on guest memory: what holds whatever it is.
    fn on_memory<T: PartialEq + core::fmt::Debug>(
        &mut self,
        context: Context,
        tamper: Option<Tamper>,
        call: impl FnOnce(
            &mut Pager<C, S, D>,
            &mut SoftwarePlatform<PageServer>,
        ) -> Result<T, PagerError>,
    ) -> (Outcome<T>, Vec<Exchange>) {
        let before = self.state;
        let (result, log) = self.operate(context, tamper, call);
        let not_running = match before {
            State::Idle => Some(PagerError::NotStarted),
            State::Stopped => Some(PagerError::Stopped),
            State::Running => None,
        };
        if let Some(error) = not_running {
            assert_eq!(result, Err(error), "a pager that does not run");
            assert!(log.is_empty(), "an exchange of a pager that does not run");
            self.host.borrow_mut().stats.not_running += 1;
            return (Outcome::NotRunning, log);
        }
        let Some((kind, error)) = Self::refused(&log) else {
            return (Outcome::Passed(result), log);
        };
        assert_eq!(result, Err(error), "after a refused reply to {kind:?}");
        // A commit that is not acknowledged stops the pager. Any other
        // refusal leaves it running.
        if let Kind::Commit(_) = kind {
            self.state = State::Stopped;
            self.host.borrow_mut().stats.stops += 1;
        }
        (Outcome::Refused(kind), log)
    }

    /// The state of the pager, asked through an operation that does
    /// nothing else: a read of no byte.
    fn check_state(&mut self) {
        let (result, log) = self.operate(Context::Quiet, None, |pager, platform| {
            pager.read(platform, 0, &mut [])
        });
        let state = match result {
            Ok(()) => State::Running,
            Err(PagerError::NotStarted) => State::Idle,
            Err(PagerError::Stopped) => State::Stopped,
            Err(error) => panic!("a read of nothing is refused with {error:?}"),
        };
        assert_eq!(state, self.state, "the state of the pager");
        assert!(log.is_empty());
    }

    /// Starts the pager on the host that the platform has.
    fn start(&mut self, tamper: Option<Tamper>) {
        let before = self.state;
        let signature = *self.platform.transport().signature();
        let mut flow = FlowSig::new();
        let (result, log) = self.operate(Context::Start, tamper, |pager, platform| {
            pager.start(platform, &signature, &mut flow)
        });
        // The answer is recorded in the flow of the caller.
        let granted = flow_after(&[(STEP_START, true)]);
        assert_eq!(same_flow(&flow, &granted), result.is_ok(), "the flow");

        if before != State::Idle {
            assert_eq!(result, Err(PagerError::AlreadyStarted));
            assert!(log.is_empty(), "an exchange of a start that is refused");
            return;
        }
        assert_eq!(log.len(), 1, "a start is one exchange");
        if let Some((_, error)) = Self::refused(&log) {
            assert_eq!(result, Err(error), "a start on a manifest that is refused");
            return;
        }
        let manifest = self.package.manifest();
        let expected = (
            manifest.pc,
            manifest.stack.end.wrapping_sub(4) & 0xffff_fff0,
            manifest.name,
            manifest.version,
            manifest.app_hash,
        );
        assert_eq!(result.map(said), Ok(expected), "an honest start");
        self.state = State::Running;

        // The keys of the launch, in the order in which the pager draws
        // them: encryption, then authentication.
        let mut keys = LaunchKeys {
            aes: [0; 32],
            hmac: [0; 32],
        };
        self.mirror.random(&mut keys.aes);
        self.mirror.random(&mut keys.hmac);
        let mut host = self.host.borrow_mut();
        host.launch(keys);
        host.stats.starts += 1;
    }

    /// Resets the pager, gives it a new honest host of the same package,
    /// and starts it.
    fn restart(&mut self, tamper: Option<Tamper>) {
        self.pager.reset();
        self.state = State::Idle;
        self.check_state();
        *self.platform.transport_mut() = Self::server(&self.package, &self.host);
        self.start(tamper);
    }

    fn fetch(&mut self, pc: u32, tamper: Option<Tamper>) {
        let expected = self.host.borrow().memory.fetch(pc);
        let (outcome, log) = self.on_memory(Context::Memory, tamper, |pager, platform| {
            pager.fetch(platform, pc)
        });
        // The code is requested and never committed.
        let code = |kind: Kind| match kind {
            Kind::Page(addr) => {
                self.host.borrow().memory.layout.section(addr) == Some(SectionId::Code)
            }
            _ => false,
        };
        assert!(
            log.iter().all(|exchange| code(exchange.kind)),
            "a fetch exchanges pages of the code only"
        );
        if let Outcome::Passed(result) = outcome {
            assert_eq!(result, expected, "fetch at {pc:#x}");
        }
    }

    fn load(&mut self, addr: u32, width: Width, tamper: Option<Tamper>) {
        let expected = self.host.borrow().memory.load(addr, width);
        let (outcome, _) = self.on_memory(Context::Memory, tamper, |pager, platform| {
            pager.load(platform, addr, width)
        });
        if let Outcome::Passed(result) = outcome {
            assert_eq!(result, expected, "load {width:?} at {addr:#x}");
        }
    }

    fn store(&mut self, addr: u32, width: Width, value: u32, tamper: Option<Tamper>) {
        let (outcome, _) = self.on_memory(Context::Memory, tamper, |pager, platform| {
            pager.store(platform, addr, width, value)
        });
        // A store that fails wrote nothing.
        if let Outcome::Passed(result) = outcome {
            let expected = self.host.borrow_mut().memory.store(addr, width, value);
            assert_eq!(result, expected, "store {width:?} at {addr:#x}");
        }
    }

    /// How many pages of the buffer of `plan` the pager went through
    /// before `outcome`: all those that the guest may access, or those
    /// before the page whose request was refused. `None` when the refused
    /// exchange was a commit: the pager has stopped, and the error does
    /// not say at which page.
    fn pages_done<T>(plan: &Plan, outcome: &Outcome<T>) -> Option<usize> {
        match outcome {
            Outcome::NotRunning => Some(0),
            Outcome::Passed(_) => Some(plan.allowed),
            Outcome::Refused(Kind::Page(addr)) => {
                let index = plan
                    .index_of(*addr)
                    .expect("a request for a page of the buffer");
                assert!(index < plan.allowed, "a request for a page that is refused");
                Some(index)
            }
            Outcome::Refused(Kind::Commit(_)) => None,
            Outcome::Refused(kind) => panic!("a buffer was refused at {kind:?}"),
        }
    }

    fn read(&mut self, addr: u32, len: usize, tamper: Option<Tamper>) {
        let plan = self.host.borrow().memory.plan(addr, len, false);
        let mut buf = vec![UNTOUCHED; len];
        let (outcome, _) = self.on_memory(Context::Memory, tamper, |pager, platform| {
            pager.read(platform, addr, &mut buf)
        });
        if let Outcome::Passed(result) = &outcome {
            assert_eq!(*result, plan.outcome, "read of {len} at {addr:#x}");
        }
        // The pages before the refused one are in the buffer, and nothing
        // else is.
        let filled = |pages: usize| {
            let expected = self.host.borrow().memory.read(&plan, pages);
            let (head, tail) = buf.split_at(expected.len());
            head == expected && tail.iter().all(|byte| *byte == UNTOUCHED)
        };
        match Self::pages_done(&plan, &outcome) {
            Some(pages) => assert!(filled(pages), "read of {len} at {addr:#x}"),
            None => assert!(
                (0..=plan.allowed).any(filled),
                "read of {len} at {addr:#x}, stopped"
            ),
        }
    }

    /// The end of a buffer write, which `write` and `receive` share: the
    /// model takes the pages that the pager went through.
    fn written<T>(&mut self, plan: &Plan, bytes: &[u8], outcome: &Outcome<T>) {
        // A stopped pager shows nothing of its memory any more.
        if let Some(pages) = Self::pages_done(plan, outcome) {
            self.host.borrow_mut().memory.write(plan, pages, bytes);
        }
    }

    fn write(&mut self, addr: u32, bytes: &[u8], tamper: Option<Tamper>) {
        let plan = self.host.borrow().memory.plan(addr, bytes.len(), true);
        self.host.borrow_mut().writing = Some((plan.clone(), bytes.to_vec()));
        let (outcome, _) = self.on_memory(Context::Memory, tamper, |pager, platform| {
            pager.write(platform, addr, bytes)
        });
        if let Outcome::Passed(result) = &outcome {
            assert_eq!(*result, plan.outcome, "write at {addr:#x}");
        }
        self.written(&plan, bytes, &outcome);
    }

    fn send(&mut self, addr: u32, size: u32, tamper: Option<Tamper>) {
        let plan = self.host.borrow().memory.plan(addr, size as usize, false);
        let bytes = self.host.borrow().memory.read(&plan, plan.allowed);
        let expected = match size as usize > SEND_MAX_SIZE {
            true => Err(PagerError::TooLong),
            false => plan.outcome,
        };
        let (outcome, log) = self.on_memory(Context::Send(bytes), tamper, |pager, platform| {
            pager.send(platform, addr, size)
        });
        let sent = log.iter().any(|exchange| exchange.kind == Kind::Send);
        if let Outcome::Passed(result) = outcome {
            assert_eq!(result, expected, "send of {size} at {addr:#x}");
            // One message if the guest may read all of it, none otherwise.
            assert_eq!(sent, expected.is_ok(), "send of {size} at {addr:#x}");
        }
        if expected.is_err() {
            assert!(!sent, "a send that the model refuses");
        }
    }

    fn receive(&mut self, addr: u32, size: u32, fed: usize, tamper: Option<Tamper>) {
        let max = u16::try_from(size)
            .unwrap_or(u16::MAX)
            .min(RECEIVE_MAX_SIZE as u16);
        let seed = self.seed ^ u64::from(addr) << 16 ^ u64::from(size);
        self.platform.transport_mut().feed(&filler(seed, fed));
        let context = Context::Receive(max, addr);
        let (outcome, log) = self.on_memory(context, tamper, |pager, platform| {
            pager.receive(platform, addr, size)
        });
        // What came, if the reply to the receive was taken.
        let came = match log.first() {
            Some(Exchange {
                kind: Kind::Receive(_),
                delivered: Ok(bytes),
                refusal: None,
            }) => bytes.clone(),
            _ => {
                // Refused at once, or not running: nothing is copied.
                assert!(
                    !matches!(outcome, Outcome::Passed(_)),
                    "a receive of nothing"
                );
                return;
            }
        };
        let plan = self.host.borrow().memory.plan(addr, came.len(), true);
        if let Outcome::Passed(result) = &outcome {
            let expected = plan.outcome.map(|()| came.len() as u32);
            assert_eq!(*result, expected, "receive at {addr:#x}");
        }
        self.written(&plan, &came, &outcome);
    }

    /// A notice of the end of a run: sent whatever the state of the
    /// pager, which it does not change.
    fn notice(&mut self, code: Option<u32>, tamper: Option<Tamper>) {
        let context = code.map_or(Context::Fatal, Context::Exit);
        let (result, log) = self.operate(context, tamper, |pager, platform| match code {
            Some(code) => pager.report_exit(platform, code),
            None => pager.report_fatal(platform),
        });
        assert_eq!(log.len(), 1, "a notice is one exchange");
        let expected = match Self::refused(&log) {
            Some((_, error)) => Err(error),
            None => Ok(()),
        };
        assert_eq!(result, expected, "a notice");
    }

    /// Runs one operation of the input.
    fn step(&mut self, operation: Operation) {
        let tamper = operation.tamper();
        let addr = self.address(operation.place);
        let arg = operation.arg;
        let variant = operation.op >> 4;
        let seed = self.seed ^ u64::from(arg) << 8 ^ u64::from(operation.place) << 24;
        const WIDTHS: [Width; 3] = [Width::Byte, Width::Half, Width::Word];
        match operation.op & 0x0f {
            op::FETCH => {
                let pc = if variant & 1 == 0 { addr & !1 } else { addr };
                self.fetch(pc, tamper);
            }
            kind @ (op::LOAD_BYTE | op::LOAD_HALF | op::LOAD_WORD) => {
                self.load(addr, WIDTHS[usize::from(kind - op::LOAD_BYTE)], tamper);
            }
            kind @ (op::STORE_BYTE | op::STORE_HALF | op::STORE_WORD) => {
                let width = WIDTHS[usize::from(kind - op::STORE_BYTE)];
                let value = u32::from_le_bytes(filler(seed, 4).try_into().expect("four bytes"));
                self.store(addr, width, value, tamper);
            }
            op::READ => self.read(addr, usize::from(arg) % 768, tamper),
            op::WRITE => {
                let bytes = filler(seed, usize::from(arg) % 768);
                self.write(addr, &bytes, tamper);
            }
            op::SEND => self.send(addr, u32::from(arg) % 600, tamper),
            op::RECEIVE => {
                let size = match arg {
                    u16::MAX => u32::MAX,
                    _ => u32::from(arg) % 1500,
                };
                let asked = (size as usize).min(RECEIVE_MAX_SIZE);
                let fed = match variant & 3 {
                    0 => asked,
                    1 => asked / 2,
                    _ => 0,
                };
                self.receive(addr, size, fed, tamper);
            }
            op::NOTICE => {
                let code = (variant & 1 == 0).then_some(u32::from(arg) * 0x0001_0001);
                self.notice(code, tamper);
            }
            op::RESTART => self.restart(tamper),
            op::START => self.start(tamper),
            // The rest of the numbers: more loads and stores.
            14 => self.load(addr, WIDTHS[usize::from(variant) % 3], tamper),
            _ => {
                let value = u32::from_le_bytes(filler(seed, 4).try_into().expect("four bytes"));
                self.store(addr, WIDTHS[usize::from(variant) % 3], value, tamper);
            }
        }
        self.host.borrow_mut().stats.operations += 1;
        self.check_state();
    }

    /// With an honest host, every page of every section is what the model
    /// has.
    fn sweep(&mut self) {
        let layout = self.host.borrow().memory.layout;
        for section in SectionId::ALL {
            for page in layout.pages(section, 64) {
                self.read(page, PAGE_SIZE, None);
                assert_eq!(self.state, State::Running, "an honest host was refused");
            }
        }
    }

    fn run(mut self, mut input: Input<'_>) -> Stats {
        self.start(None);
        assert_eq!(self.state, State::Running, "the first start is honest");
        self.check_state();
        for _ in 0..MAX_OPERATIONS {
            let Some(operation) = Operation::read(&mut input) else {
                break;
            };
            self.step(operation);
        }
        if self.state == State::Running {
            self.sweep();
        }
        self.host.borrow().stats
    }
}

/// Runs the session that `data` describes: two bytes that choose the
/// caches, the application and the filler, then the operations.
///
/// | Byte | Field |
/// |---|---|
/// | 0 | bit 0: one slot in each cache, or three, two and two; the bits above: the application, modulo [`LAYOUTS`] |
/// | 1 | seed of the values that the guest writes and receives |
pub fn run_with_stats(data: &[u8]) -> Stats {
    let mut input = Input::new(data);
    let Some([shape, seed]) = input.array::<2>() else {
        return Stats::default();
    };
    let layout = usize::from(shape >> 1) % LAYOUTS;
    match shape & 1 {
        0 => Session::<1, 1, 1>::new(layout, seed, data).run(input),
        _ => Session::<3, 2, 2>::new(layout, seed, data).run(input),
    }
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    run_with_stats(data);
}
