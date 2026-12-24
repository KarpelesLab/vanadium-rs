// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The page server of the host crate on any request.
//!
//! The server is the honest host of every other test: what it does on
//! requests that a pager never sends is checked here.
//!
//! # What is checked
//!
//! A shadow of the server is kept from the table of
//! `PageServer::handle`: the pages by address, the entries of the tree,
//! what was sent, what is left to receive, the exit code and the two
//! counts. For every request:
//!
//! * the server does not panic, and a reply is never longer than its
//!   buffer;
//! * it refuses exactly the requests that the table refuses, and answers
//!   the others with the documented reply, byte for byte;
//! * what it shows of its state is the shadow's, so a request that is
//!   refused changes nothing but its count;
//! * a proof that it serves is one that a device accepts: a
//!   [`MerkleTree`] that started from the manifest follows every commit
//!   with the proofs of the replies, and verifies every writeable page
//!   that is served;
//! * a tamper hook is called with every request of two bytes or more,
//!   after the request was handled, and decides what is returned; a
//!   length that the buffer does not hold is a refusal.
//!
//! # The input
//!
//! A specification for the packager, as in `packager`, so that the
//! server also gets packages with two pages at one address. Then
//! requests of eight bytes each: built from fields, so that a commit is
//! often the next version of a page, or given as raw bytes.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::merkle::MerkleTree;
use vanadium_rs::platform::TransportError;
use vanadium_rs::proof::{Entry, MAX_PROOF_SIZE, Proof};
use vanadium_rs::wire::{
    COMMIT_REQUEST_SIZE, CommitRequest, MANIFEST_SIZE, MAX_RESPONSE_SIZE, PAGE_RESPONSE_SIZE,
    Request, exit_request, fatal_request, manifest_request, page_request, recv_request,
};
use vanadium_rs_host::package::{Package, StoredPage};
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform};
use vanadium_rs_host::server::{FEED_MAX, PageServer, SENT_MAX};

use crate::decided;
use crate::input::{Input, filler};
use crate::memory::{Layout, page_of, page_table};
use crate::merkle::{fold, root};
use crate::packager::{self, Spec};
use crate::pager_host;
use crate::wire::expected_request;

/// Size of one request in the input.
pub const RECORD: usize = 8;

/// Most requests that one input makes.
pub const MAX_REQUESTS: usize = 160;

/// What the tamper hook saw: the request and the honest answer.
type Seen = Rc<RefCell<Vec<(Vec<u8>, Result<usize, TransportError>)>>>;

/// The server as its documentation describes it.
struct Shadow {
    manifest: [u8; MANIFEST_SIZE],
    /// Every page, in the order in which the host got it.
    pages: Vec<StoredPage>,
    /// The first page of each address.
    positions: HashMap<u32, usize>,
    /// The entries of the tree.
    entries: Vec<Entry>,
    sent: Vec<u8>,
    /// What the guest is given to receive, and has not received.
    pending: Vec<u8>,
    /// How much the host took for the guest, over the whole run.
    fed: usize,
    exit_code: Option<u32>,
    page_requests: u64,
    page_commits: u64,
}

impl Shadow {
    fn new(package: &Package) -> Self {
        let pages = package.pages().to_vec();
        let mut positions = HashMap::new();
        for (index, page) in pages.iter().enumerate() {
            positions.entry(page.addr).or_insert(index);
        }
        // One entry for each page of initialized data, at counter 0.
        let writeable = pages.iter().filter(|page| !page.read_only);
        let entries = writeable.map(|page| Entry::new(page.addr, 0)).collect();
        Self {
            manifest: package.manifest().to_bytes(),
            pages,
            positions,
            entries,
            sent: Vec::new(),
            pending: Vec::new(),
            fed: 0,
            exit_code: None,
            page_requests: 0,
            page_commits: 0,
        }
    }

    fn page(&self, addr: u32) -> Option<&StoredPage> {
        self.pages.get(*self.positions.get(&addr)?)
    }

    /// The entry of the page at `addr`, to change it.
    fn entry_mut(&mut self, addr: u32) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|entry| entry.addr == addr)
    }
}

/// What the documentation gives for a request.
enum Expected {
    /// A refusal.
    Refused,
    /// A reply of exactly these bytes.
    Bytes(Vec<u8>),
    /// A page, then the proof of `entry` in the tree as it was.
    Page(Vec<u8>, Entry),
    /// The proof of `old` in the tree as it was, where the device replaces
    /// it by `new`.
    Updated(Entry, Entry),
    /// The proof of the last entry of the tree as it was, where the device
    /// appends `new`: of no node if there was none.
    Inserted(Entry),
}

struct Session {
    server: PageServer,
    shadow: Shadow,
    /// The tree of a device that started from the manifest.
    device: MerkleTree,
    platform: SoftwarePlatform<Disconnected>,
    table: Vec<u32>,
    /// The tamper hook that is set, if one is: 1 to 4.
    hook: u8,
    seen: Seen,
}

impl Session {
    /// What the shadow answers to `request` in a buffer of `room` bytes,
    /// and the shadow after it.
    fn expect(&mut self, request: &[u8], room: usize) -> Expected {
        if expected_request(request).is_err() {
            return Expected::Refused;
        }
        let shadow = &mut self.shadow;
        let request = Request::parse(request).expect("a request that the table accepts");
        match request {
            Request::RequestManifest if room < MANIFEST_SIZE => Expected::Refused,
            Request::RequestManifest => Expected::Bytes(shadow.manifest.to_vec()),
            Request::RequestPage { addr } => {
                shadow.page_requests += 1;
                let Some(page) = shadow.page(addr).filter(|_| addr == page_of(addr)) else {
                    return Expected::Refused;
                };
                let reply = [&page.data[..], &page.counter.to_le_bytes(), &page.mac].concat();
                // Room for the largest reply to a page of that kind.
                match page.read_only {
                    true if room < PAGE_RESPONSE_SIZE => Expected::Refused,
                    true => Expected::Bytes(reply),
                    false if room < MAX_RESPONSE_SIZE => Expected::Refused,
                    false => Expected::Page(reply, Entry::new(addr, page.counter)),
                }
            }
            Request::CommitPage { entry, data, mac } => {
                shadow.page_commits += 1;
                if entry.addr != page_of(entry.addr) || room < MAX_PROOF_SIZE {
                    return Expected::Refused;
                }
                let stored = StoredPage {
                    addr: entry.addr,
                    counter: entry.counter,
                    data: *data,
                    mac: *mac,
                    read_only: false,
                };
                match shadow.positions.get(&entry.addr).copied() {
                    // A page that the host has: its next version.
                    Some(index) => {
                        let page = &mut shadow.pages[index];
                        if page.read_only || page.counter.wrapping_add(1) != entry.counter {
                            return Expected::Refused;
                        }
                        let old = Entry::new(page.addr, page.counter);
                        *page = stored;
                        *shadow.entry_mut(entry.addr).expect("an entry") = entry;
                        Expected::Updated(old, entry)
                    }
                    // A new page: at its first counter.
                    None if entry.counter != 1 => Expected::Refused,
                    None => {
                        shadow.positions.insert(entry.addr, shadow.pages.len());
                        shadow.pages.push(stored);
                        shadow.entries.push(entry);
                        Expected::Inserted(entry)
                    }
                }
            }
            Request::SendBuffer { data } => {
                if shadow.sent.len() + data.len() > SENT_MAX {
                    return Expected::Refused;
                }
                shadow.sent.extend(data);
                Expected::Bytes(Vec::new())
            }
            Request::RecvBuffer { max_size } => {
                let len = shadow.pending.len().min(usize::from(max_size)).min(room);
                Expected::Bytes(shadow.pending.drain(..len).collect())
            }
            Request::Exit { code } => {
                shadow.exit_code = Some(code);
                Expected::Bytes(Vec::new())
            }
            Request::Fatal => Expected::Bytes(Vec::new()),
            _ => unreachable!("a request that the table of the protocol does not have"),
        }
    }

    /// Sends `request` with a buffer of `room` bytes, and checks the
    /// answer and the state after it.
    fn request(&mut self, request: &[u8], room: usize) {
        let entries_before = self.shadow.entries.clone();
        let expected = self.expect(request, room);
        let mut response = vec![0x5a; room];
        let answer = self.server.handle(request, &mut response);

        // What the hook saw, and what it made of the honest answer.
        let hooked = self.hook != 0 && request.len() >= 2;
        let honest = match (hooked, self.seen.borrow_mut().pop()) {
            (true, Some((seen, honest))) => {
                assert_eq!(seen, request, "the request that the hook saw");
                honest
            }
            (false, None) => answer,
            (hooked, seen) => panic!("the hook was called: {}, set: {hooked}", seen.is_some()),
        };
        if hooked {
            let returned = match self.hook {
                1 => honest,
                2 => Err(TransportError),
                3 => Ok(0),
                _ => Err(TransportError),
            };
            assert_eq!(answer, returned, "what the hook returned");
        }

        let reply = honest.map(|len| {
            assert!(len <= room, "a reply of {len} bytes in a buffer of {room}");
            &response[..len]
        });
        match (&expected, reply) {
            (Expected::Refused, Err(TransportError)) => {}
            (Expected::Bytes(bytes), Ok(reply)) => assert_eq!(reply, bytes, "the reply"),
            (Expected::Page(page, entry), Ok(reply)) => {
                let (head, proof) = reply.split_at(PAGE_RESPONSE_SIZE.min(reply.len()));
                assert_eq!(head, page, "the page");
                self.proved(*entry, proof, &entries_before);
                let proof = Proof::parse(proof).expect("a proof");
                let (device, platform) = (&self.device, &mut self.platform);
                let verified = device.verify_proof(platform, *entry, proof, &mut FlowSig::new());
                assert!(decided(verified), "a device refuses the page");
            }
            (Expected::Updated(old, new), Ok(reply)) => {
                self.proved(*old, reply, &entries_before);
                let proof = Proof::parse(reply).expect("a proof");
                let (device, platform) = (&mut self.device, &mut self.platform);
                let updated = device.update(platform, *old, *new, proof, &mut FlowSig::new());
                assert!(decided(updated), "a device refuses the reply to a commit");
            }
            (Expected::Inserted(new), Ok(reply)) => {
                match entries_before.last() {
                    Some(last) => self.proved(*last, reply, &entries_before),
                    None => assert_eq!(reply, [0], "the proof of no entry"),
                }
                let proof = Proof::parse(reply).expect("a proof");
                let (device, platform) = (&mut self.device, &mut self.platform);
                let inserted = device.insert(platform, *new, proof, &mut FlowSig::new());
                assert!(decided(inserted), "a device refuses the reply to a commit");
            }
            (_, reply) => panic!("the server answered {reply:?} to {request:02x?}"),
        }
        self.compare();
    }

    /// `proof`, a count and nodes, proves `entry` in the tree of `entries`.
    fn proved(&self, entry: Entry, proof: &[u8], entries: &[Entry]) {
        assert!(Proof::parse(proof).is_ok(), "not a proof");
        assert_eq!(
            fold(entry, &proof[1..]),
            root(entries),
            "the proof of {entry:?}"
        );
    }

    /// What the server shows of its state is what the shadow has.
    fn compare(&self) {
        let (server, shadow) = (&self.server, &self.shadow);
        assert_eq!(server.pages(), shadow.pages, "the pages");
        assert_eq!(server.tree().entries(), shadow.entries, "the tree");
        assert_eq!(server.sent(), shadow.sent, "what was sent");
        assert_eq!(server.exit_code(), shadow.exit_code);
        assert_eq!(server.page_requests(), shadow.page_requests);
        assert_eq!(server.page_commits(), shadow.page_commits);
        assert_eq!(server.manifest().to_bytes(), shadow.manifest);
        for page in &shadow.pages {
            assert_eq!(server.page(page.addr), shadow.page(page.addr));
        }
    }

    /// Sets the tamper hook number `hook`, or removes it.
    ///
    /// | Hook | What it returns |
    /// |---|---|
    /// | 0 | there is no hook |
    /// | 1 | the honest answer |
    /// | 2 | a transport error |
    /// | 3 | a reply of no byte |
    /// | 4 | a length that the buffer does not hold |
    fn set_hook(&mut self, hook: u8) {
        self.hook = hook % 5;
        if self.hook == 0 {
            self.server.clear_tamper();
            return;
        }
        let (hook, seen) = (self.hook, Rc::clone(&self.seen));
        self.server.set_tamper(move |request, response, honest| {
            seen.borrow_mut().push((request.to_vec(), honest));
            match hook {
                1 => honest,
                2 => Err(TransportError),
                3 => Ok(0),
                _ => Ok(response.len() + 1),
            }
        });
    }

    /// Runs one record of the input.
    ///
    /// | Bytes | Field |
    /// |---|---|
    /// | 0 | what is done, modulo 12: see below |
    /// | 1–2 | a page of the table and an offset, or a size |
    /// | 3–4 | a counter, a size or a code |
    /// | 5 | which counter, how many times, which hook |
    /// | 6 | the seed of the bytes |
    /// | 7 | the size of the buffer of the reply: see [`room`] |
    ///
    /// 0, the manifest request. 1 and 2, a page request, at a page or
    /// anywhere. 3 and 4, a commit: of the next version of the page, or of
    /// the counter that the record gives. 5, sends. 6, a receive. 7, an
    /// exit. 8, a fatal stop. 9, bytes for the guest to receive. 10, a
    /// tamper hook. 11, raw bytes, or a request with a byte less or more.
    fn step(&mut self, [kind, p0, p1, c0, c1, mode, seed, room]: [u8; RECORD]) {
        let place = u16::from_le_bytes([p0, p1]);
        let size = usize::from(place);
        let page = self.table[usize::from(p1) % self.table.len()];
        let number = u32::from(u16::from_le_bytes([c0, c1]));
        let seed = u64::from(seed);
        let room = room_of(room);
        match kind % 12 {
            0 => self.request(&manifest_request(), room),
            1 => self.request(&page_request(page), room),
            2 => self.request(&page_request(page | u32::from(p0)), room),
            kind @ (3 | 4) => {
                let stored = self.shadow.page(page).map_or(0, |page| page.counter);
                let counter = match (kind, mode % 4) {
                    (3, _) | (_, 0) => stored.wrapping_add(1),
                    (_, 1) => stored,
                    (_, 2) => stored.wrapping_add(2),
                    _ => number,
                };
                let addr = page | u32::from(p0 >> 6 == 3);
                let mut request = [0; COMMIT_REQUEST_SIZE];
                let mut commit = CommitRequest::new(&mut request, Entry::new(addr, counter))
                    .expect("the size of a commit");
                commit.data_mut().copy_from_slice(&filler(seed, PAGE_SIZE));
                commit.mac_mut().copy_from_slice(&filler(seed ^ 0x6d, 32));
                self.request(&request, room);
            }
            5 => {
                // Up to 512 bytes, several times: the server keeps 64 KiB.
                let data = filler(seed, size % 513);
                let request = [&[0x01, 0x63][..], &(data.len() as u32).to_le_bytes(), &data];
                for _ in 0..=mode % 48 {
                    self.request(&request.concat(), room);
                }
            }
            6 => self.request(&recv_request(number as u16), room),
            7 => self.request(&exit_request(number * 0x0001_0001), room),
            8 => self.request(&fatal_request(), room),
            9 => {
                let bytes = filler(seed, size);
                let taken = self.server.feed(&bytes);
                // The server takes 64 KiB over the whole run.
                let left = FEED_MAX - self.shadow.fed;
                assert_eq!(taken, bytes.len().min(left), "what the server took");
                self.shadow.fed += taken;
                self.shadow.pending.extend(&bytes[..taken]);
                self.compare();
            }
            10 => self.set_hook(mode),
            _ => {
                let mut request = match mode % 8 {
                    0 => manifest_request().to_vec(),
                    1 => page_request(page).to_vec(),
                    2 => recv_request(number as u16).to_vec(),
                    3 => exit_request(number).to_vec(),
                    4 => fatal_request().to_vec(),
                    5 => {
                        let mut request = [0; COMMIT_REQUEST_SIZE];
                        CommitRequest::new(&mut request, Entry::new(page, 1))
                            .expect("the size of a commit");
                        request.to_vec()
                    }
                    6 => [
                        &[0x01, 0x63][..],
                        &number.to_le_bytes(),
                        &filler(seed, size % 600),
                    ]
                    .concat(),
                    _ => filler(seed, size % 600),
                };
                match p0 % 4 {
                    0 => drop(request.pop()),
                    1 => request.push(c0),
                    2 if !request.is_empty() => {
                        let index = usize::from(c0) % request.len();
                        request[index] ^= c1;
                    }
                    _ => {}
                }
                self.request(&request, room);
            }
        }
    }
}

/// The size of the buffer of a reply: large enough for any reply most of
/// the time, and otherwise at each limit of the table, or just below.
fn room_of(selector: u8) -> usize {
    const LIMITS: [usize; 4] = [
        MANIFEST_SIZE,
        PAGE_RESPONSE_SIZE,
        MAX_PROOF_SIZE,
        MAX_RESPONSE_SIZE,
    ];
    match selector {
        0..0xc0 => MAX_RESPONSE_SIZE,
        0xc0..0xe0 => LIMITS[usize::from(selector) % 4],
        0xe0..0xf8 => LIMITS[usize::from(selector) % 4] - 1,
        0xf8..0xfc => 0,
        _ => 2 * MAX_RESPONSE_SIZE,
    }
}

/// Runs the session that `data` describes: a specification, as
/// [`Spec::read`] takes it, then requests.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let Some(header) = input.array::<{ packager::HEADER }>() else {
        return;
    };
    // The package of the specification, or a plain one if the packager
    // refuses it.
    let spec = Spec::read(header);
    let package = Package::build(&spec.spec()).unwrap_or_else(|_| pager_host::package(0));
    let manifest = package.manifest().clone();
    let shadow = Shadow::new(&package);
    assert_eq!(
        manifest.tree_root,
        root(&shadow.entries),
        "the root of the manifest"
    );
    let mut session = Session {
        shadow,
        device: MerkleTree::new(&manifest.tree_root, manifest.tree_size, manifest.last_entry),
        platform: SoftwarePlatform::with_test_keys(Disconnected),
        table: page_table(&Layout::of(&manifest), &[manifest.bss]),
        server: PageServer::new(package),
        hook: 0,
        seen: Seen::default(),
    };
    session.compare();
    for _ in 0..MAX_REQUESTS {
        let Some(record) = input.array::<RECORD>() else {
            break;
        };
        session.step(record);
    }
}
