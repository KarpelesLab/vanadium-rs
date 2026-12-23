// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A small honest host: the package of an application, the pages that
//! the device commits and the whole anti-replay tree.
//!
//! It answers as upstream's `vm/platforms/std/hsm_sim.c` does, and is
//! written from the host side of [`wire`](crate::wire) and from the
//! [reference tree](crate::merkle::reference). A test that wants a host
//! that lies gives it a [`Tamper`], which sees every request and the
//! honest reply to it.

use std::boxed::Box;
use std::collections::{BTreeMap, VecDeque};
use std::vec;
use std::vec::Vec;

use crate::PAGE_SIZE;
use crate::merkle::reference::ReferenceTree;
use crate::platform::{SHA256_SIZE, TransportError};
use crate::proof::{Entry, Proof};
use crate::testutil::{TEST_APP_HMAC_SEED, hmac_sha256, sha256};
use crate::wire::{
    self, MANIFEST_VERSION, Manifest, PageResponse, Request, Section, write_commit_response,
    write_recv_response,
};

/// Where the sections of the application of a test are.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub code: Section,
    pub stack: Section,
    pub data: Section,
    /// End of what the package provides of the data.
    pub bss: u32,
    pub pc: u32,
}

impl Layout {
    /// Ten pages of code, six pages of data in the package and room for
    /// 58 more, a stack of 256 pages: each section has more pages than a
    /// cache has slots.
    pub const DEFAULT: Self = Self {
        code: Section::new(0x1_0000, 0x1_0a00),
        stack: Section::new(0x7fff_0000, 0x8000_0000),
        data: Section::new(0x2_0000, 0x2_4000),
        bss: 0x2_0600,
        pc: 0x1_0000,
    };
}

/// A page as the host stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredPage {
    pub data: [u8; PAGE_SIZE],
    pub counter: u32,
    pub mac: [u8; SHA256_SIZE],
}

/// What a reply would honestly be: its bytes, or a transport error.
pub type Reply = Result<Vec<u8>, TransportError>;

/// A host that lies: given the request and the honest reply, the reply
/// that is sent. The host has already done what the request asks.
pub type Tamper = Box<dyn FnMut(&[u8], Reply) -> Reply>;

/// The byte that the package of the tests has at `addr`.
pub fn content(addr: u32) -> u8 {
    (addr.wrapping_mul(0x9e37_79b1) >> 24) as u8
}

/// The static key of the application whose hash is `app_hash`, on the
/// device of the tests.
pub fn static_key(app_hash: &[u8; SHA256_SIZE]) -> [u8; SHA256_SIZE] {
    sha256(&[&TEST_APP_HMAC_SEED, app_hash])
}

/// MAC of a page, as the device verifies it.
pub fn page_mac(key: &[u8], data: &[u8; PAGE_SIZE], entry: Entry) -> [u8; SHA256_SIZE] {
    hmac_sha256(key, &[data, &entry.to_bytes()])
}

/// The first address of each page that starts in `from..to`.
pub fn pages(from: u32, to: u32) -> impl Iterator<Item = u32> {
    (from..to).step_by(PAGE_SIZE)
}

pub struct Host {
    pub manifest: Manifest,
    /// Every page that exists, by address.
    pub pages: BTreeMap<u32, StoredPage>,
    pub tree: ReferenceTree,
    /// Every request, as it came.
    pub requests: Vec<Vec<u8>>,
    /// Every version of a page that the device committed, in order.
    pub commits: Vec<(Entry, StoredPage)>,
    /// Every message that the guest sent.
    pub sent: Vec<Vec<u8>>,
    /// What the guest receives.
    pub feed: VecDeque<u8>,
    pub exit: Option<u32>,
    pub fatal: usize,
    /// How many times a page was asked for that the device had committed.
    pub recalled: usize,
    pub tamper: Option<Tamper>,
}

impl Host {
    /// The host of the application that `layout` describes, with its
    /// package: the pages of the code, and those of the data below `bss`,
    /// which are the first entries of the tree.
    pub fn new(layout: Layout) -> Self {
        let app_hash = sha256(&[b"the application of the tests"]);
        let key = static_key(&app_hash);
        let provided = |addr: u32| {
            let mut data = [0; PAGE_SIZE];
            for (offset, byte) in data.iter_mut().enumerate() {
                *byte = content(addr + offset as u32);
            }
            let mac = page_mac(&key, &data, Entry::new(addr, 0));
            (
                addr,
                StoredPage {
                    data,
                    counter: 0,
                    mac,
                },
            )
        };

        let mut tree = ReferenceTree::new(sha256);
        let mut stored = BTreeMap::new();
        stored.extend(pages(layout.code.start, layout.code.end).map(provided));
        for addr in pages(layout.data.start, layout.bss & !0xff) {
            stored.extend([provided(addr)]);
            tree.push(Entry::new(addr, 0));
        }

        let mut name = [0; 32];
        name[..4].copy_from_slice(b"test");
        let mut version = [0; 16];
        version[..5].copy_from_slice(b"1.0.0");
        let manifest = Manifest {
            manifest_version: MANIFEST_VERSION,
            name,
            version,
            app_hash,
            pc: layout.pc,
            bss: layout.bss,
            code: layout.code,
            stack: layout.stack,
            data: layout.data,
            tree_root: tree.root(),
            tree_size: tree.len() as u32,
            last_entry: tree.last().unwrap_or(Entry::new(0, 0)),
        };
        Self {
            manifest,
            pages: stored,
            tree,
            requests: Vec::new(),
            commits: Vec::new(),
            sent: Vec::new(),
            feed: VecDeque::new(),
            exit: None,
            fatal: 0,
            recalled: 0,
            tamper: None,
        }
    }

    /// One exchange: what the transport of the device calls.
    pub fn exchange(
        &mut self,
        request: &[u8],
        response: &mut [u8],
    ) -> Result<usize, TransportError> {
        self.requests.push(request.to_vec());
        let mut reply = self.honest(request);
        if let Some(tamper) = &mut self.tamper {
            reply = tamper(request, reply);
        }
        let reply = reply?;
        // A reply that does not fit is the transport's to refuse: it is
        // told the whole length.
        for (to, from) in response.iter_mut().zip(&reply) {
            *to = *from;
        }
        Ok(reply.len())
    }

    /// Does what `request` asks, and gives the reply to it.
    fn honest(&mut self, request: &[u8]) -> Reply {
        let mut out = vec![0; 2 * wire::MAX_RESPONSE_SIZE];
        let written = match Request::parse(request).map_err(|_| TransportError)? {
            Request::RequestManifest => self.manifest.write(&mut out),
            Request::RequestPage { addr } => {
                let page = self.pages.get(&addr).ok_or(TransportError)?;
                self.recalled += usize::from(page.counter > 0);
                let response = PageResponse {
                    data: &page.data,
                    counter: page.counter,
                    mac: &page.mac,
                };
                match self.tree.position(addr) {
                    // A page of the code.
                    None => response.write_read_only(&mut out),
                    Some(index) => {
                        let nodes = self.tree.proof(index);
                        let proof = Proof::new(&nodes).map_err(|_| TransportError)?;
                        response.write_writeable(&mut out, proof.iter())
                    }
                }
            }
            Request::CommitPage { entry, data, mac } => {
                let nodes = match self.tree.position(entry.addr) {
                    // A new version of a page: the proof of the previous
                    // one.
                    Some(index) => {
                        let previous = self.tree.get(index).ok_or(TransportError)?;
                        if previous.counter.checked_add(1) != Some(entry.counter) {
                            return Err(TransportError);
                        }
                        let nodes = self.tree.proof(index);
                        self.tree.replace(index, entry);
                        nodes
                    }
                    // A new page: the proof of the last entry.
                    None => {
                        if entry.counter != 1 || self.pages.contains_key(&entry.addr) {
                            return Err(TransportError);
                        }
                        let nodes = match self.tree.len() {
                            0 => Vec::new(),
                            len => self.tree.proof(len - 1),
                        };
                        self.tree.push(entry);
                        nodes
                    }
                };
                let page = StoredPage {
                    data: *data,
                    counter: entry.counter,
                    mac: *mac,
                };
                self.pages.insert(entry.addr, page);
                self.commits.push((entry, page));
                let proof = Proof::new(&nodes).map_err(|_| TransportError)?;
                write_commit_response(&mut out, proof.iter())
            }
            Request::SendBuffer { data } => {
                self.sent.push(data.to_vec());
                Ok(0)
            }
            Request::RecvBuffer { max_size } => {
                let count = self.feed.len().min(usize::from(max_size));
                let data: Vec<u8> = self.feed.drain(..count).collect();
                write_recv_response(&mut out, &data, max_size)
            }
            Request::Exit { code } => {
                self.exit = Some(code);
                Ok(0)
            }
            Request::Fatal => {
                self.fatal += 1;
                Ok(0)
            }
        };
        out.truncate(written.map_err(|_| TransportError)?);
        Ok(out)
    }

    /// Changes the page at `addr` of the package, before the device has
    /// asked for it: `bytes` from `offset` on.
    pub fn provide(&mut self, addr: u32, bytes: &[u8]) {
        let key = static_key(&self.manifest.app_hash);
        let (page, offset) = (addr & !0xff, (addr & 0xff) as usize);
        let stored = self.pages.get_mut(&page).expect("a page of the package");
        assert_eq!(stored.counter, 0, "the device has committed this page");
        stored.data[offset..offset + bytes.len()].copy_from_slice(bytes);
        stored.mac = page_mac(&key, &stored.data, Entry::new(page, 0));
    }

    /// The reply to the request of the page at `addr`, as it is now, with
    /// its proof if it has one: for a test that serves it again later.
    pub fn page_reply(&mut self, addr: u32) -> Vec<u8> {
        self.honest(&wire::page_request(addr))
            .expect("a page of the host")
    }

    /// How many requests of each kind came so far: pages, commits.
    pub fn traffic(&self) -> (usize, usize) {
        let count = |wanted: wire::Command| {
            let wanted = wanted.to_bytes();
            self.requests
                .iter()
                .filter(|request| request.starts_with(&wanted))
                .count()
        };
        (
            count(wire::Command::RequestPage),
            count(wire::Command::CommitPage),
        )
    }
}
