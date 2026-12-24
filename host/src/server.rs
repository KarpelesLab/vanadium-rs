// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The host role: the page server.
//!
//! A [`PageServer`] holds the memory of one application for the device:
//! the pages of its [`Package`], then every version of a page that the
//! device commits. It answers the requests of
//! [`vanadium_rs::wire`], one at a time ([`PageServer::handle`]).
//!
//! The host is not trusted. It stores what it is given and proves, with
//! the [`Tree`] it maintains, that what it serves is the current version;
//! the device verifies everything. A [tamper hook](PageServer::set_tamper)
//! makes the server dishonest, to test that the device does.
//!
//! This is the port of the page server of upstream's
//! `vm/platforms/std/hsm_sim.c`, and it answers every request as
//! upstream's does, refusals included: see [`PageServer::handle`].

use std::collections::HashMap;

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::platform::{SHA256_SIZE, TransportError};
use vanadium_rs::proof::{Entry, MAX_PROOF_SIZE};
use vanadium_rs::wire::{
    COMMAND_SIZE, MAX_RESPONSE_SIZE, Manifest, PAGE_RESPONSE_SIZE, PageResponse, Request,
    write_commit_response, write_recv_response,
};

use crate::package::{Package, StoredPage};
use crate::platform::Transport;
use crate::test_keys::TEST_SIGNATURE_SIZE;
use crate::tree::{Tree, TreeProof};

/// Most bytes that the server keeps of what the guest sends, over the
/// whole run: a send that would go past is refused. Upstream's
/// `RECV_BUF_MAX`.
pub const SENT_MAX: usize = 64 * 1024;

/// Most bytes that the server takes for the guest to receive, over the
/// whole run. Upstream's `FEED_BUF_MAX`.
pub const FEED_MAX: usize = 64 * 1024;

/// A tamper hook: see [`PageServer::set_tamper`].
pub type Tamper = Box<
    dyn FnMut(&[u8], &mut [u8], Result<usize, TransportError>) -> Result<usize, TransportError>,
>;

/// The page server of one application.
///
/// ```
/// use vanadium_rs::platform::Platform;
/// use vanadium_rs::wire::{MAX_RESPONSE_SIZE, Manifest, manifest_request};
/// use vanadium_rs_host::package::{AppSpec, Package};
/// use vanadium_rs_host::platform::SoftwarePlatform;
/// use vanadium_rs_host::server::PageServer;
///
/// let spec = AppSpec {
///     name: Some("example"),
///     version: None,
///     entry_point: 0x0001_0000,
///     code_start: 0x0001_0000,
///     code: &[0x13; 256],
///     data_start: 0x0002_0000,
///     data: &[0; 256],
///     stack_start: 0x7fff_0000,
///     stack_end: 0x8000_0000,
///     heap_size: 0,
/// };
/// let server = PageServer::new(Package::build(&spec)?);
/// let signature = *server.signature();
///
/// // The device: a platform connected to the server.
/// let mut device = SoftwarePlatform::with_test_keys(server);
/// let mut reply = [0; MAX_RESPONSE_SIZE];
/// let len = device.exchange(&manifest_request(), &mut reply).unwrap();
/// device.manifest_verify(&reply[..len], &signature).assert_true();
/// let manifest = Manifest::parse(&reply[..len]).unwrap();
/// assert_eq!(manifest.tree_size, 1);
///
/// // The host, after the run.
/// let server = device.into_transport();
/// assert_eq!(server.exit_code(), None);
/// # Ok::<(), vanadium_rs_host::package::SpecError>(())
/// ```
pub struct PageServer {
    manifest: Manifest,
    signature: [u8; TEST_SIGNATURE_SIZE],
    /// Every page, in the order in which the host got it.
    pages: Vec<StoredPage>,
    /// Where the page of each address is in `pages`. When a package has
    /// two pages at one address, this is the first: upstream's `find_page`
    /// scans in order.
    positions: HashMap<u32, usize>,
    /// The entries of the writeable pages.
    tree: Tree,
    /// What the guest sent.
    sent: Vec<u8>,
    /// What the guest is given to receive, and how much of it was.
    feed: Vec<u8>,
    fed: usize,
    exit_code: Option<u32>,
    page_requests: u64,
    page_commits: u64,
    tamper: Option<Tamper>,
}

impl PageServer {
    /// A server for the application of `package`, as provisioned.
    pub fn new(package: Package) -> Self {
        let (manifest, signature, pages, tree) = package.into_parts();
        let mut positions = HashMap::new();
        for (index, page) in pages.iter().enumerate() {
            positions.entry(page.addr).or_insert(index);
        }
        Self {
            manifest,
            signature,
            pages,
            positions,
            tree,
            sent: Vec::new(),
            feed: Vec::new(),
            fed: 0,
            exit_code: None,
            page_requests: 0,
            page_commits: 0,
            tamper: None,
        }
    }

    /// Answers one request of the device: writes the reply at the start of
    /// `response` and returns its length, or refuses with a transport
    /// error.
    ///
    /// The request is parsed by [`Request::parse`], and what does not
    /// parse is refused. Then, as upstream's host:
    ///
    /// | Request | Answer | Refused when |
    /// |---|---|---|
    /// | manifest | the manifest | `response` is smaller than the manifest |
    /// | page | the page, its counter and its MAC; for a writeable page, the proof of its entry | the address is not that of a page, or of a page that the host has; `response` is smaller than the reply to a page of that kind can be |
    /// | commit of a page that the host has | the proof of the entry of the page before the commit | the page is read-only; the counter is not the stored one plus 1 |
    /// | commit of a new page | the proof of the last entry of the tree, empty if the tree is empty | the counter is not 1 |
    /// | send | empty | the bytes sent so far would exceed [`SENT_MAX`] |
    /// | receive | the next bytes of the [feed](Self::feed), at most the size asked and what `response` holds: possibly none | never |
    /// | exit | empty; the code is recorded | never |
    /// | fatal | empty | never |
    ///
    /// Any commit is also refused when the address is not that of a page,
    /// and when `response` is smaller than the largest proof.
    ///
    /// Sizes are judged as upstream judges them: a writeable page is
    /// refused when `response` is smaller than
    /// [`MAX_RESPONSE_SIZE`], and a commit when it is smaller than
    /// [`MAX_PROOF_SIZE`], whatever the size of the proof at hand.
    /// A page request counts in [`page_requests`](Self::page_requests),
    /// and a commit in [`page_commits`](Self::page_commits), as soon as it
    /// parses, refused or not.
    ///
    /// The host knows nothing of the sections of the application: it
    /// stores a new page at any address. After an exit it goes on
    /// answering.
    ///
    /// What is in `response` after a refusal is not specified.
    ///
    /// # Where the server refuses and upstream's does not
    ///
    /// [`Request::parse`] accepts what upstream's device sends. Upstream's
    /// host takes two more requests, that the server refuses: a manifest
    /// or a fatal request with bytes after the command, and a send of more
    /// than [`SEND_MAX_SIZE`](vanadium_rs::wire::SEND_MAX_SIZE) bytes.
    /// What upstream answers to them is kept in
    /// `host/testdata/trace-upstream-only.txt`.
    ///
    /// # The tamper hook
    ///
    /// If one is [set](Self::set_tamper), it is called with every request
    /// of at least a command, after the request was handled as above, and
    /// decides what is returned.
    pub fn handle(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let honest = self.handle_honest(request, response);

        // As upstream: the hook sees every request that has a command,
        // refused or not.
        if request.len() < COMMAND_SIZE {
            return honest;
        }
        let Some(tamper) = self.tamper.as_mut() else {
            return honest;
        };
        let len = tamper(request, response, honest)?;
        // A reply cannot be longer than its buffer.
        if len > response.len() {
            return Err(TransportError);
        }
        Ok(len)
    }

    /// Sets the tamper hook: from now on the server is as dishonest as
    /// `tamper` makes it.
    ///
    /// The hook is called with every request of at least two bytes, after
    /// the server handled it honestly: the state of the server has
    /// changed, and the reply is written. It is given
    ///
    /// 1. the request;
    /// 2. the whole buffer of the reply, that it may rewrite;
    /// 3. the honest answer: the length of the reply, or the refusal;
    ///
    /// and returns what the device gets: a length, the same or another, or
    /// a transport error. A length that is more than the buffer holds is a
    /// transport error.
    ///
    /// Port of upstream's `hsm_app_set_tamper`. The request is parsed with
    /// [`Request::parse`] where upstream gives the command id.
    ///
    /// ```
    /// use vanadium_rs::wire::{PAGE_RESPONSE_SIZE, Request, page_request};
    /// # use vanadium_rs_host::package::{AppSpec, Package};
    /// # use vanadium_rs_host::server::PageServer;
    /// # let spec = AppSpec {
    /// #     name: None,
    /// #     version: None,
    /// #     entry_point: 0x0001_0000,
    /// #     code_start: 0x0001_0000,
    /// #     code: &[0x13; 256],
    /// #     data_start: 0x0002_0000,
    /// #     data: &[],
    /// #     stack_start: 0x7fff_0000,
    /// #     stack_end: 0x8000_0000,
    /// #     heap_size: 0,
    /// # };
    /// # let mut server = PageServer::new(Package::build(&spec)?);
    ///
    /// // Flips one bit of the first page served.
    /// let mut done = false;
    /// server.set_tamper(move |request, response, honest| {
    ///     if let (Ok(Request::RequestPage { .. }), Ok(_), false) =
    ///         (Request::parse(request), honest, done)
    ///     {
    ///         response[0] ^= 0x01;
    ///         done = true;
    ///     }
    ///     honest
    /// });
    ///
    /// let mut reply = [0; PAGE_RESPONSE_SIZE];
    /// assert_eq!(server.handle(&page_request(0x0001_0000), &mut reply), Ok(292));
    /// assert_eq!(reply[0], 0x12);
    /// assert_eq!(server.handle(&page_request(0x0001_0000), &mut reply), Ok(292));
    /// assert_eq!(reply[0], 0x13);
    /// # Ok::<(), vanadium_rs_host::package::SpecError>(())
    /// ```
    pub fn set_tamper(
        &mut self,
        tamper: impl FnMut(
            &[u8],
            &mut [u8],
            Result<usize, TransportError>,
        ) -> Result<usize, TransportError>
        + 'static,
    ) {
        self.tamper = Some(Box::new(tamper));
    }

    /// Removes the tamper hook: the server is honest again.
    pub fn clear_tamper(&mut self) {
        self.tamper = None;
    }

    /// Gives bytes for the guest to receive, after those given before.
    /// Returns how many were taken: the server takes [`FEED_MAX`] bytes
    /// over the whole run and drops the rest, as upstream's
    /// `hsm_app_feed`.
    pub fn feed(&mut self, data: &[u8]) -> usize {
        let room = FEED_MAX.saturating_sub(self.feed.len());
        let taken = data.len().min(room);
        self.feed.extend(data.iter().take(taken));
        taken
    }

    /// What the guest sent so far.
    pub fn sent(&self) -> &[u8] {
        &self.sent
    }

    /// The exit code of the guest, once the device has reported its exit.
    /// A guest that was stopped by the device does not exit: `None`.
    pub fn exit_code(&self) -> Option<u32> {
        self.exit_code
    }

    /// Number of page requests so far, refused ones included.
    pub fn page_requests(&self) -> u64 {
        self.page_requests
    }

    /// Number of commits so far, refused ones included.
    pub fn page_commits(&self) -> u64 {
        self.page_commits
    }

    /// The manifest that the server serves.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The stand-in signature of the manifest, under the public test key:
    /// what the device is given when it starts the application.
    pub fn signature(&self) -> &[u8; TEST_SIGNATURE_SIZE] {
        &self.signature
    }

    /// The page that the server serves for `addr`, as it stores it.
    pub fn page(&self, addr: u32) -> Option<&StoredPage> {
        self.pages.get(*self.positions.get(&addr)?)
    }

    /// Every page that the server stores, in the order in which it got
    /// them: those of the package, then those that the device created.
    pub fn pages(&self) -> &[StoredPage] {
        &self.pages
    }

    /// The anti-replay tree, as the host holds it now.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Answers a request as an honest host.
    fn handle_honest(
        &mut self,
        request: &[u8],
        response: &mut [u8],
    ) -> Result<usize, TransportError> {
        match Request::parse(request).map_err(|_| TransportError)? {
            Request::RequestManifest => self.manifest.write(response).map_err(|_| TransportError),
            Request::RequestPage { addr } => self.request_page(addr, response),
            Request::CommitPage { entry, data, mac } => {
                self.commit_page(entry, data, mac, response)
            }
            Request::SendBuffer { data } => {
                let total = self.sent.len().saturating_add(data.len());
                if total > SENT_MAX {
                    return Err(TransportError);
                }
                self.sent.extend(data);
                Ok(0)
            }
            Request::RecvBuffer { max_size } => {
                let pending = self.feed.get(self.fed..).unwrap_or_default();
                let len = pending.len().min(usize::from(max_size)).min(response.len());
                let data = pending.get(..len).unwrap_or_default();
                let len =
                    write_recv_response(response, data, max_size).map_err(|_| TransportError)?;
                self.fed = self.fed.saturating_add(len);
                Ok(len)
            }
            Request::Exit { code } => {
                self.exit_code = Some(code);
                Ok(0)
            }
            Request::Fatal => Ok(0),
            // A request of a protocol that this host does not speak.
            _ => Err(TransportError),
        }
    }

    /// Serves a page: with the proof of its entry if it is writeable.
    fn request_page(&mut self, addr: u32, response: &mut [u8]) -> Result<usize, TransportError> {
        self.page_requests = self.page_requests.wrapping_add(1);

        if !is_page_address(addr) || response.len() < PAGE_RESPONSE_SIZE {
            return Err(TransportError);
        }
        let page = self.page(addr).ok_or(TransportError)?;
        let reply = PageResponse {
            data: &page.data,
            counter: page.counter,
            mac: &page.mac,
        };
        if page.read_only {
            return reply.write_read_only(response).map_err(|_| TransportError);
        }

        let index = self.tree.position(addr).ok_or(TransportError)?;
        // Room for the largest proof is asked for, whatever this one is.
        if response.len() < MAX_RESPONSE_SIZE {
            return Err(TransportError);
        }
        let proof = self.tree.proof(index).ok_or(TransportError)?;
        reply
            .write_writeable(response, proof.nodes())
            .map_err(|_| TransportError)
    }

    /// Stores a new version of a page, or a new page, and answers with the
    /// proof that the device needs to follow in its own state.
    fn commit_page(
        &mut self,
        entry: Entry,
        data: &[u8; PAGE_SIZE],
        mac: &[u8; SHA256_SIZE],
        response: &mut [u8],
    ) -> Result<usize, TransportError> {
        self.page_commits = self.page_commits.wrapping_add(1);

        // Room for the largest proof is asked for, whatever this one is.
        if !is_page_address(entry.addr) || response.len() < MAX_PROOF_SIZE {
            return Err(TransportError);
        }

        let stored = self
            .positions
            .get(&entry.addr)
            .and_then(|&index| self.pages.get_mut(index));
        if let Some(page) = stored {
            // A page that the host has: the counter goes up by exactly
            // one, and the device needs the proof of the entry as it was
            // to replace it in its own state.
            if page.read_only || page.counter.wrapping_add(1) != entry.counter {
                return Err(TransportError);
            }
            let index = self.tree.position(entry.addr).ok_or(TransportError)?;
            let proof = self.tree.proof(index).ok_or(TransportError)?;
            let len = write_proof(response, &proof)?;

            page.data = *data;
            page.mac = *mac;
            page.counter = entry.counter;
            self.tree
                .update(entry.addr, entry.counter)
                .map_err(|_| TransportError)?;
            Ok(len)
        } else {
            // A new page, of the stack or of the heap: the device needs
            // the proof of the last entry to append after it, and none for
            // the very first entry.
            if entry.counter != 1 {
                return Err(TransportError);
            }
            let proof = match self.tree.len().checked_sub(1) {
                Some(last) => self.tree.proof(last).ok_or(TransportError)?,
                None => TreeProof::default(),
            };
            let len = write_proof(response, &proof)?;

            self.tree.insert(entry).map_err(|_| TransportError)?;
            self.positions.insert(entry.addr, self.pages.len());
            self.pages.push(StoredPage {
                addr: entry.addr,
                counter: entry.counter,
                data: *data,
                mac: *mac,
                read_only: false,
            });
            Ok(len)
        }
    }
}

impl Transport for PageServer {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.handle(request, response)
    }
}

impl core::fmt::Debug for PageServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PageServer")
            .field("pages", &self.pages.len())
            .field("entries", &self.tree.len())
            .field("sent", &self.sent.len())
            .field("exit_code", &self.exit_code)
            .field("page_requests", &self.page_requests)
            .field("page_commits", &self.page_commits)
            .field("tamper", &self.tamper.is_some())
            .finish_non_exhaustive()
    }
}

/// Whether `addr` is the address of a page.
fn is_page_address(addr: u32) -> bool {
    addr.is_multiple_of(PAGE_SIZE as u32)
}

/// Writes the reply to a commit.
fn write_proof(response: &mut [u8], proof: &TreeProof) -> Result<usize, TransportError> {
    write_commit_response(response, proof.nodes()).map_err(|_| TransportError)
}
