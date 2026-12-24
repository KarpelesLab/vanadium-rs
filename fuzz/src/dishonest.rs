// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A dishonest host: the replies that it makes of an honest one, and what
//! the device must make of each.
//!
//! The targets whose host lies share this: `pager_host`, where the device
//! is the pager, and `vm_host`, where it is the whole machine. The host
//! is an honest `PageServer` whose tamper hook asks [`Dishonest`] two
//! things for each exchange:
//!
//! * [`tampered`](Dishonest::tampered): the reply that the device gets,
//!   one of the sixteen [edits](Edit) of the honest one;
//! * [`refusal`](Dishonest::refusal): whether the pager must accept that
//!   reply, and with which error it must refuse it otherwise. It is
//!   worked out from the documentation of the pager and without its
//!   state:
//!
//!   * a transport error is `Transport`;
//!   * a reply that does not have the form of the reply to its request
//!     is `Response`;
//!   * a page whose MAC is not right for its data, the address asked and
//!     its counter is `Mac`. The host of a target has the keys of the
//!     launch for this: the random source of the platform is
//!     deterministic, and a copy of it gives the same bytes;
//!   * a page of the code that is authentic at a counter that is not 0
//!     is `Counter`. No host can make one: the target forges it with the
//!     dynamic key, to reach the check;
//!   * a writeable page that is authentic and is not the one that the
//!     honest host serves now, with its proof, is `Proof`: an older
//!     version, a forged counter, the proof of another moment or of
//!     another page. So is a reply to a commit that is not the honest
//!     one. The honest host and the pager hold the same tree as long as
//!     the pager runs, and an entry has one proof, up to the spelling of
//!     the side of a node;
//!   * anything else is accepted.
//!
//! # A length that the buffer does not hold
//!
//! A reply that is longer than the buffer of the device is a transport
//! error on a platform that follows its documentation. With
//! [`Dishonest::report_lengths`] the platform is an
//! [`AnyLength`](crate::lengths::AnyLength), which tells the pager the
//! length that the host claims: the pager must then refuse it itself,
//! with `Response`, in each of the six places where it takes a reply.

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::pager::PagerError;
use vanadium_rs::platform::{AES_BLOCK_SIZE, TransportError};
use vanadium_rs::proof::Entry;
use vanadium_rs::wire::{
    Command, MANIFEST_SIZE, PAGE_RESPONSE_SIZE, PageResponse, Request, SectionId,
    parse_commit_response,
};
use vanadium_rs_host::platform::hmac_sha256;
use vanadium_rs_host::test_keys::test_static_page_key;

use crate::lengths::Claim;
use crate::memory::Layout;
use crate::tamper::{self, Reply};

/// Number of edits that a host can make to a reply: see
/// [`Dishonest::tampered`].
pub const ACTIONS: u8 = 16;

/// Most replies that are kept for the host to serve again.
pub const MAX_RECORDED: usize = 512;

/// What a request is, without the bytes that it borrows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The manifest.
    Manifest,
    /// The page at this address.
    Page(u32),
    /// The commit of this entry.
    Commit(Entry),
    /// A send.
    Send,
    /// A receive of at most that many bytes.
    Receive(u16),
    /// The notice of an exit with this code.
    Exit(u32),
    /// The notice of a fatal stop.
    Fatal,
}

impl Kind {
    /// The kind of `request`.
    pub fn of(request: &Request<'_>) -> Self {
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
    pub fn key(self) -> (Command, u32) {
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

/// The keys that the device drew at its last start.
#[derive(Clone, Copy)]
pub struct LaunchKeys {
    /// The key that encrypts the pages that the device commits.
    pub aes: [u8; 32],
    /// The key that authenticates them.
    pub hmac: [u8; 32],
}

/// What the host does to one reply: an action of the table of
/// [`Dishonest::tampered`], and its two parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edit {
    /// The action, below [`ACTIONS`].
    pub action: u8,
    /// Its first parameter.
    pub a: usize,
    /// Its second parameter.
    pub b: u8,
}

/// The IV of a page, as the documentation of the pager gives it:
/// `address ‖ counter ‖ 0…`.
pub fn page_iv(entry: Entry) -> [u8; AES_BLOCK_SIZE] {
    let mut iv = [0; AES_BLOCK_SIZE];
    iv[..Entry::SIZE].copy_from_slice(&entry.to_bytes());
    iv
}

/// What a dishonest host knows and keeps: see the
/// [module documentation](self).
pub struct Dishonest {
    /// The sections of the application.
    pub layout: Layout,
    static_key: [u8; 32],
    keys: Option<LaunchKeys>,
    /// The tree of the device has no entry: the proof of the reply to the
    /// next commit is not read.
    tree_empty: bool,
    /// Honest replies of the whole session, with what they answered.
    recorded: Vec<((Command, u32), Vec<u8>)>,
    /// The input, for the replies of raw bytes.
    raw: Vec<u8>,
    /// Where the platform takes the length that it reports, if it is one
    /// that reports any.
    claim: Option<Claim>,
}

impl Dishonest {
    /// A host of the application whose sections are `layout` and whose
    /// hash is `app_hash`, before a launch. `raw` is what its replies of
    /// raw bytes are taken from.
    pub fn new(layout: Layout, app_hash: &[u8; 32], raw: &[u8]) -> Self {
        Self {
            layout,
            static_key: test_static_page_key(app_hash),
            keys: None,
            tree_empty: true,
            recorded: Vec::new(),
            raw: raw.to_vec(),
            claim: None,
        }
    }

    /// The platform of the device is an
    /// [`AnyLength`](crate::lengths::AnyLength) that reads `claim`: a
    /// reply that is longer than the buffer of the device is delivered as
    /// a length, and must be refused by the pager.
    pub fn report_lengths(&mut self, claim: Claim) {
        self.claim = Some(claim);
    }

    /// A launch starts: the device has drawn `keys`, and its tree has an
    /// entry or not.
    pub fn launch(&mut self, keys: LaunchKeys, tree_empty: bool) {
        self.keys = Some(keys);
        self.tree_empty = tree_empty;
    }

    /// The keys of the launch, once there is one.
    pub fn keys(&self) -> Option<LaunchKeys> {
        self.keys
    }

    /// The device took the reply to a commit: its tree has an entry.
    pub fn committed(&mut self) {
        self.tree_empty = false;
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
    /// documentation of the pager. `capacity` is the size of the buffer
    /// that the device gave for the reply.
    pub fn refusal(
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
            // The platform makes a transport error of it, or tells the
            // pager, which refuses the length.
            return Some(match self.claim {
                Some(_) => PagerError::Response,
                None => PagerError::Transport,
            });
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
            Kind::Page(addr) if self.layout.section(addr) == Some(SectionId::Code) => {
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
    pub fn tampered(&self, edit: Edit, kind: Kind, honest: &Reply, capacity: usize) -> Reply {
        let Edit { action, a, b } = edit;
        let mut reply = honest.clone().unwrap_or_default();
        let writeable_page = matches!(kind, Kind::Page(addr)
            if self.layout.section(addr) != Some(SectionId::Code));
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
        match action % ACTIONS {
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
                reply = match (action % ACTIONS, b % 4) {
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
                        match (action % ACTIONS, b & 1) {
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

    /// Keeps an honest reply for the host to serve again.
    pub fn record(&mut self, kind: Kind, reply: &[u8]) {
        let key = kind.key();
        let known = self
            .recorded
            .iter()
            .any(|(other, earlier)| *other == key && earlier == reply);
        if !known && self.recorded.len() < MAX_RECORDED {
            self.recorded.push((key, reply.to_vec()));
        }
    }

    /// Gives `delivered` to the device: writes it at the start of
    /// `response` and returns its length, as a tamper hook does.
    ///
    /// A reply that is longer than `response` is written as far as the
    /// buffer goes, and nothing past it. Its length is returned all the
    /// same, and the honest server under the hook makes a transport error
    /// of it. If the platform [reports any length](Self::report_lengths),
    /// the length is also left for it to report: the reply's own, or a
    /// larger one that the first byte of the reply chooses, up to the
    /// largest number that a length can be.
    pub fn deliver(&self, delivered: Reply, response: &mut [u8]) -> Result<usize, TransportError> {
        let reply = delivered?;
        let fits = reply.len().min(response.len());
        response[..fits].copy_from_slice(&reply[..fits]);
        if let Some(claim) = &self.claim
            && reply.len() > response.len()
        {
            let claimed = match reply.first().map(|byte| byte % 4) {
                Some(1) => usize::from(u16::MAX) + 1,
                Some(2) => u32::MAX as usize,
                Some(3) => usize::MAX,
                _ => reply.len(),
            };
            claim.set(Some(claimed));
        }
        Ok(reply.len())
    }
}
