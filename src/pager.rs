// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Guest memory in pages that the host keeps.
//!
//! The device has room for a few pages. The untrusted host stores them
//! all, and a [`Pager`] makes that safe: it holds the keys of the session,
//! a cache of pages in clear for each section and the state of the
//! anti-replay tree, and it checks every page that the host serves before
//! one byte of it is used.
//!
//! This is the port of upstream's `vm/src/memory.c`, `vm/src/keys.c` and
//! of the paging and guest I/O of `vm/src/stream.c`.
//!
//! # A page and what protects it
//!
//! Guest memory is three sections, which the signed manifest gives: the
//! code, read-only, and the data and the stack, writeable. A page is 256
//! bytes and has a counter: 0 as the package provides it, and one more
//! each time the device commits it.
//!
//! * **Authenticity.** A page comes with `HMAC-SHA256(data ‖ address ‖
//!   counter)`, under the static key of the application at counter 0 and
//!   under a key drawn at launch otherwise. The address under the MAC is
//!   the one that the device asked for.
//! * **Confidentiality.** A page that the device commits is encrypted
//!   with AES-256-CBC under another key drawn at launch, with the IV
//!   `address ‖ counter ‖ 0…`. A page at counter 0 is in clear: it is the
//!   package's.
//! * **Freshness.** `(address, counter)` of every writeable page is a
//!   leaf of the [`merkle`](crate::merkle) tree. A writeable page is
//!   served with the proof of its leaf, a commit is answered with the
//!   proof that lets the device move its root. A page of the code is
//!   never committed: it is served at counter 0 and nothing else is
//!   accepted for it.
//!
//! # Operations
//!
//! | For | Operation |
//! |---|---|
//! | the machine | [`start`](Pager::start), [`reset`](Pager::reset), [`state`](Pager::state) |
//! | the CPU | [`fetch`](Pager::fetch), [`load`](Pager::load), [`store`](Pager::store) |
//! | the system calls | [`read`](Pager::read), [`write`](Pager::write), [`send`](Pager::send), [`receive`](Pager::receive) |
//! | the end of a run | [`report_exit`](Pager::report_exit), [`report_fatal`](Pager::report_fatal) |
//!
//! Every operation takes the [`Platform`]: the pager does not hold it. A
//! `Pager` is then a plain type that a `static` can name, the tree and the
//! pager are given the platform in the same way, and the machine that owns
//! both lends one to the other without a borrow that outlives the call.
//!
//! The machine puts the CPU on the pager with a few lines:
//!
//! ```
//! use vanadium_rs::cpu::{Bus, Cpu, Trap, Width};
//! use vanadium_rs::pager::Pager;
//! use vanadium_rs::platform::Platform;
//!
//! struct Machine<'a, P: Platform> {
//!     pager: &'a mut Pager,
//!     platform: &'a mut P,
//! }
//!
//! impl<P: Platform> Bus for Machine<'_, P> {
//!     fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
//!         let loaded = self.pager.load(self.platform, addr, width);
//!         loaded.map_err(|_| Trap::Load)
//!     }
//!
//!     fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
//!         let stored = self.pager.store(self.platform, addr, width, value);
//!         stored.map_err(|_| Trap::Store)
//!     }
//!
//!     fn ecall(&mut self, _cpu: &mut Cpu) -> Result<(), Trap> {
//!         Err(Trap::Syscall)
//!     }
//! }
//!
//! /// One instruction.
//! fn step<P: Platform>(cpu: &mut Cpu, machine: &mut Machine<'_, P>) -> Result<(), Trap> {
//!     let fetched = machine.pager.fetch(machine.platform, cpu.pc);
//!     cpu.execute(fetched.map_err(|_| Trap::Fetch)?, machine)
//! }
//! ```
//!
//! # The order of the checks
//!
//! **A page that the host serves** ([`PagerError`] names each refusal):
//!
//! 1. the reply has the form of the reply to this request: a page alone
//!    for the code, a page and a well-formed proof otherwise;
//! 2. the MAC is right, under the key that the counter of the reply
//!    selects;
//! 3. a page of the code is at counter 0; the entry of a writeable page
//!    is in the tree;
//! 4. only then is the page copied to a cache slot, and decrypted there
//!    if its counter is not 0.
//!
//! Until step 4 the reply is in the response buffer of the pager and
//! nowhere else: a refused reply leaves every slot as it was.
//!
//! **A page that the device commits**:
//!
//! 1. its address is in a writeable section, and its counter can still
//!    be incremented;
//! 2. the page is encrypted and authenticated at the next counter, in the
//!    request itself, and sent;
//! 3. the tree takes the proof of the reply: an
//!    [`update`](crate::merkle::MerkleTree::update) of the entry of the
//!    page, or an [`insert`](crate::merkle::MerkleTree::insert) for a page
//!    that did not exist;
//! 4. only then is the next counter stored.
//!
//! # The cache
//!
//! Each section has its cache: `CODE`, `STACK` and `DATA` slots, 4 each
//! unless said otherwise, kept sorted and searched by bisection. A page
//! that is not there takes a free slot, or the slot that a small generator
//! picks. The page that leaves a writeable cache is committed first,
//! modified or not, and stays in its slot until the new page has passed
//! every check. This is upstream's policy, and the traffic is upstream's:
//! the same accesses give the same requests in the same order.
//!
//! The search is plain. What it returns is confirmed in the hardened
//! domain before it is used: the index is one of the cache, and the slot
//! there holds the page that was asked for.
//!
//! # Pages that do not exist yet
//!
//! The package provides the data up to the page of `bss`. The pages of
//! the data above, and those of the stack, exist from their first access:
//! the device then commits a page of zeros at counter 1 for each page
//! between the ones that exist and the one that is accessed, a read
//! included, and remembers how far each section goes.
//!
//! # When a commit is not acknowledged
//!
//! A commit that was sent and whose reply is refused leaves the device
//! and the host with two different ideas of the page. The cache, the tree
//! and the counters are left as they were, and the pager stops: every
//! operation is [`PagerError::Stopped`] until [`reset`](Pager::reset).
//! Going on would encrypt and authenticate other data at the same
//! counter.
//!
//! # Hardening
//!
//! * The state of the pager, the bounds of the sections, how far the
//!   data and the stack go, and the address and the counter of every
//!   cached page are [`SecU32`]s.
//! * Every decision is a [`GsBool`] made by hardened comparisons, and is
//!   taken with [`gs_if!`]: is the pager started, which section a page is
//!   of, may it be written, is the manifest coherent, is the MAC right, is
//!   the counter of a page of the code 0, does the page exist already.
//!   Whether a page is read-only is asked again of the sections where the
//!   reply is checked, and whether a page is new where it is committed:
//!   neither is a flag that a caller passes.
//! * The verifications of an exchange are recorded in a [`FlowSig`], with
//!   those of the tree, and what the exchange stores comes out of
//!   [`FlowSig::unseal`]:
//!
//!   | What is stored | Path |
//!   |---|---|
//!   | the started state | [`STEP_START`] three times: signature, manifest, keys |
//!   | a page of the code | the MAC is right; the page is of the code, at counter 0 |
//!   | a writeable page | the MAC is right; [`STEP_VERIFY`] |
//!   | the next counter of a page | the commit is allowed; [`STEP_VERIFY`], [`STEP_UPDATE`] |
//!   | the first counter of a new page | the commit is allowed; the page is new; [`STEP_INSERT`] |
//!
//!   The steps that have no name here are the pager's own (`STEP_REQUEST`,
//!   `STEP_READ_ONLY`, `STEP_COMMIT`, `STEP_NEW`, upstream's
//!   `VH_ID_STREAM_REQ`, `VH_ID_STREAM_ACCEPT`, `VH_ID_STREAM_COMMIT` and
//!   `VH_TOK_ACCEPT_PAGE`). They are recorded in a signature that the
//!   pager makes for one exchange and that no caller sees, and they are
//!   not public. [`STEP_START`] is: [`start`](Pager::start) also records
//!   it in the signature of its caller.
//!
//! * What is stored is read back: a store that did not happen is reported
//!   to the glitch handler.
//! * The static key verifies and never signs: a commit is authenticated
//!   under the dynamic key, whatever its counter.
//!
//! # No panic
//!
//! Nothing that a reply of the host or an address of the guest contains
//! leads to a panic: no slice is indexed, an index goes through `get`,
//! and what cannot happen without a fault is
//! [`PagerError::Inconsistent`].
//!
//! # Memory
//!
//! A `Pager` with 4 slots in each cache is 4888 bytes, on a device as on
//! a workstation: 12 slots of 272 bytes, the response buffer of 1349
//! bytes, and 275 bytes of keys, sections, tree and state. The response
//! buffer is a field: no exchange puts a reply on the stack, except
//! [`receive`](Pager::receive), whose reply of 1349 bytes is there for the
//! time of the call. The requests of more than a few bytes are built on
//! the stack: 298 bytes for a commit, 518 for a send.

use core::fmt;
use core::ops::Range;

use glitchshield::consts::{ENUM_3, ENUM_4, ENUM_5, ENUM_6, ENUM_7};
use glitchshield::{FlowSig, GsBool, Sealed, SecU32, ct, gs_if};

use crate::PAGE_SIZE;
use crate::bytes::copy_bytes;
use crate::cpu::{Width, instruction_size};
use crate::merkle::{MerkleTree, STEP_INSERT, STEP_UPDATE, STEP_VERIFY};
use crate::platform::{AES_BLOCK_SIZE, Platform, SHA256_SIZE};
use crate::proof::Entry;
use crate::wire::{
    self, COMMIT_REQUEST_SIZE, CommitRequest, MANIFEST_NAME_SIZE, MANIFEST_VERSION_STRING_SIZE,
    MAX_RESPONSE_SIZE, Manifest, PageResponse, SEND_REQUEST_MAX_SIZE, SectionId, SendRequest,
};

mod cache;
mod keys;
mod sections;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use cache::{Caches, FREE, Lfsr};
use keys::Keys;
use sections::{OFFSET_MASK, Sections};

/// Identifier under which [`Pager::start`] records its answer in the flow
/// signature of its caller, and each of its three verifications in its
/// own. Upstream's `VH_ID_STREAM_INIT`.
pub const STEP_START: u32 = ENUM_3;

/// Identifier under which the pager records that the MAC of a page that
/// the host served is right. Upstream's `VH_ID_STREAM_REQ`.
const STEP_REQUEST: u32 = ENUM_4;

/// Identifier under which the pager records that a page may be
/// committed: its address is in a writeable section, and its counter can
/// be incremented. Upstream's `VH_ID_STREAM_COMMIT`.
const STEP_COMMIT: u32 = ENUM_5;

/// Identifier under which the pager records that a page needs no proof:
/// its address is in the code section, and it came at counter 0. The
/// value is that of upstream's `VH_ID_STREAM_ACCEPT`.
const STEP_READ_ONLY: u32 = ENUM_6;

/// Identifier under which the pager records that a page that it creates
/// does not exist yet: it is beyond what its section holds so far. The
/// value is that of upstream's `VH_TOK_ACCEPT_PAGE`.
const STEP_NEW: u32 = ENUM_7;

/// Most bytes that one [`Pager::receive`] gives the guest: what the
/// response buffer of upstream's device holds.
pub const RECEIVE_MAX_SIZE: usize = MAX_RESPONSE_SIZE;

// The size that a receive asks for is 16 bits on the wire.
const _: () = assert!(RECEIVE_MAX_SIZE <= u16::MAX as usize);

/// State of a pager that was not started, or that was reset. The three
/// states differ from each other in 18 bits.
const IDLE: u32 = 0x6A5D_AA44;

/// State of a pager that serves its application.
const RUNNING: u32 = 0x0509_2DFD;

/// State of a pager that stopped on a commit that was not acknowledged.
const STOPPED: u32 = 0x51B3_FB36;

/// Counter of a page after its first commit.
const FIRST_COUNTER: u32 = 1;

/// The started state, for the start whose three verifications passed.
const STARTED: Sealed = FlowSig::seal(&[STEP_START, STEP_START, STEP_START], RUNNING);

/// What the address and the counter of a page of the code are stored
/// with: nothing, for the reply whose MAC is right and whose counter is 0.
const READ_ONLY_PAGE: Sealed = FlowSig::seal(&[STEP_REQUEST, STEP_READ_ONLY], 0);

/// The same for a writeable page: for the reply whose MAC is right and
/// whose entry is in the tree.
const WRITEABLE_PAGE: Sealed = FlowSig::seal(&[STEP_REQUEST, STEP_VERIFY], 0);

/// What the counter of a committed page advances by, for the commit that
/// was allowed and that the tree took as an update.
const UPDATED: Sealed = FlowSig::seal(&[STEP_COMMIT, STEP_VERIFY, STEP_UPDATE], 1);

/// The counter of a created page, for the commit that was allowed, of a
/// page that did not exist, and that the tree took as an insert.
const CREATED: Sealed = FlowSig::seal(&[STEP_COMMIT, STEP_NEW, STEP_INSERT], FIRST_COUNTER);

/// Why the pager refused an operation.
///
/// What the guest asked for and may not have, what the host answered and
/// should not have, and what the pager itself is not ready for are apart:
/// the machine decides what each means for the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PagerError {
    /// The pager is not started.
    NotStarted,
    /// [`Pager::start`] on a pager that is started, or that stopped:
    /// [`Pager::reset`] comes first.
    AlreadyStarted,
    /// The pager stopped on a commit that was not acknowledged.
    Stopped,
    /// The exchange with the host failed.
    Transport,
    /// The reply does not have the form of the reply to the request: its
    /// length is wrong, or its proof is not a count and that many nodes.
    Response,
    /// The signature of the manifest is wrong.
    Signature,
    /// The manifest is signed and is not one that this VM runs: its
    /// version, the alignment or the order of its sections, its `bss`,
    /// or a page that is in two sections.
    Manifest,
    /// The device has no seed to derive the static key from.
    NoSeed,
    /// The MAC of a page is wrong: its data, its counter or its MAC was
    /// changed, or it is the page of another address or of another launch.
    Mac,
    /// A page of the code came with a counter that is not 0.
    Counter,
    /// The tree refused a proof: a page that the host served is not at
    /// its current version, or the reply to a commit does not prove what
    /// the device holds.
    Proof,
    /// The counter of a page is at its last value: the page cannot be
    /// committed again.
    CounterExhausted,
    /// A write to the code section, or the commit of a page that is not
    /// in a writeable section.
    ReadOnly,
    /// The address is in no section.
    OutOfSection,
    /// An instruction was asked for outside the code section.
    NotExecutable,
    /// An access of the CPU that is not within one page.
    PageBoundary,
    /// An instruction was asked for at an odd address.
    Misaligned,
    /// A send of more than [`SEND_MAX_SIZE`](crate::wire::SEND_MAX_SIZE)
    /// bytes.
    TooLong,
    /// The pager found its own state incoherent. Not reached without a
    /// fault: returned where there would otherwise be a panic.
    Inconsistent,
}

impl fmt::Display for PagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotStarted => "the pager is not started",
            Self::AlreadyStarted => "the pager is started or stopped: it is to be reset first",
            Self::Stopped => "the pager stopped on a commit that was not acknowledged",
            Self::Transport => "the exchange with the host failed",
            Self::Response => "the reply does not have the form of the reply to the request",
            Self::Signature => "the signature of the manifest is wrong",
            Self::Manifest => "the manifest is not one that this VM runs",
            Self::NoSeed => "the device has no seed to derive the static key from",
            Self::Mac => "the MAC of a page is wrong",
            Self::Counter => "a page of the code came with a counter that is not 0",
            Self::Proof => "the tree refused a proof",
            Self::CounterExhausted => "the counter of a page is at its last value",
            Self::ReadOnly => "a write to a page that is not writeable",
            Self::OutOfSection => "the address is in no section",
            Self::NotExecutable => "an instruction was asked for outside the code section",
            Self::PageBoundary => "an access of the CPU that is not within one page",
            Self::Misaligned => "an instruction was asked for at an odd address",
            Self::TooLong => "a send of more bytes than one message carries",
            Self::Inconsistent => "the pager found its own state incoherent",
        })
    }
}

impl core::error::Error for PagerError {}

/// What a start accepted: which application was started, and where its
/// guest starts. [`Pager::start`] and [`Vm::start`](crate::vm::Vm::start)
/// return it.
///
/// Everything in it is read in the manifest that the host served, and is
/// returned only once the start has accepted that manifest: its signature
/// first. Of a manifest that is refused, nothing is returned. The pager
/// and the VM do not keep it: the embedder that wants to know later which
/// application runs keeps what it needs of it. It is 88 bytes, and is
/// best not kept whole on the stack of a run: see
/// [`Vm::start`](crate::vm::Vm::start).
///
/// # Which application
///
/// [`name`](Self::name), [`version`](Self::version) and
/// [`app_hash`](Self::app_hash) are what the signer wrote in the
/// manifest. The VM computes none of them: it does not hash the pages of
/// an application, it checks the MAC of each under a key that is derived
/// from this hash.
///
/// They are plain bytes. An embedder that does something for one
/// application only compares the hash in the hardened domain, records the
/// answer in the flow signature of the launch, between the start and the
/// run, and seals what it releases under the three steps:
///
/// ```
/// use glitchshield::consts::ENUM_16;
/// use glitchshield::{FlowSig, Sealed, ct, gs_if};
/// use vanadium_rs::ecall::Syscall;
/// use vanadium_rs::platform::Platform;
/// use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
///
/// /// A step of the embedder: the application is the one that this
/// /// device releases something for.
/// const STEP_APPLICATION: u32 = ENUM_16;
///
/// /// What is released when that application exits with code 0.
/// const RELEASED: Sealed =
///     FlowSig::seal(&[STEP_START, STEP_APPLICATION, STEP_EXIT], 0x5EA1_ED00);
///
/// fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8], expected: &[u8; 32]) -> Option<u32> {
///     let mut flow = FlowSig::new();
///     let start = vm.start(signature, &mut flow).ok()?;
///
///     let known = ct::eq(start.app_hash(), expected);
///     flow.grant(STEP_APPLICATION, known);
///     gs_if!((known) {} else {
///         // Another application, signed as well: not run here.
///         vm.reset();
///         return None;
///     });
///
///     let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
///     vm.reset();
///     gs_if!((verdict.exited_with(0)) {
///         Some(flow.unseal(RELEASED))
///     } else {
///         None
///     })
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// The program counter.
    pc: u32,
    /// The stack pointer.
    sp: u32,
    /// The name field of the manifest.
    name: [u8; MANIFEST_NAME_SIZE],
    /// The version field of the manifest.
    version: [u8; MANIFEST_VERSION_STRING_SIZE],
    /// The hash field of the manifest.
    app_hash: [u8; SHA256_SIZE],
}

impl Start {
    /// The program counter: the entry point of the application.
    pub const fn pc(&self) -> u32 {
        self.pc
    }

    /// The stack pointer: 4 bytes below the end of the stack, aligned down
    /// to 16 bytes, as upstream sets it.
    pub const fn sp(&self) -> u32 {
        self.sp
    }

    /// The name of the application: the field of the manifest, whole.
    /// Upstream's tools write a C string there, padded with zeros.
    pub const fn name(&self) -> &[u8; MANIFEST_NAME_SIZE] {
        &self.name
    }

    /// The version of the application: the field of the manifest, whole.
    /// Upstream's tools write a C string there, padded with zeros.
    pub const fn version(&self) -> &[u8; MANIFEST_VERSION_STRING_SIZE] {
        &self.version
    }

    /// The hash of the application, as the manifest gives it: the one
    /// that the static key of the pages is derived from.
    pub const fn app_hash(&self) -> &[u8; SHA256_SIZE] {
        &self.app_hash
    }
}

/// Where a pager is: the plain reading of its state, by
/// [`Pager::state`].
///
/// For logs, diagnostics and tests. Nothing is to be decided on it: each
/// operation of the pager decides on the state itself, in the hardened
/// domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PagerState {
    /// Not started, or reset: an access is [`PagerError::NotStarted`].
    NotStarted,
    /// Started: the pager serves its application.
    Running,
    /// Stopped on a commit that was not acknowledged: every operation is
    /// [`PagerError::Stopped`] until [`Pager::reset`].
    Stopped,
}

/// The paged memory of one guest: the keys, the page caches and the state
/// of the anti-replay tree.
///
/// `CODE`, `STACK` and `DATA` are the numbers of slots of the three
/// caches: at least one each, which is checked when the program is
/// compiled. See the [module documentation](self).
///
/// The keys are overwritten with zeros when the pager is dropped or
/// [`reset`](Self::reset), as far as that can be done without `unsafe`:
/// the stores are not volatile, a pager that was moved leaves a copy of
/// its keys where it was, and a `static` is never dropped. A pager is best
/// created where it stays, which [`new`](Self::new) being `const` allows,
/// and reset when its run is over. The value that `new` makes is not all
/// zeros: a `static` pager is in `.data`, in RAM and in flash, as a
/// `static` VM is ([the memory of a VM](crate::vm#memory)).
pub struct Pager<const CODE: usize = 4, const STACK: usize = 4, const DATA: usize = 4> {
    /// [`IDLE`], [`RUNNING`] or [`STOPPED`].
    state: SecU32,
    keys: Keys,
    sections: Sections,
    /// Address of the first page of the data that does not exist yet.
    /// Upstream's `bss_max`.
    data_top: SecU32,
    /// Address of the lowest page of the stack that exists. Upstream's
    /// `stack_min`.
    stack_bottom: SecU32,
    /// The tree, from the start on.
    tree: Option<MerkleTree>,
    caches: Caches<CODE, STACK, DATA>,
    /// Slot of the code cache that the last instruction came from. A
    /// hint: it is confirmed before it is used.
    current: u16,
    lfsr: Lfsr,
    /// Where every reply is received, except that of a receive.
    io: [u8; MAX_RESPONSE_SIZE],
}

impl<const CODE: usize, const STACK: usize, const DATA: usize> Pager<CODE, STACK, DATA> {
    /// Evaluated by [`new`](Self::new): a pager with a cache without slots
    /// does not compile.
    const SLOTS: () = assert!(
        CODE > 0 && STACK > 0 && DATA > 0,
        "each cache of a pager needs at least one slot"
    );

    /// A pager that is not started: every access is
    /// [`PagerError::NotStarted`].
    pub const fn new() -> Self {
        let () = Self::SLOTS;
        Self {
            state: SecU32::new(IDLE),
            keys: Keys::new(),
            sections: Sections::new(),
            data_top: SecU32::new(0),
            stack_bottom: SecU32::new(0),
            tree: None,
            caches: Caches::new(),
            current: 0,
            lfsr: Lfsr::new(),
            io: [0; MAX_RESPONSE_SIZE],
        }
    }

    /// Starts the application that the host has: asks for its manifest,
    /// verifies it against `signature`, derives the keys, and sets up the
    /// sections, the caches and the tree.
    ///
    /// # Errors
    ///
    /// [`AlreadyStarted`](PagerError::AlreadyStarted),
    /// [`Transport`](PagerError::Transport),
    /// [`Response`](PagerError::Response) if the reply is not the size of
    /// a manifest, [`Signature`](PagerError::Signature),
    /// [`Manifest`](PagerError::Manifest), [`NoSeed`](PagerError::NoSeed).
    /// The pager is then as it was, not started.
    ///
    /// # What `Ok` has established
    ///
    /// * [`Platform::manifest_verify`] answered `TRUE` for the bytes that
    ///   the host sent and `signature`;
    /// * the manifest is at the version that this crate reads, the end of
    ///   its stack and the starts of its code and of its data are page
    ///   addresses, its code and its stack are not empty, its data does
    ///   not end before it starts, and its `bss` is in its data. These
    ///   are upstream's checks, and the version;
    /// * the device has a seed, and none of the three keys is all zeros;
    /// * and only then the pager counts as started.
    ///
    /// The [`Start`] that is returned says which application that
    /// manifest names, and where its guest starts.
    ///
    /// # Flow
    ///
    /// The answer is recorded in `flow` under [`STEP_START`]: after a
    /// refusal the signature is one that nothing expects.
    pub fn start<P: Platform>(
        &mut self,
        platform: &mut P,
        signature: &[u8],
        flow: &mut FlowSig,
    ) -> Result<Start, PagerError> {
        let result = self.begin(platform, signature);
        let started = match result {
            Ok(_) => self.state.eq(RUNNING),
            Err(_) => GsBool::FALSE,
        };
        flow.grant(STEP_START, started);
        result
    }

    /// The body of [`start`](Self::start): everything but the record of
    /// the answer.
    fn begin<P: Platform>(
        &mut self,
        platform: &mut P,
        signature: &[u8],
    ) -> Result<Start, PagerError> {
        gs_if!((self.state.eq(IDLE)) {} else {
            return Err(PagerError::AlreadyStarted);
        });

        let len = platform
            .exchange(&wire::manifest_request(), &mut self.io)
            .map_err(|_| PagerError::Transport)?;
        let bytes = self.io.get(..len).ok_or(PagerError::Response)?;
        // The fields are read before the signature is verified, and none
        // is used before.
        let manifest = Manifest::parse(bytes).map_err(|_| PagerError::Response)?;

        let mut flow = FlowSig::new();

        // 1. The manifest is the one that was signed.
        let signed = platform.manifest_verify(bytes, signature);
        flow.grant(STEP_START, signed);
        gs_if!((signed) {} else {
            return Err(PagerError::Signature);
        });

        // 2. It describes an application that this VM runs.
        let coherent = sections::coherent(&manifest);
        flow.grant(STEP_START, coherent);
        gs_if!((coherent) {} else {
            return Err(PagerError::Manifest);
        });

        // 3. The keys. Nothing of the pager was written so far.
        if self.keys.derive(platform, &manifest.app_hash).is_err() {
            return Err(PagerError::NoSeed);
        }
        let keyed = self.keys.present();
        flow.grant(STEP_START, keyed);
        gs_if!((keyed) {} else {
            self.keys.wipe();
            return Err(PagerError::NoSeed);
        });

        // 4. The memory of the application, as the manifest describes it.
        self.sections.set(&manifest);
        self.data_top.set(manifest.bss & !OFFSET_MASK);
        self.stack_bottom.set(manifest.stack.end);
        self.tree = Some(MerkleTree::new(
            &manifest.tree_root,
            manifest.tree_size,
            manifest.last_entry,
        ));
        self.caches.clear();
        self.current = 0;
        self.lfsr = Lfsr::new();

        // 5. Started, last: the state comes out of the three
        //    verifications.
        self.state.set(flow.unseal(STARTED));
        self.state.eq(RUNNING).assert_true();

        // Which application, and where it starts: from the manifest that
        // the three verifications were about, and only here, after them.
        Ok(Start {
            pc: manifest.pc,
            sp: manifest.stack.end.wrapping_sub(4) & 0xffff_fff0,
            name: manifest.name,
            version: manifest.version,
            app_hash: manifest.app_hash,
        })
    }

    /// Ends the run: the keys are overwritten with zeros, the cached pages
    /// are erased, and the pager is not started any more. Nothing is
    /// committed: what the caches held is lost.
    pub fn reset(&mut self) {
        self.keys.wipe();
        self.caches.clear();
        self.sections.clear();
        self.tree = None;
        self.data_top.set(0);
        self.stack_bottom.set(0);
        self.current = 0;
        self.lfsr = Lfsr::new();
        self.state.set(IDLE);
        self.state.eq(IDLE).assert_true();
    }

    /// Where the pager is: not started, serving its application, or
    /// stopped.
    ///
    /// A plain reading of the protected state, for logs, diagnostics and
    /// tests. An operation does not need it: it checks the state itself,
    /// and answers [`PagerError::NotStarted`] or [`PagerError::Stopped`].
    /// A state that is none of the three reads as stopped, as it does for
    /// the operations.
    pub fn state(&self) -> PagerState {
        match self.running() {
            Ok(()) => PagerState::Running,
            Err(PagerError::NotStarted) => PagerState::NotStarted,
            Err(_) => PagerState::Stopped,
        }
    }

    /// The trusted state of the anti-replay tree as the device holds it
    /// now, from the start on. `None` for a pager that is not started.
    ///
    /// For diagnostics and tests, which compare it with the tree of a
    /// host. Borrowed for reading: the tree only changes through the
    /// commits of the pager.
    pub fn tree(&self) -> Option<&MerkleTree> {
        self.tree.as_ref()
    }

    /// The instruction at `pc`, for [`Cpu::execute`](crate::cpu::Cpu::execute):
    /// 32 bits, of which a 16-bit instruction is the low half.
    ///
    /// An instruction is read in the code section only. At an address
    /// that is a multiple of 4, the four bytes are in one page. Otherwise
    /// the two halves are read one after the other, and the second one
    /// can be the start of the next page: a 32-bit instruction can
    /// straddle two pages.
    ///
    /// When the instruction starts in the last two bytes of a page, the
    /// next page is asked for if it is code, as upstream does, whatever
    /// the length of the instruction. If it is not code, a 16-bit
    /// instruction is complete, and is returned with a high half of
    /// zeros.
    ///
    /// # Errors
    ///
    /// [`Misaligned`](PagerError::Misaligned) for an odd `pc`,
    /// [`NotExecutable`](PagerError::NotExecutable), and what the request
    /// of a page can give.
    pub fn fetch<P: Platform>(&mut self, platform: &mut P, pc: u32) -> Result<u32, PagerError> {
        self.running()?;
        if pc & 1 != 0 {
            return Err(PagerError::Misaligned);
        }
        if pc & 2 == 0 {
            let word = self.code_bytes::<4, P>(platform, pc)?;
            return Ok(u32::from_le_bytes(word));
        }

        let low = u16::from_le_bytes(self.code_bytes::<2, P>(platform, pc)?);
        let next = pc.wrapping_add(2);
        let (next_page, _) = split(next);
        if next_page != split(pc).0 {
            gs_if!((self.sections.is_code(next_page)) {} else {
                // Nothing follows: the instruction is whole if it is
                // short.
                if instruction_size(low) == 2 {
                    return Ok(u32::from(low));
                }
                return Err(PagerError::NotExecutable);
            });
        }
        let high = u16::from_le_bytes(self.code_bytes::<2, P>(platform, next)?);
        Ok(u32::from(high) << 16 | u32::from(low))
    }

    /// Reads `width` bytes of guest memory at `addr`, little-endian, zero
    /// extended: [`Bus::load`](crate::cpu::Bus::load).
    ///
    /// # Errors
    ///
    /// [`PageBoundary`](PagerError::PageBoundary) if the bytes are not in
    /// one page, as upstream; [`OutOfSection`](PagerError::OutOfSection);
    /// and what the request of a page can give.
    pub fn load<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        width: Width,
    ) -> Result<u32, PagerError> {
        self.running()?;
        let (page, offset) = split(addr);
        let end = within_page(offset, width)?;
        let section = self.sections.readable(page)?;
        let index = self.page(platform, section, page)?;
        let slot = self.caches.of(section).get(index);
        let bytes = slot
            .and_then(|slot| slot.data.get(offset..end))
            .ok_or(PagerError::Inconsistent)?;
        let mut word = [0; 4];
        copy_bytes(&mut word, bytes);
        Ok(u32::from_le_bytes(word))
    }

    /// Writes the low `width` bytes of `value` to guest memory at `addr`,
    /// little-endian: [`Bus::store`](crate::cpu::Bus::store).
    ///
    /// The page is changed in the cache. The host has it when the page
    /// leaves the cache.
    ///
    /// # Errors
    ///
    /// [`PageBoundary`](PagerError::PageBoundary) if the bytes are not in
    /// one page, as upstream; [`ReadOnly`](PagerError::ReadOnly) in the
    /// code; [`OutOfSection`](PagerError::OutOfSection); and what the
    /// request of a page can give.
    pub fn store<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        width: Width,
        value: u32,
    ) -> Result<(), PagerError> {
        self.running()?;
        let (page, offset) = split(addr);
        let end = within_page(offset, width)?;
        let section = self.sections.writeable(page)?;
        let index = self.page(platform, section, page)?;
        let slot = self.caches.of_mut(section).get_mut(index);
        let bytes = slot
            .and_then(|slot| slot.data.get_mut(offset..end))
            .ok_or(PagerError::Inconsistent)?;
        copy_bytes(bytes, &value.to_le_bytes());
        Ok(())
    }

    /// Copies guest memory from `addr` to `buf`, page after page: for the
    /// system calls. The addresses wrap at 4 GiB.
    ///
    /// # Errors
    ///
    /// [`OutOfSection`](PagerError::OutOfSection) and what the request of
    /// a page can give, for the first page that is refused: the bytes
    /// before it are in `buf`, and the rest of `buf` is as it was.
    ///
    /// How many bytes were copied is not returned: see
    /// [`write`](Self::write).
    pub fn read<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        buf: &mut [u8],
    ) -> Result<(), PagerError> {
        self.running()?;
        let (mut addr, mut done) = (addr, 0);
        while done < buf.len() {
            let (page, offset) = split(addr);
            let count = up_to_page_end(buf.len().saturating_sub(done), offset);
            let section = self.sections.readable(page)?;
            let index = self.page(platform, section, page)?;
            let slot = self.caches.of(section).get(index);
            let from = slot.and_then(|slot| slot.data.get(span(offset, count)));
            let to = buf.get_mut(span(done, count));
            copy(to, from)?;
            addr = addr.wrapping_add(count as u32);
            done = done.saturating_add(count);
        }
        Ok(())
    }

    /// Copies `bytes` to guest memory at `addr`, page after page: for the
    /// system calls. The addresses wrap at 4 GiB.
    ///
    /// # Errors
    ///
    /// [`ReadOnly`](PagerError::ReadOnly),
    /// [`OutOfSection`](PagerError::OutOfSection) and what the request of
    /// a page can give, for the first page that is refused: the bytes
    /// before it are written, and nothing of that page or after it.
    ///
    /// # A copy that fails halfway
    ///
    /// How many bytes were copied is not returned, by
    /// [`read`](Self::read), by `write` or by [`receive`](Self::receive):
    /// an `Err` says that the copy is not whole, and which refusal ended
    /// it. Nothing in the crate would read the count: the machine stops
    /// the guest on such a refusal, or, for a receive into memory that
    /// the guest may not write, tells it that it received nothing, as
    /// upstream does. A caller that needs to know how far a copy went
    /// makes it page by page: a call that stays within one page is whole
    /// or copies nothing.
    pub fn write<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        bytes: &[u8],
    ) -> Result<(), PagerError> {
        self.running()?;
        let (mut addr, mut done) = (addr, 0);
        while done < bytes.len() {
            let (page, offset) = split(addr);
            let count = up_to_page_end(bytes.len().saturating_sub(done), offset);
            let section = self.sections.writeable(page)?;
            let index = self.page(platform, section, page)?;
            let slot = self.caches.of_mut(section).get_mut(index);
            let to = slot.and_then(|slot| slot.data.get_mut(span(offset, count)));
            let from = bytes.get(span(done, count));
            copy(to, from)?;
            addr = addr.wrapping_add(count as u32);
            done = done.saturating_add(count);
        }
        Ok(())
    }

    /// Sends `size` bytes of guest memory at `addr` to the host, in one
    /// message: the send system call.
    ///
    /// The message is built on the stack while the pages are read: a page
    /// that has to be requested on the way does not disturb it.
    ///
    /// # Errors
    ///
    /// [`TooLong`](PagerError::TooLong) for more than
    /// [`SEND_MAX_SIZE`](crate::wire::SEND_MAX_SIZE) bytes: nothing is
    /// sent. What [`read`](Self::read) gives.
    /// [`Transport`](PagerError::Transport), and
    /// [`Response`](PagerError::Response) if the host answers with
    /// anything.
    pub fn send<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        size: u32,
    ) -> Result<(), PagerError> {
        self.running()?;
        let size = usize::try_from(size).map_err(|_| PagerError::TooLong)?;
        let mut buf = [0; SEND_REQUEST_MAX_SIZE];
        let mut request = SendRequest::new(&mut buf, size).map_err(|_| PagerError::TooLong)?;
        let mut addr = addr;
        while request.remaining() > 0 {
            let (page, offset) = split(addr);
            let count = up_to_page_end(request.remaining(), offset);
            let section = self.sections.readable(page)?;
            let index = self.page(platform, section, page)?;
            let slot = self.caches.of(section).get(index);
            let bytes = slot
                .and_then(|slot| slot.data.get(span(offset, count)))
                .ok_or(PagerError::Inconsistent)?;
            request.push(bytes).map_err(|_| PagerError::Inconsistent)?;
            addr = addr.wrapping_add(count as u32);
        }
        let request = request.finish().map_err(|_| PagerError::Inconsistent)?;
        self.notify(platform, request)
    }

    /// Receives at most `size` bytes from the host into guest memory at
    /// `addr`, and returns how many came: the receive system call.
    ///
    /// One request, for `size` bytes or [`RECEIVE_MAX_SIZE`] if that is
    /// less. The reply is received in a buffer of its own, on the stack,
    /// and copied from there: the pages of the destination are requested
    /// and committed during the copy, and those exchanges use the response
    /// buffer of the pager.
    ///
    /// # Errors
    ///
    /// [`Transport`](PagerError::Transport);
    /// [`Response`](PagerError::Response) for more bytes than were asked
    /// for: none is copied. What [`write`](Self::write) gives: the bytes
    /// before the page that is refused are written, and the others are
    /// lost: the host has given them, and the next receive is another
    /// request. How many were written is not returned: see
    /// [`write`](Self::write).
    pub fn receive<P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
        size: u32,
    ) -> Result<u32, PagerError> {
        self.running()?;
        let max = u16::try_from(size)
            .unwrap_or(u16::MAX)
            .min(RECEIVE_MAX_SIZE as u16);
        let mut reply = [0; RECEIVE_MAX_SIZE];
        let len = platform
            .exchange(&wire::recv_request(max), &mut reply)
            .map_err(|_| PagerError::Transport)?;
        let bytes = reply.get(..len).ok_or(PagerError::Response)?;
        let bytes = wire::parse_recv_response(bytes, max).map_err(|_| PagerError::Response)?;
        self.write(platform, addr, bytes)?;
        // At most `max`, which is at most 1349.
        Ok(bytes.len() as u32)
    }

    /// Tells the host that the guest exited with `code`.
    ///
    /// The pager need not be started, and is not changed.
    ///
    /// # Errors
    ///
    /// [`Transport`](PagerError::Transport), and
    /// [`Response`](PagerError::Response) if the host answers with
    /// anything.
    pub fn report_exit<P: Platform>(
        &mut self,
        platform: &mut P,
        code: u32,
    ) -> Result<(), PagerError> {
        self.notify(platform, &wire::exit_request(code))
    }

    /// Tells the host that the run stopped on a fatal error.
    ///
    /// The pager need not be started, and is not changed.
    ///
    /// # Errors
    ///
    /// [`Transport`](PagerError::Transport), and
    /// [`Response`](PagerError::Response) if the host answers with
    /// anything.
    pub fn report_fatal<P: Platform>(&mut self, platform: &mut P) -> Result<(), PagerError> {
        self.notify(platform, &wire::fatal_request())
    }

    /// Sends a request whose reply carries nothing.
    fn notify<P: Platform>(&mut self, platform: &mut P, request: &[u8]) -> Result<(), PagerError> {
        let len = platform
            .exchange(request, &mut self.io)
            .map_err(|_| PagerError::Transport)?;
        let reply = self.io.get(..len).ok_or(PagerError::Response)?;
        wire::parse_empty_response(reply).map_err(|_| PagerError::Response)
    }

    /// Is the pager started, and not stopped?
    fn running(&self) -> Result<(), PagerError> {
        gs_if!((self.state.eq(RUNNING)) {
            Ok(())
        } else {
            gs_if!((self.state.eq(IDLE)) {
                Err(PagerError::NotStarted)
            } else {
                Err(PagerError::Stopped)
            })
        })
    }

    /// Stops the pager: a commit was sent and was not acknowledged.
    fn stop(&mut self) {
        self.state.set(STOPPED);
    }

    /// `N` bytes of the code at `addr`, which are in one page.
    fn code_bytes<const N: usize, P: Platform>(
        &mut self,
        platform: &mut P,
        addr: u32,
    ) -> Result<[u8; N], PagerError> {
        let (page, offset) = split(addr);
        let index = self.code_page(platform, page)?;
        let slot = self.caches.of(SectionId::Code).get(index);
        slot.and_then(|slot| slot.data.get(offset..))
            .and_then(|bytes| bytes.first_chunk())
            .copied()
            .ok_or(PagerError::PageBoundary)
    }

    /// Index of the slot of the code cache that holds the page at `page`,
    /// which is requested if it is not there.
    ///
    /// The slot of the last instruction is tried first: most instructions
    /// follow one of the same page.
    ///
    /// # What `Ok` has established
    ///
    /// The index is one of the code cache and the slot there holds the
    /// page, both in the hardened domain. A slot of the code cache is only
    /// filled with a page of the code section.
    fn code_page<P: Platform>(&mut self, platform: &mut P, page: u32) -> Result<usize, PagerError> {
        let current = usize::from(self.current);
        gs_if!((cache::holds(self.caches.of(SectionId::Code), current, page)) {
            return Ok(current);
        });
        gs_if!((self.sections.is_code(page)) {} else {
            return Err(PagerError::NotExecutable);
        });
        let index = self.page(platform, SectionId::Code, page)?;
        self.current = u16::try_from(index).unwrap_or(u16::MAX);
        Ok(index)
    }

    /// Index of the slot of the cache of `section` that holds the page at
    /// `page`, which is requested or created if it is not there.
    ///
    /// `section` is the section of the page, as [`Sections`] gave it.
    ///
    /// # What `Ok` has established
    ///
    /// Whatever found the index, a search or the arrival of the page, the
    /// index is one of the cache and the slot there holds the page, both
    /// in the hardened domain.
    fn page<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        page: u32,
    ) -> Result<usize, PagerError> {
        let index = match cache::find(self.caches.of(section), page) {
            Some(index) => index,
            None => self.page_in(platform, section, page)?,
        };
        gs_if!((cache::holds(self.caches.of(section), index, page)) {
            Ok(index)
        } else {
            Err(PagerError::Inconsistent)
        })
    }

    /// Brings the page at `page` into the cache of `section`, and returns
    /// the index of its slot.
    ///
    /// The page that leaves a writeable cache is committed first, and is
    /// still in its slot if anything is refused after that. The new page
    /// is then created, if its section does not go that far yet, or
    /// requested.
    fn page_in<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        page: u32,
    ) -> Result<usize, PagerError> {
        let index = cache::victim(self.caches.of(section), &mut self.lfsr)
            .ok_or(PagerError::Inconsistent)?;
        match section {
            SectionId::Code => self.request(platform, section, index, page)?,
            SectionId::Data => {
                self.evict(platform, section, index)?;
                gs_if!((self.data_top.le(page)) {
                    let counter = self.grow_data(platform, page)?;
                    self.place_zeros(section, index, page, counter)?;
                } else {
                    self.request(platform, section, index, page)?;
                });
            }
            SectionId::Stack => {
                self.evict(platform, section, index)?;
                gs_if!((self.stack_bottom.gt(page)) {
                    let counter = self.grow_stack(platform, page)?;
                    self.place_zeros(section, index, page, counter)?;
                } else {
                    self.request(platform, section, index, page)?;
                });
            }
        }
        Ok(cache::settle(self.caches.of_mut(section), index))
    }

    /// Commits the page of the slot `index` of a writeable cache, if the
    /// slot holds one.
    fn evict<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        index: usize,
    ) -> Result<(), PagerError> {
        let slot = self.caches.of(section).get(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        gs_if!((slot.addr.eq(FREE)) {
            Ok(())
        } else {
            self.commit(platform, section, index)
        })
    }

    /// Requests the page at `page` from the host, and puts it in the slot
    /// `index` of the cache of `section` once every check has passed.
    ///
    /// See the [module documentation](self) for the order of the checks.
    /// Whether the page is read-only is not taken from `section`: it is
    /// asked of the sections again.
    fn request<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        index: usize,
        page: u32,
    ) -> Result<(), PagerError> {
        let len = platform
            .exchange(&wire::page_request(page), &mut self.io)
            .map_err(|_| PagerError::Transport)?;
        let reply = self.io.get(..len).ok_or(PagerError::Response)?;

        let mut flow = FlowSig::new();
        let read_only = self.sections.is_code(page);
        let (response, accepted) = gs_if!((read_only) {
            if section != SectionId::Code {
                return Err(PagerError::Inconsistent);
            }
            // 1. A page, and nothing else.
            let response =
                PageResponse::parse_read_only(reply).map_err(|_| PagerError::Response)?;

            // 2. The page is the one that was provided or committed for
            //    this address, at the counter that the reply gives.
            let authentic = authenticate(platform, &self.keys, &response, page);
            flow.grant(STEP_REQUEST, authentic);
            gs_if!((authentic) {} else {
                return Err(PagerError::Mac);
            });

            // 3. A page of the code is never committed: it has no entry
            //    in the tree, and only its first version exists.
            let provided = SecU32::from(response.counter).eq(0);
            flow.grant(STEP_READ_ONLY, read_only & provided);
            gs_if!((provided) {} else {
                return Err(PagerError::Counter);
            });
            (response, READ_ONLY_PAGE)
        } else {
            if section == SectionId::Code {
                return Err(PagerError::Inconsistent);
            }
            // 1. A page, and a proof.
            let (response, proof) =
                PageResponse::parse_writeable(reply).map_err(|_| PagerError::Response)?;

            // 2. As above.
            let authentic = authenticate(platform, &self.keys, &response, page);
            flow.grant(STEP_REQUEST, authentic);
            gs_if!((authentic) {} else {
                return Err(PagerError::Mac);
            });

            // 3. This version is the current one: an older one has a
            //    right MAC too.
            let tree = self.tree.as_ref().ok_or(PagerError::NotStarted)?;
            let current = tree.verify_proof(platform, response.entry(page), proof, &mut flow);
            gs_if!((current) {} else {
                return Err(PagerError::Proof);
            });
            (response, WRITEABLE_PAGE)
        });

        // 4. The page is accepted: nothing of the reply was in a slot
        //    until here. The slot holds no page while it is written, and
        //    its address is stored last.
        let mask = flow.unseal(accepted);
        let slot = self.caches.of_mut(section).get_mut(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        slot.addr.set(FREE);
        slot.data = *response.data;
        gs_if!((SecU32::from(response.counter).eq(0)) {} else {
            let iv = page_iv(response.entry(page));
            platform.aes256_cbc_decrypt(self.keys.aes(), &iv, &mut slot.data);
        });
        slot.counter.set(response.counter ^ mask);
        slot.addr.set(page ^ mask);
        (slot.addr.eq(page) & slot.counter.eq(response.counter)).assert_true();
        Ok(())
    }

    /// Commits the page of the slot `index` of the cache of `section` at
    /// its next counter.
    ///
    /// See the [module documentation](self) for the order of the checks.
    /// A refusal before anything is sent leaves the pager as it was; a
    /// refusal after that stops it.
    fn commit<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        index: usize,
    ) -> Result<(), PagerError> {
        let slot = self.caches.of(section).get(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        let old = Entry::new(slot.addr.get(), slot.counter.get());

        // 1. A page of the code is never encrypted nor authenticated as
        //    a page of the VM...
        let writeable = self.sections.is_writeable(old.addr);
        gs_if!((writeable) {} else {
            return Err(PagerError::ReadOnly);
        });
        // ...and a counter is never used twice: the one that follows the
        // last one is 0.
        let mut next = slot.counter.clone();
        next.inc();
        let advanced = next.gt(&slot.counter);
        gs_if!((advanced) {} else {
            return Err(PagerError::CounterExhausted);
        });
        let new = Entry::new(old.addr, next.get());

        let mut flow = FlowSig::new();
        flow.grant(STEP_COMMIT, writeable & advanced);

        let committed = self.commit_update(platform, section, index, old, new, flow);
        if committed.is_err() {
            self.stop();
        }
        committed
    }

    /// Steps 2 to 4 of the commit of a cached page: sends the page as
    /// `new`, has the tree replace `old`, and stores the counter.
    fn commit_update<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        index: usize,
        old: Entry,
        new: Entry,
        mut flow: FlowSig,
    ) -> Result<(), PagerError> {
        let slot = self.caches.of(section).get(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        let len = send_commit(platform, &self.keys, &mut self.io, new, Some(&slot.data))?;
        let reply = self.io.get(..len).ok_or(PagerError::Response)?;
        let proof = wire::parse_commit_response(reply).map_err(|_| PagerError::Response)?;

        let tree = self.tree.as_mut().ok_or(PagerError::NotStarted)?;
        let updated = tree.update(platform, old, new, proof, &mut flow);
        gs_if!((updated) {} else {
            return Err(PagerError::Proof);
        });

        let slot = self.caches.of_mut(section).get_mut(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        slot.counter += flow.unseal(UPDATED);
        slot.counter.eq(new.counter).assert_true();
        Ok(())
    }

    /// Creates the page at `page`: commits a page of zeros at its first
    /// counter, and returns that counter.
    ///
    /// Any refusal stops the pager.
    fn create<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        page: u32,
    ) -> Result<u32, PagerError> {
        let created = self.create_insert(platform, section, page);
        if created.is_err() {
            self.stop();
        }
        created
    }

    /// The body of [`create`](Self::create).
    fn create_insert<P: Platform>(
        &mut self,
        platform: &mut P,
        section: SectionId,
        page: u32,
    ) -> Result<u32, PagerError> {
        // 1. The page is of the writeable section that the caller says,
        //    and does not exist: it is the next one of the data, or below
        //    the stack. A page that is inserted twice has two entries, of
        //    which one stays behind at each commit.
        let writeable = self.sections.is_writeable(page) & self.sections.is_of(section, page);
        let new = match section {
            SectionId::Data => self.data_top.eq(page),
            SectionId::Stack => self.stack_bottom.gt(page),
            SectionId::Code => GsBool::FALSE,
        };
        let mut flow = FlowSig::new();
        flow.grant(STEP_COMMIT, writeable);
        flow.grant(STEP_NEW, new);
        gs_if!((writeable & new) {} else {
            return Err(PagerError::Inconsistent);
        });

        // 2. Zeros, encrypted and authenticated as any page of the VM.
        let entry = Entry::new(page, FIRST_COUNTER);
        let len = send_commit(platform, &self.keys, &mut self.io, entry, None)?;
        let reply = self.io.get(..len).ok_or(PagerError::Response)?;
        let proof = wire::parse_commit_response(reply).map_err(|_| PagerError::Response)?;

        // 3. The tree has one more entry.
        let tree = self.tree.as_mut().ok_or(PagerError::NotStarted)?;
        let inserted = tree.insert(platform, entry, proof, &mut flow);
        gs_if!((inserted) {} else {
            return Err(PagerError::Proof);
        });

        // 4. The page exists.
        let counter = flow.unseal(CREATED);
        if section == SectionId::Data {
            // Above the last page of the address space there is none.
            let top = page.saturating_add(PAGE_SIZE as u32);
            self.data_top.set(top);
            self.data_top.eq(top).assert_true();
        }
        Ok(counter)
    }

    /// Creates the pages of the data from the first one that does not
    /// exist to the one at `page`, in ascending order, and returns their
    /// counter.
    ///
    /// The data goes one page further after each: a page is created once.
    fn grow_data<P: Platform>(&mut self, platform: &mut P, page: u32) -> Result<u32, PagerError> {
        let mut counter = None;
        loop {
            gs_if!((self.data_top.le(page)) {} else {
                break;
            });
            let next = self.data_top.get();
            counter = Some(self.create(platform, SectionId::Data, next)?);
        }
        counter.ok_or(PagerError::Inconsistent)
    }

    /// Creates the pages of the stack from the one at `page` to the lowest
    /// one that exists, in ascending order as upstream, and returns their
    /// counter.
    ///
    /// The stack goes down to `page` once all of them are created. If one
    /// is refused, the pager is stopped: the pages that were created are
    /// not created again.
    fn grow_stack<P: Platform>(&mut self, platform: &mut P, page: u32) -> Result<u32, PagerError> {
        let mut counter = None;
        let mut cursor = SecU32::from(page);
        loop {
            gs_if!((cursor.lt(&self.stack_bottom)) {} else {
                break;
            });
            let next = cursor.get();
            counter = Some(self.create(platform, SectionId::Stack, next)?);
            cursor += PAGE_SIZE as u32;
            cursor.gt(next).assert_true();
        }
        self.stack_bottom.set(page);
        self.stack_bottom.eq(page).assert_true();
        counter.ok_or(PagerError::Inconsistent)
    }

    /// Puts the page at `page`, which was just created at `counter`, in
    /// the slot `index` of the cache of `section`: zeros.
    fn place_zeros(
        &mut self,
        section: SectionId,
        index: usize,
        page: u32,
        counter: u32,
    ) -> Result<(), PagerError> {
        let slot = self.caches.of_mut(section).get_mut(index);
        let slot = slot.ok_or(PagerError::Inconsistent)?;
        slot.addr.set(FREE);
        slot.data = [0; PAGE_SIZE];
        slot.counter.set(counter);
        slot.addr.set(page);
        (slot.addr.eq(page) & slot.counter.eq(counter)).assert_true();
        Ok(())
    }
}

impl<const CODE: usize, const STACK: usize, const DATA: usize> Default
    for Pager<CODE, STACK, DATA>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Shows nothing of the pager: it holds keys and guest memory.
impl<const CODE: usize, const STACK: usize, const DATA: usize> fmt::Debug
    for Pager<CODE, STACK, DATA>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pager").finish_non_exhaustive()
    }
}

/// The address of the page of `addr`, and the offset of `addr` in it.
const fn split(addr: u32) -> (u32, usize) {
    (addr & !OFFSET_MASK, (addr & OFFSET_MASK) as usize)
}

/// Where an access of `width` bytes at `offset` of a page ends, if that is
/// in the page.
fn within_page(offset: usize, width: Width) -> Result<usize, PagerError> {
    let end = offset.saturating_add(width.bytes() as usize);
    if end > PAGE_SIZE {
        return Err(PagerError::PageBoundary);
    }
    Ok(end)
}

/// How many of the `left` bytes of a copy are moved next, when the next
/// one is at `offset` of its page: all of them, or those that the page
/// still has if that is less.
///
/// `offset` is below [`PAGE_SIZE`]. The subtraction does not go below
/// zero, and it is not written as one that could.
const fn up_to_page_end(left: usize, offset: usize) -> usize {
    let in_page = PAGE_SIZE.saturating_sub(offset);
    if left < in_page { left } else { in_page }
}

/// The `count` bytes from `start` on, as a range of a page or of a buffer.
///
/// An end that does not fit in a `usize` is one that no slice has: `get`
/// refuses the range, and the caller answers with an error.
const fn span(start: usize, count: usize) -> Range<usize> {
    start..start.saturating_add(count)
}

/// Copies `from` to `to`, which are a part of a page and a part of a
/// buffer of the same length.
fn copy(to: Option<&mut [u8]>, from: Option<&[u8]>) -> Result<(), PagerError> {
    match (to, from) {
        (Some(to), Some(from)) if to.len() == from.len() => {
            copy_bytes(to, from);
            Ok(())
        }
        _ => Err(PagerError::Inconsistent),
    }
}

/// The IV of the page `entry.addr` at the version `entry.counter`:
/// `address ‖ counter ‖ 0…`, which no other page and no other version of
/// the page has.
fn page_iv(entry: Entry) -> [u8; AES_BLOCK_SIZE] {
    let mut iv = [0; AES_BLOCK_SIZE];
    copy_bytes(&mut iv, &entry.to_bytes());
    iv
}

/// Is the MAC of `response` that of its data, for the page at `page` and
/// at the counter that it gives?
///
/// # What `TRUE` has established
///
/// The device, in this launch, or whoever made the package, computed this
/// MAC for these 256 bytes, this address and this counter: under the
/// static key if the counter is 0, under the dynamic key otherwise. The
/// reply is not the page of another address, and its counter is the one
/// its data was authenticated with. That the version is the current one
/// is not established.
fn authenticate<P: Platform>(
    platform: &mut P,
    keys: &Keys,
    response: &PageResponse<'_>,
    page: u32,
) -> GsBool {
    let entry = response.entry(page).to_bytes();
    let key = keys.verification(response.counter);
    let mac = platform.hmac_sha256(key, &[response.data, &entry]);
    ct::eq(&mac, response.mac)
}

/// Builds the commit of `entry`, whose content is `data` or zeros, sends
/// it, and returns the length of the reply, which is in `io`.
///
/// The page is copied into the request and encrypted there: its clear
/// bytes are nowhere else outside the cache.
fn send_commit<P: Platform>(
    platform: &mut P,
    keys: &Keys,
    io: &mut [u8; MAX_RESPONSE_SIZE],
    entry: Entry,
    data: Option<&[u8; PAGE_SIZE]>,
) -> Result<usize, PagerError> {
    let mut buf = [0; COMMIT_REQUEST_SIZE];
    let mut request = CommitRequest::new(&mut buf, entry).map_err(|_| PagerError::Inconsistent)?;
    if let Some(data) = data {
        *request.data_mut() = *data;
    }
    platform.aes256_cbc_encrypt(keys.aes(), &page_iv(entry), request.data_mut());
    let mac = platform.hmac_sha256(keys.commit(), &request.mac_input());
    *request.mac_mut() = mac;
    platform
        .exchange(&buf, io)
        .map_err(|_| PagerError::Transport)
}
