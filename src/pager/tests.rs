// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the pager: against an honest host and a plain model of guest
//! memory, then against a host that lies.

use std::boxed::Box;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

use glitchshield::{FlowSig, GsBool};

use super::cache::{FREE, Lfsr};
use super::{IDLE, Pager, PagerError, PagerState, RUNNING, STEP_START, STOPPED, Start};
use crate::PAGE_SIZE;
use crate::cpu::{Width, instruction_size};
use crate::platform::TransportError;
use crate::proof::Entry;
use crate::testutil::{TestPlatform, panic_on_glitch, sign_manifest};
use crate::wire::{Request, Section, SectionId};

mod arbitrary;
mod guest_io;
mod host;
mod refusals;
mod session;
mod start;
mod upstream;

use host::{Host, Layout, Reply, Tamper};

/// SplitMix64: small, seeded, and good enough to pick addresses.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn word(&mut self) -> u32 {
        self.next() as u32
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn pick<T: Copy>(&mut self, among: &[T]) -> T {
        among[self.below(among.len())]
    }
}

/// Guest memory as the guest sees it: the pages that were ever written or
/// provided, by address. A page that is not there is zeros, if it is in a
/// writeable section.
///
/// It knows nothing of caches, counters or the host.
struct Model {
    layout: Layout,
    pages: BTreeMap<u32, [u8; PAGE_SIZE]>,
}

impl Model {
    /// The memory of the application of `host`, before it runs.
    fn new(layout: Layout, host: &Host) -> Self {
        let pages = host.pages.iter().map(|(addr, page)| (*addr, page.data));
        Self {
            layout,
            pages: pages.collect(),
        }
    }

    /// The section of `addr`: that of the first byte of its page, the
    /// code first, then the data.
    fn section(&self, addr: u32) -> Option<SectionId> {
        let page = addr & !0xff;
        let holds = |section: Section| section.start <= page && page < section.end;
        if holds(self.layout.code) {
            Some(SectionId::Code)
        } else if holds(self.layout.data) {
            Some(SectionId::Data)
        } else if holds(self.layout.stack) {
            Some(SectionId::Stack)
        } else {
            None
        }
    }

    fn get(&self, addr: u32) -> Result<u8, PagerError> {
        self.section(addr).ok_or(PagerError::OutOfSection)?;
        let page = self.pages.get(&(addr & !0xff));
        Ok(page.map_or(0, |page| page[(addr & 0xff) as usize]))
    }

    fn set(&mut self, addr: u32, value: u8) -> Result<(), PagerError> {
        match self.section(addr) {
            None => Err(PagerError::OutOfSection),
            Some(SectionId::Code) => Err(PagerError::ReadOnly),
            Some(_) => {
                let page = self.pages.entry(addr & !0xff).or_insert([0; PAGE_SIZE]);
                page[(addr & 0xff) as usize] = value;
                Ok(())
            }
        }
    }

    /// The page at `page`, which is zeros if it was never written.
    fn page(&self, page: u32) -> [u8; PAGE_SIZE] {
        self.pages.get(&page).copied().unwrap_or([0; PAGE_SIZE])
    }

    fn in_one_page(addr: u32, width: Width) -> Result<(), PagerError> {
        if (addr & 0xff) + width.bytes() > PAGE_SIZE as u32 {
            return Err(PagerError::PageBoundary);
        }
        Ok(())
    }

    fn load(&self, addr: u32, width: Width) -> Result<u32, PagerError> {
        Self::in_one_page(addr, width)?;
        let mut value = 0;
        for index in 0..width.bytes() {
            value |= u32::from(self.get(addr + index)?) << (8 * index);
        }
        Ok(value)
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), PagerError> {
        Self::in_one_page(addr, width)?;
        for index in 0..width.bytes() {
            self.set(addr + index, (value >> (8 * index)) as u8)?;
        }
        Ok(())
    }

    /// As many bytes from `addr` as can be read, and why not more.
    fn read(&self, addr: u32, len: usize) -> (Vec<u8>, Result<(), PagerError>) {
        let mut bytes = Vec::new();
        for index in 0..len {
            match self.get(addr.wrapping_add(index as u32)) {
                Ok(byte) => bytes.push(byte),
                Err(error) => return (bytes, Err(error)),
            }
        }
        (bytes, Ok(()))
    }

    /// Writes as many of `bytes` as can be written.
    fn write(&mut self, addr: u32, bytes: &[u8]) -> Result<(), PagerError> {
        for (index, byte) in bytes.iter().enumerate() {
            self.set(addr.wrapping_add(index as u32), *byte)?;
        }
        Ok(())
    }

    fn code(&self, addr: u32) -> Result<u8, PagerError> {
        match self.section(addr) {
            Some(SectionId::Code) => self.get(addr),
            _ => Err(PagerError::NotExecutable),
        }
    }

    fn half(&self, addr: u32) -> Result<u16, PagerError> {
        let bytes = [self.code(addr)?, self.code(addr.wrapping_add(1))?];
        Ok(u16::from_le_bytes(bytes))
    }

    /// The instruction at `pc`: both halves if they are code, a 16-bit
    /// instruction alone at the very end of the code.
    fn fetch(&self, pc: u32) -> Result<u32, PagerError> {
        if pc & 1 != 0 {
            return Err(PagerError::Misaligned);
        }
        let low = self.half(pc)?;
        match self.half(pc.wrapping_add(2)) {
            Ok(high) => Ok(u32::from(high) << 16 | u32::from(low)),
            Err(_) if instruction_size(low) == 2 => Ok(u32::from(low)),
            Err(error) => Err(error),
        }
    }
}

/// Everything of a pager that a refusal must leave as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    state: u32,
    keys: [[u8; 32]; 3],
    /// Address, counter and content of every slot of the three caches.
    slots: Vec<(u32, u32, [u8; PAGE_SIZE])>,
    data_top: u32,
    stack_bottom: u32,
    /// What the sections make of a few addresses, for a read and for a
    /// write.
    sections: Vec<(Result<SectionId, PagerError>, Result<SectionId, PagerError>)>,
    /// Root, size and last entry of the tree, which were those of the
    /// host's when the snapshot was taken.
    tree: Option<([u8; 32], u32, Entry)>,
    current: u16,
    lfsr: Lfsr,
}

/// A device, its host and what guest memory should be.
///
/// The operations of the pager are called through the world, which
/// compares each with the model.
struct World<const C: usize = 4, const S: usize = 4, const D: usize = 4> {
    layout: Layout,
    host: Rc<RefCell<Host>>,
    platform: TestPlatform,
    pager: Box<Pager<C, S, D>>,
    model: Model,
}

impl<const C: usize, const S: usize, const D: usize> World<C, S, D> {
    /// A device that is not started, with the host of the application that
    /// `layout` describes.
    fn unstarted(layout: Layout) -> Self {
        panic_on_glitch();
        let host = Rc::new(RefCell::new(Host::new(layout)));
        let model = Model::new(layout, &host.borrow());
        let transport = Rc::clone(&host);
        let platform = TestPlatform::with_host(move |request, response| {
            transport.borrow_mut().exchange(request, response)
        });
        Self {
            layout,
            host,
            platform,
            pager: Box::new(Pager::new()),
            model,
        }
    }

    /// A device that runs the application that `layout` describes.
    fn new(layout: Layout) -> Self {
        let mut world = Self::unstarted(layout);
        let start = world.start().expect("an honest start");
        assert_eq!(start.pc, layout.pc);
        world
    }

    /// The signature of the manifest that the host has.
    fn signature(&self) -> [u8; 32] {
        sign_manifest(&self.host.borrow().manifest.to_bytes())
    }

    /// Starts the pager on the manifest of the host and its signature.
    fn start(&mut self) -> Result<Start, PagerError> {
        let signature = self.signature();
        self.start_with(&signature)
    }

    /// Starts the pager, and checks what the start records in the flow of
    /// its caller.
    fn start_with(&mut self, signature: &[u8]) -> Result<Start, PagerError> {
        let mut flow = FlowSig::new();
        let result = self.pager.start(&mut self.platform, signature, &mut flow);
        let mut granted = FlowSig::new();
        granted.grant(STEP_START, GsBool::TRUE);
        let (flow, granted) = (std::format!("{flow:?}"), std::format!("{granted:?}"));
        assert_eq!(flow == granted, result.is_ok(), "the flow of the caller");
        result
    }

    /// The host lies from now on, as `tamper` says.
    fn tamper(&mut self, tamper: impl FnMut(&[u8], Reply) -> Reply + 'static) {
        self.host.borrow_mut().tamper = Some(Box::new(tamper));
    }

    /// The host is honest again.
    fn honest(&mut self) {
        self.host.borrow_mut().tamper = None;
    }

    /// The protected state of the pager. Wherever a test looks at it,
    /// what the pager says of itself in plain is the same, and the tree
    /// is there from the start to the reset.
    fn state(&self) -> u32 {
        let state = self.pager.state.get();
        let said = match state {
            IDLE => PagerState::NotStarted,
            RUNNING => PagerState::Running,
            _ => PagerState::Stopped,
        };
        assert_eq!(self.pager.state(), said);
        assert_eq!(self.pager.tree().is_some(), state != IDLE);
        state
    }

    /// The slots of the three caches, in the order code, stack, data.
    fn slots(&self) -> Vec<(u32, u32, [u8; PAGE_SIZE])> {
        let all = SectionId::ALL.into_iter();
        all.flat_map(|section| self.pager.caches.of(section))
            .map(|slot| (slot.addr.get(), slot.counter.get(), slot.data))
            .collect()
    }

    /// Is the page at `page` in its cache?
    fn cached(&self, page: u32) -> bool {
        self.slots().iter().any(|slot| slot.0 == page)
    }

    /// The pager as it is. The tree of the device must be that of the
    /// host at this moment.
    fn snapshot(&self) -> Snapshot {
        let host = self.host.borrow();
        let tree = self.pager.tree.as_ref().map(|tree| {
            let last = host.tree.last().unwrap_or(host.manifest.last_entry);
            let state = (host.tree.root(), host.tree.len() as u32, last);
            assert!(tree.holds(&state.0, state.1, state.2), "the trees differ");
            state
        });
        self.snapshot_with(tree)
    }

    /// The pager as it is, but for its tree, which cannot be read:
    /// `tree` is taken for it.
    fn snapshot_with(&self, tree: Option<([u8; 32], u32, Entry)>) -> Snapshot {
        let keys = &self.pager.keys;
        let layout = self.layout;
        let bounds = [layout.code, layout.data, layout.stack].into_iter();
        let probes = bounds.flat_map(|section| {
            let around = |addr: u32| [addr.wrapping_sub(0x100), addr, addr.wrapping_add(0x100)];
            [around(section.start), around(section.end)]
        });
        let sections = &self.pager.sections;
        Snapshot {
            state: self.state(),
            keys: [keys.hmac_static, keys.aes_dynamic, keys.hmac_dynamic],
            slots: self.slots(),
            data_top: self.pager.data_top.get(),
            stack_bottom: self.pager.stack_bottom.get(),
            sections: probes
                .flatten()
                .map(|addr| (sections.readable(addr), sections.writeable(addr)))
                .collect(),
            tree,
            current: self.pager.current,
            lfsr: self.pager.lfsr,
        }
    }

    /// The pager is as it was when `before` was taken, whatever the host
    /// has done since.
    #[track_caller]
    fn assert_unchanged(&self, before: &Snapshot) {
        match (&self.pager.tree, &before.tree) {
            (Some(tree), Some((root, size, last))) => {
                assert!(tree.holds(root, *size, *last), "the tree has changed");
            }
            (None, None) => {}
            _ => panic!("the tree has come or gone"),
        }
        let now = self.snapshot_with(before.tree);
        assert!(now == *before, "the pager has changed");
    }

    /// The same, but for the state: the pager has stopped.
    #[track_caller]
    fn assert_stopped_and_otherwise_unchanged(&self, before: &Snapshot) {
        assert_eq!(self.state(), STOPPED, "the pager has not stopped");
        let stopped = Snapshot {
            state: STOPPED,
            ..before.clone()
        };
        self.assert_unchanged(&stopped);
    }

    /// What must hold after every operation, accepted or refused:
    ///
    /// * each cache is sorted, the free slots last, and holds a page once;
    /// * a cached page is of the section of its cache, and its content is
    ///   that of the model: nothing but the guest's stores changes it;
    /// * its counter is the one that the host has for it;
    /// * the tree of the device is that of the host, and the pages of the
    ///   host are those that the device thinks exist.
    #[track_caller]
    fn check(&self) {
        let host = self.host.borrow();
        for section in SectionId::ALL {
            let slots = self.pager.caches.of(section);
            let addresses: Vec<u32> = slots.iter().map(|slot| slot.addr.get()).collect();
            assert!(addresses.is_sorted(), "{section:?}: {addresses:x?}");
            for (index, slot) in slots.iter().enumerate() {
                let addr = slot.addr.get();
                if addr == FREE {
                    continue;
                }
                assert!(
                    index == 0 || addresses[index - 1] != addr,
                    "{addr:#x} twice"
                );
                assert_eq!(addr & 0xff, 0);
                assert_eq!(self.model.section(addr), Some(section), "{addr:#x}");
                assert!(slot.data == self.model.page(addr), "content of {addr:#x}");
                let stored = host.pages.get(&addr).expect("a page of the host");
                assert_eq!(slot.counter.get(), stored.counter, "counter of {addr:#x}");
            }
        }
        if self.state() != RUNNING {
            return;
        }
        let tree = self
            .pager
            .tree
            .as_ref()
            .expect("the tree of a started pager");
        let last = host.tree.last().unwrap_or(host.manifest.last_entry);
        assert!(
            tree.holds(&host.tree.root(), host.tree.len() as u32, last),
            "the trees differ"
        );
        let (data_top, stack_bottom) = (self.pager.data_top.get(), self.pager.stack_bottom.get());
        for addr in host.pages.keys().copied() {
            match self.model.section(addr) {
                Some(SectionId::Code) => {}
                Some(SectionId::Data) => assert!(addr < data_top, "{addr:#x} above the data"),
                Some(SectionId::Stack) => assert!(addr >= stack_bottom, "{addr:#x} below"),
                None => panic!("the host has a page at {addr:#x}"),
            }
        }
        let layout = self.layout;
        let data = host::pages(layout.data.start, data_top.min(layout.data.end));
        let stack = host::pages(stack_bottom, layout.stack.end);
        for addr in data.chain(stack) {
            assert!(host.pages.contains_key(&addr), "{addr:#x} is missing");
        }
    }

    fn load(&mut self, addr: u32, width: Width) -> Result<u32, PagerError> {
        self.pager.load(&mut self.platform, addr, width)
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), PagerError> {
        self.pager.store(&mut self.platform, addr, width, value)
    }

    fn fetch(&mut self, pc: u32) -> Result<u32, PagerError> {
        self.pager.fetch(&mut self.platform, pc)
    }

    fn read(&mut self, addr: u32, len: usize) -> (Vec<u8>, Result<(), PagerError>) {
        let mut buf = vec![0xa5; len];
        let result = self.pager.read(&mut self.platform, addr, &mut buf);
        (buf, result)
    }

    fn write(&mut self, addr: u32, bytes: &[u8]) -> Result<(), PagerError> {
        self.pager.write(&mut self.platform, addr, bytes)
    }

    fn send(&mut self, addr: u32, size: u32) -> Result<(), PagerError> {
        self.pager.send(&mut self.platform, addr, size)
    }

    fn receive(&mut self, addr: u32, size: u32) -> Result<u32, PagerError> {
        self.pager.receive(&mut self.platform, addr, size)
    }

    /// A load, which must give what the model gives.
    #[track_caller]
    fn check_load(&mut self, addr: u32, width: Width) {
        let expected = self.model.load(addr, width);
        assert_eq!(
            self.load(addr, width),
            expected,
            "load {width:?} at {addr:#x}"
        );
    }

    /// A store, which must be accepted or refused as the model does.
    #[track_caller]
    fn check_store(&mut self, addr: u32, width: Width, value: u32) {
        let expected = self.model.store(addr, width, value);
        let stored = self.store(addr, width, value);
        assert_eq!(stored, expected, "store {width:?} at {addr:#x}");
    }

    /// A fetch, which must give what the model gives.
    #[track_caller]
    fn check_fetch(&mut self, pc: u32) {
        let expected = self.model.fetch(pc);
        assert_eq!(self.fetch(pc), expected, "fetch at {pc:#x}");
    }

    /// A read of `len` bytes, which must give what the model gives, up to
    /// the first byte that cannot be read.
    #[track_caller]
    fn check_read(&mut self, addr: u32, len: usize) {
        let (expected, outcome) = self.model.read(addr, len);
        let (bytes, result) = self.read(addr, len);
        assert_eq!(result, outcome, "read of {len} at {addr:#x}");
        assert!(bytes[..expected.len()] == expected[..], "read at {addr:#x}");
        // From the page that was refused on, nothing was written.
        assert!(bytes[expected.len()..].iter().all(|byte| *byte == 0xa5));
    }

    /// A write, which must be accepted or refused as the model does.
    #[track_caller]
    fn check_write(&mut self, addr: u32, bytes: &[u8]) {
        let expected = self.model.write(addr, bytes);
        assert_eq!(self.write(addr, bytes), expected, "write at {addr:#x}");
    }

    /// Makes sure that the page at `page` is in its cache.
    #[track_caller]
    fn touch(&mut self, page: u32) {
        self.check_load(page, Width::Byte);
        assert!(self.cached(page));
    }

    /// Fills the cache of the data with the pages that the package
    /// provides: the next page of the data has to take the place of one.
    #[track_caller]
    fn fill_data_cache(&mut self) {
        for index in 0..D as u32 {
            self.touch(self.layout.data.start + 0x100 * index);
        }
        assert!(
            self.pager
                .caches
                .of(SectionId::Data)
                .iter()
                .all(|slot| slot.addr.get() != FREE)
        );
    }
}

/// The request for the page at `addr`?
fn asks_for(request: &[u8], addr: u32) -> bool {
    matches!(Request::parse(request), Ok(Request::RequestPage { addr: asked }) if asked == addr)
}

/// A commit?
fn commits(request: &[u8]) -> bool {
    matches!(Request::parse(request), Ok(Request::CommitPage { .. }))
}

/// A host that changes, with `change`, the reply to the requests that
/// `select` picks.
fn lie_about(
    select: impl Fn(&[u8]) -> bool + 'static,
    mut change: impl FnMut(Vec<u8>) -> Reply + 'static,
) -> Tamper {
    Box::new(move |request, reply| match reply {
        Ok(reply) if select(request) => change(reply),
        other => other,
    })
}

/// A transport that fails.
fn fail(_: Vec<u8>) -> Reply {
    Err(TransportError)
}

// ------------------------------------------------------------------ size

/// What the module documentation says of the memory that a pager takes.
/// A protected word is aligned on 8 bytes on every target, so the size is
/// the same on a device.
#[test]
fn a_pager_with_four_slots_a_cache_is_4896_bytes() {
    assert_eq!(size_of::<Pager>(), 4896);
    assert_eq!(size_of::<Pager<4, 4, 4>>(), 4896);
    assert_eq!(size_of::<Pager<1, 1, 1>>(), 4896 - 9 * 272);
    assert_eq!(size_of::<super::cache::Slot>(), 272);
    assert_eq!(size_of::<super::cache::Caches<4, 4, 4>>(), 12 * 272);
    assert_eq!(size_of::<super::keys::Keys>(), 96);
    assert_eq!(size_of::<super::sections::Sections>(), 48);
    assert_eq!(size_of::<Option<crate::merkle::MerkleTree>>(), 104);
    assert_eq!(crate::wire::MAX_RESPONSE_SIZE, 1349);
    // The buffers that an exchange puts on the stack.
    assert_eq!(crate::wire::COMMIT_REQUEST_SIZE, 298);
    assert_eq!(crate::wire::SEND_REQUEST_MAX_SIZE, 518);
    assert_eq!(super::RECEIVE_MAX_SIZE, 1349);
}

#[test]
fn the_steps_are_upstreams_identifiers() {
    assert_eq!(STEP_START, 0x8309_88B8); // GS_ENUM_3
    assert_eq!(super::STEP_REQUEST, 0xC4C8_E39B); // GS_ENUM_4
    assert_eq!(super::STEP_COMMIT, 0xAC3B_40FA); // GS_ENUM_5
    assert_eq!(super::STEP_READ_ONLY, 0x5C20_B23F); // GS_ENUM_6
    assert_eq!(super::STEP_NEW, 0x1D51_AD7A); // GS_ENUM_7
}

#[test]
fn the_states_are_far_from_each_other() {
    for (a, b) in [(IDLE, RUNNING), (IDLE, STOPPED), (RUNNING, STOPPED)] {
        assert!((a ^ b).count_ones() >= 16);
        assert!((a ^ !b).count_ones() >= 8, "nearly complements");
    }
}

/// Every error says what it is, in its own words.
#[test]
fn every_error_has_a_message_of_its_own() {
    use PagerError::*;

    let errors = [
        NotStarted,
        AlreadyStarted,
        Stopped,
        Transport,
        Response,
        Signature,
        Manifest,
        NoSeed,
        Mac,
        Counter,
        Proof,
        CounterExhausted,
        ReadOnly,
        OutOfSection,
        NotExecutable,
        PageBoundary,
        Misaligned,
        TooLong,
        Inconsistent,
    ];
    let messages: Vec<_> = errors.iter().map(|error| std::format!("{error}")).collect();
    for (index, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[..index].contains(message), "{message}");
    }
    let error: &dyn core::error::Error = &Mac;
    assert!(error.source().is_none());
}
