// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The machine as a whole on an honest host: `vm::Vm` runs a guest with
//! its system calls, and does what a plain model of the machine does.
//!
//! # The run
//!
//! The input describes a guest ([`Guest`]): its code, one
//! [record](crate::guest::Record) at a time, the application that it is
//! laid out in, the caches of the device, and how the host answers its
//! receives. The guest is run four times:
//!
//! 1. on the [`Model`], to its end or to the bound of a run
//!    ([`STEPS`] instructions, [`WORK`] accesses);
//! 2. on the VM, in one call: without a budget if the model ended, with
//!    the number of instructions of the model as its budget otherwise;
//! 3. on the same VM again, after a reset and a start on a new host, in
//!    slices whose budgets the input chooses;
//! 4. on the flat machine of the crate, `flat::Flat` with
//!    `Syscall::UPSTREAM`, for as many instructions as the two machines
//!    are documented to agree on: see the documentation of
//!    [`model`](crate::model).
//!
//! # What is checked
//!
//! After the run in one call, and after every slice of the run in
//! slices, the VM is where the model is:
//!
//! * the verdict reads what the model reads: running, the exit code, or
//!   the cause and the detail of the stop;
//! * the registers and the program counter are the model's;
//! * what `Vm::refusal` says is what the model says of the access that
//!   stopped the guest;
//! * the host saw what the model lists, in order: each send with its
//!   bytes, each receive with its size, and the exit request with its
//!   code exactly when the verdict says exited;
//! * the text of the debug calls is the model's.
//!
//! The flat machine gives the model's verdict, registers, output and
//! debug text too, as far as it is compared, and its sections then hold
//! the memory of the model.
//!
//! And whatever the guest does:
//!
//! * the hardened answers of a verdict are decisions, and say what its
//!   plain reading says; the flow signature of the caller holds a start
//!   that was accepted, and one record of "the guest exited" for each
//!   call that returned on a run that had ended;
//! * a run that has ended executes nothing more and tells the host
//!   nothing more: the next call gives the same verdict without an
//!   exchange. A start of a VM that was started is refused;
//! * a budget that is spent leaves a run that goes on where it stopped;
//! * a reset makes the VM one that was never started, and the start that
//!   follows gives the same run again;
//! * what the device sends is right: a page request is for a page of a
//!   section, a commit is of a writeable page, at a counter that the
//!   launch has not used for it, and its MAC is right. In the run in
//!   slices it also decrypts to what the model had in that page at some
//!   time of the slice;
//! * nothing panics and the glitch handler is not called.
//!
//! What is not checked: guest memory at the end of a run. The VM has no
//! way to read it from outside, so memory is seen through what the guest
//! loads, sends and hashes, and through the pages that leave a cache.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;

use glitchshield::FlowSig;
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{Cpu, reg};
use vanadium_rs::ecall::{DEBUG_MAX_SIZE, Syscall};
use vanadium_rs::flat::{Flat, Section, Sections};
use vanadium_rs::halt::Outcome;
use vanadium_rs::pager::PagerError;
use vanadium_rs::platform::{Platform, TransportError};
use vanadium_rs::proof::Entry;
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
use vanadium_rs::wire::{Request, SEND_MAX_SIZE, SectionId};
use vanadium_rs_host::package::Package;
use vanadium_rs_host::platform::{Disconnected, SoftwarePlatform, hmac_sha256};
use vanadium_rs_host::server::PageServer;

use crate::dishonest::{Dishonest, Edit, Kind, LaunchKeys, page_iv};
use crate::guest::{Feed, Guest, Shape};
use crate::input::{Input, Random};
use crate::lengths::{AnyLength, Claim};
use crate::memory::{Layout, page_of};
use crate::model::{Event, FlatView, Model};
use crate::tamper::Reply;
use crate::{decided, flow_after, said, same_flow};

/// Most instructions that a guest executes in a run.
pub const STEPS: u32 = 1200;

/// Most [work](Model::work) that a run costs before it is cut.
pub const WORK: u32 = 2500;

/// Size of the header of an input: see [`run_with_stats`].
pub const HEADER: usize = 4;

/// Seed of the random source of the device. The keys of a launch are its
/// next 64 bytes.
const DEVICE_SEED: u64 = 0x766d_5f68_6f6e_6573;

/// Which exchanges a host lies at: one of the exchanges of a class,
/// counted over the session.
///
/// | Class | Exchanges |
/// |---|---|
/// | 0 | all of them |
/// | 1 | the manifest |
/// | 2 | the pages of the code |
/// | 3 | the pages of the data and of the stack |
/// | 4 | the commits |
/// | 5 | the sends |
/// | 6 | the receives |
/// | 7 | the notices of an exit and of a fatal stop |
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lie {
    /// The class, modulo [`CLASSES`].
    pub class: u8,
    /// Which exchange of the class, from 0.
    pub index: u16,
    /// What is done to its reply.
    pub edit: Edit,
}

/// Number of classes of exchanges: see [`Lie`].
pub const CLASSES: usize = 8;

/// One exchange of the device with the host, as the host saw it.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// What was asked.
    pub kind: Kind,
    /// `None` if the pager must accept the reply that it got, or the
    /// error that it must refuse it with.
    pub refusal: Option<PagerError>,
    /// For a commit, if the host keeps them: the page in clear.
    pub clear: Option<[u8; PAGE_SIZE]>,
}

/// The host of a VM: an honest server whose tamper hook checks what the
/// device sends, answers the receives as the [`Feed`] says, keeps what
/// the guest told it, and lies where its plan says.
pub struct Host {
    lies: Dishonest,
    feed: Feed,
    /// AES for the check of what the device commits.
    crypto: SoftwarePlatform<Disconnected>,
    plan: Vec<Lie>,
    /// Number of receives of the launch so far.
    receives: u32,
    /// Number of exchanges of each class in the session so far.
    seen: [u32; CLASSES],
    /// The entries that the device committed since its last start.
    committed: HashSet<(u32, u32)>,
    /// Whether the pages that the device commits are kept in clear.
    keep: bool,
    /// The exchanges since the log was last taken.
    log: Vec<Exchange>,
    /// What the guest told the host and asked of it since the last
    /// start.
    events: Vec<Event>,
    /// Number of exchanges of the whole session.
    exchanges: usize,
    /// Number of replies that the host spoiled and that the pager had to
    /// accept all the same.
    accepted: usize,
}

impl Host {
    fn new(guest: &Guest, plan: Vec<Lie>, raw: &[u8]) -> Self {
        let app_hash = &guest.package.manifest().app_hash;
        Self {
            lies: Dishonest::new(guest.layout, app_hash, raw),
            feed: guest.feed,
            crypto: SoftwarePlatform::with_test_keys(Disconnected),
            plan,
            receives: 0,
            seen: [0; CLASSES],
            committed: HashSet::new(),
            keep: false,
            log: Vec::new(),
            events: Vec::new(),
            exchanges: 0,
            accepted: 0,
        }
    }

    /// A new host is started on: nothing was exchanged, and nothing is
    /// known of the launch yet.
    fn forget(&mut self) {
        self.receives = 0;
        self.committed.clear();
        self.events.clear();
        self.log.clear();
    }

    fn layout(&self) -> Layout {
        self.lies.layout
    }

    /// The class of an exchange: see [`Lie`].
    fn class(&self, kind: Kind) -> usize {
        match kind {
            Kind::Manifest => 1,
            Kind::Page(addr) if self.layout().section(addr) == Some(SectionId::Code) => 2,
            Kind::Page(_) => 3,
            Kind::Commit(_) => 4,
            Kind::Send => 5,
            Kind::Receive(_) => 6,
            Kind::Exit(_) | Kind::Fatal => 7,
        }
    }

    /// The edit that the plan has for the exchange in progress, which is
    /// of `class`.
    fn lie(&self, class: usize) -> Option<Edit> {
        let lies = |lie: &&Lie| {
            let of = usize::from(lie.class) % CLASSES;
            (of == class || of == 0) && u32::from(lie.index) == self.seen[of]
        };
        self.plan.iter().find(lies).map(|lie| lie.edit)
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
        let mut honest: Reply = honest.map(|len| response[..len].to_vec());
        assert!(honest.is_ok(), "the honest host refused {kind:?}");

        let mut clear = None;
        match parsed {
            Request::RequestPage { addr } => {
                assert_eq!(addr, page_of(addr), "a request for {addr:#x}");
                assert!(
                    self.layout().section(addr).is_some(),
                    "a request for {addr:#x}, which is in no section"
                );
            }
            Request::CommitPage { entry, data, mac } => {
                clear = Some(self.check_commit(entry, data, mac));
            }
            Request::SendBuffer { data } => self.events.push(Event::Send(data.to_vec())),
            // The server has no queue: what a receive gets is the feed's.
            Request::RecvBuffer { max_size } => {
                let came = self.feed.deliver(self.receives, max_size);
                self.receives += 1;
                self.events.push(Event::Receive {
                    max: max_size,
                    came: came.clone(),
                });
                honest = Ok(came);
            }
            Request::Exit { code } => self.events.push(Event::Exit(code)),
            Request::Fatal => self.events.push(Event::Fatal),
            Request::RequestManifest => {}
            _ => unreachable!("a request that the model does not know"),
        }

        let class = self.class(kind);
        let delivered = match self.lie(class) {
            Some(edit) => {
                let lied = self.lies.tampered(edit, kind, &honest, response.len());
                match (kind, &lied) {
                    // The host chooses what a guest receives: other bytes
                    // are another run, not a lie. Only what the pager
                    // refuses is made of a receive.
                    (Kind::Receive(max), Ok(bytes)) if bytes.len() <= usize::from(max) => {
                        honest.clone()
                    }
                    _ => lied,
                }
            }
            None => honest.clone(),
        };
        self.seen[class] += 1;
        self.seen[0] += 1;
        self.exchanges += 1;

        let refusal = self.lies.refusal(kind, &honest, &delivered, response.len());
        if let (Ok(reply), false) = (&honest, self.plan.is_empty()) {
            self.lies.record(kind, reply);
        }
        if let (Kind::Commit(_), None) = (kind, refusal) {
            self.lies.committed();
        }
        if refusal.is_none() && delivered != honest {
            self.accepted += 1;
        }
        self.log.push(Exchange {
            kind,
            refusal,
            clear: clear.filter(|_| self.keep),
        });
        self.lies.deliver(delivered, response)
    }

    /// A commit is of a writeable page, at a counter that this launch has
    /// not used for it, and authenticated under the dynamic key. Returns
    /// the page in clear.
    fn check_commit(
        &mut self,
        entry: Entry,
        data: &[u8; PAGE_SIZE],
        mac: &[u8; 32],
    ) -> [u8; PAGE_SIZE] {
        let keys = self.lies.keys().expect("a commit of a VM that has keys");
        assert!(
            self.layout().writeable(entry.addr).is_ok() && entry.addr == page_of(entry.addr),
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
        clear
    }
}

/// The platform of the device: a software platform on an honest server,
/// which reports the length that the host claims when the input says so.
pub type Platform0 = AnyLength<PageServer>;

/// A VM, its host, and what holds for every call of it: the one place
/// where the targets use the VM.
pub struct Device<const C: usize, const S: usize, const D: usize> {
    vm: Box<Vm<Platform0, C, S, D>>,
    /// The same random source as the platform's, to know the keys.
    mirror: SoftwarePlatform<Disconnected>,
    host: Rc<RefCell<Host>>,
    package: Package,
    /// The flow signature of the embedder, and what it must hold.
    flow: FlowSig,
    granted: Vec<(u32, bool)>,
    /// The start was accepted, and no reset came since.
    started: bool,
    /// What the last verdict read.
    outcome: Outcome,
}

impl<const C: usize, const S: usize, const D: usize> Device<C, S, D> {
    /// A VM that is not started, on a host of `guest` that lies as
    /// `plan` says: an empty plan is an honest host. `raw` is what the
    /// replies of raw bytes are taken from.
    pub fn new(guest: &Guest, plan: Vec<Lie>, raw: &[u8]) -> Self {
        let host = Rc::new(RefCell::new(Host::new(guest, plan, raw)));
        let server = Self::server(&guest.package, &host);
        let platform =
            SoftwarePlatform::with_test_keys(server).with_deterministic_random(DEVICE_SEED);
        let claim = Claim::new(Cell::new(None));
        if guest.shape.any_length() {
            host.borrow_mut().lies.report_lengths(Rc::clone(&claim));
        }
        Self {
            vm: Box::new(Vm::new(AnyLength::new(platform, claim))),
            mirror: SoftwarePlatform::with_test_keys(Disconnected)
                .with_deterministic_random(DEVICE_SEED),
            host,
            package: guest.package.clone(),
            flow: FlowSig::new(),
            granted: Vec::new(),
            started: false,
            outcome: Outcome::NotStarted,
        }
    }

    /// An honest server of the package, as provisioned, whose tamper hook
    /// is the host of the device.
    fn server(package: &Package, host: &Rc<RefCell<Host>>) -> PageServer {
        let mut server = PageServer::new(package.clone());
        let host = Rc::clone(host);
        server.set_tamper(move |request, response, honest| {
            host.borrow_mut().exchange(request, response, honest)
        });
        server
    }

    /// Starts the VM on the host that it has, and checks the answer: a
    /// VM that was started is refused without an exchange, a manifest
    /// that the host spoiled is refused with the error of its reply, and
    /// an honest one is accepted.
    pub fn start(&mut self) -> Result<(), PagerError> {
        let signature = *self.vm.platform().software().transport().signature();
        let before = self.host.borrow().exchanges;
        let mut flow = FlowSig::new();
        // What an accepted start says is checked below; the rest is on
        // whether it was accepted.
        let told = self.vm.start(&signature, &mut flow).map(said);
        let result = told.map(|_| ());
        let asked = self.host.borrow().exchanges - before;
        let accepted = flow_after(&[(STEP_START, true)]);
        assert_eq!(same_flow(&flow, &accepted), result.is_ok(), "the flow");

        if self.started {
            assert_eq!(result, Err(PagerError::AlreadyStarted));
            assert_eq!(asked, 0, "an exchange of a start that is refused");
            return result;
        }
        assert_eq!(asked, 1, "a start is one exchange");
        let exchange = self.host.borrow().log.last().cloned();
        let exchange = exchange.expect("the exchange of the start");
        assert_eq!(exchange.kind, Kind::Manifest);
        assert_eq!(result, exchange.refusal.map_or(Ok(()), Err), "the start");
        if result.is_err() {
            // The VM is as it was: not started.
            self.host.borrow_mut().forget();
            self.idle();
            return result;
        }

        // The keys of the launch, in the order in which the pager draws
        // them: encryption, then authentication.
        let mut keys = LaunchKeys {
            aes: [0; 32],
            hmac: [0; 32],
        };
        self.mirror.random(&mut keys.aes);
        self.mirror.random(&mut keys.hmac);
        let tree_empty = self.package.manifest().tree_size == 0;
        self.host.borrow_mut().lies.launch(keys, tree_empty);
        self.flow = flow;
        self.granted = vec![(STEP_START, true)];
        self.started = true;
        self.outcome = Outcome::Running;
        let manifest = self.package.manifest();
        let mut cpu = Cpu::new();
        cpu.pc = manifest.pc;
        cpu.regs[reg::SP] = crate::memory::initial_sp(manifest);
        assert_eq!(self.vm.cpu(), &cpu, "the processor at the start");
        // The start says which application it accepted: the one of the
        // manifest, and where the processor is.
        let expected = (
            cpu.pc,
            cpu.regs[reg::SP],
            manifest.name,
            manifest.version,
            manifest.app_hash,
        );
        assert_eq!(told, Ok(expected), "what the start says");
        Ok(())
    }

    /// Runs the guest for `budget` instructions, or to its end, and
    /// returns what the verdict reads, once what holds for every verdict
    /// is checked.
    pub fn run(&mut self, budget: Option<u32>) -> Outcome {
        let before = self.outcome;
        let exchanges = self.host.borrow().exchanges;
        let cpu = self.vm.cpu().clone();
        let verdict = self.vm.run(Syscall::UPSTREAM, budget, &mut self.flow);
        let outcome = verdict.outcome();

        // The hardened answers say what the plain reading says.
        let exited = decided(verdict.exited());
        let code = verdict.code().get();
        match outcome {
            Outcome::Exit(with) => {
                assert!(exited, "an exit that the verdict does not grant");
                assert!(decided(verdict.exited_with(with)));
                assert!(!decided(verdict.exited_with(with ^ 1)));
                assert_eq!(code, with);
            }
            Outcome::Trap(_, detail) => {
                assert!(!exited && !decided(verdict.exited_with(detail)));
                assert_eq!(code, detail);
            }
            Outcome::Running | Outcome::NotStarted => {
                assert!(!exited && !decided(verdict.exited_with(0)));
                assert_eq!(code, 0);
            }
        }
        // A call that returns on a run that has ended records the answer
        // in the flow of the caller, and one that returns on its budget
        // records nothing.
        if outcome != Outcome::Running {
            self.granted.push((STEP_EXIT, exited));
        }
        assert!(
            same_flow(&self.flow, &flow_after(&self.granted)),
            "the flow after {outcome:?}"
        );

        // A run that is not running executes nothing, tells the host
        // nothing, and gives the verdict that it gave.
        if before != Outcome::Running {
            assert_eq!(outcome, before, "the verdict of a run that had ended");
            assert_eq!(self.vm.cpu(), &cpu, "a run that had ended executed");
            assert_eq!(self.host.borrow().exchanges, exchanges);
        }
        if budget == Some(0) {
            assert_eq!(self.vm.cpu(), &cpu, "a budget of nothing executed");
            assert_eq!(self.host.borrow().exchanges, exchanges);
        }
        assert_eq!(self.started, outcome != Outcome::NotStarted);
        // The plain view of the halt state says the same.
        let running = self.vm.halt().is_running();
        assert_eq!(running, outcome == Outcome::Running, "the halt state");
        self.outcome = outcome;
        outcome
    }

    /// Resets the VM and gives it a new honest host of the same package:
    /// it is then one that was never started.
    pub fn reset(&mut self) {
        self.vm.reset();
        let server = Self::server(&self.package, &self.host);
        let platform = self.vm.platform_mut().software_mut();
        *platform.transport_mut() = server;
        platform.take_debug_text();
        self.host.borrow_mut().forget();
        self.idle();
    }

    /// From now on the host tells no lie.
    pub fn be_honest(&mut self) {
        self.host.borrow_mut().plan.clear();
    }

    /// What holds for a VM that is not started.
    fn idle(&mut self) {
        self.started = false;
        self.outcome = Outcome::NotStarted;
        self.flow = FlowSig::new();
        self.granted.clear();
        assert_eq!(self.vm.cpu(), &Cpu::new(), "the processor of an idle VM");
        assert_eq!(self.vm.refusal(), None);
        assert_eq!(self.run(Some(3)), Outcome::NotStarted);
        assert_eq!(self.run(None), Outcome::NotStarted);
        // The verdicts above are not what the next launch is judged on.
        self.flow = FlowSig::new();
        self.granted.clear();
    }

    /// Tells the host of a fatal stop, as an embedder may: the host
    /// hears it, and the VM is not changed.
    pub fn report_fatal(&mut self) {
        let cpu = self.vm.cpu().clone();
        let events = self.host.borrow().events.len();
        assert_eq!(self.vm.report_fatal(), Ok(()), "the notice of a fatal stop");
        let host = self.host.borrow();
        assert_eq!(host.events.len(), events + 1);
        assert_eq!(host.events.last(), Some(&Event::Fatal));
        assert_eq!(self.vm.cpu(), &cpu);
    }

    /// The processor of the guest.
    pub fn cpu(&self) -> &Cpu {
        self.vm.cpu()
    }

    /// Why the pager refused the access that stopped the guest.
    pub fn refusal(&self) -> Option<PagerError> {
        self.vm.refusal()
    }

    /// What the last verdict read.
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// The exchanges since the log was last taken.
    pub fn take_log(&mut self) -> Vec<Exchange> {
        std::mem::take(&mut self.host.borrow_mut().log)
    }

    /// From now on the host keeps, or not, the pages that the device
    /// commits.
    pub fn keep_commits(&mut self, keep: bool) {
        self.host.borrow_mut().keep = keep;
    }

    /// Number of exchanges of the session so far.
    pub fn exchanges(&self) -> usize {
        self.host.borrow().exchanges
    }

    /// What the guest told the host and asked of it since the last
    /// start.
    pub fn events(&self) -> Vec<Event> {
        self.host.borrow().events.clone()
    }

    /// Number of replies that the host spoiled and that the pager had to
    /// accept all the same.
    pub fn lies_accepted(&self) -> usize {
        self.host.borrow().accepted
    }

    /// The text of the debug calls since the last reset.
    pub fn debug_text(&self) -> &[u8] {
        self.vm.platform().software().debug_text()
    }

    /// The sections of the guest.
    pub fn layout(&self) -> Layout {
        self.host.borrow().layout()
    }

    /// The VM is where `model` is: the verdict, the processor, the
    /// refusal, what the host saw and what the guest printed.
    #[track_caller]
    pub fn agrees_with(&self, model: &Model) {
        assert_eq!(self.outcome, model.outcome(), "the verdict");
        assert_eq!(self.vm.cpu(), &model.cpu, "the processor");
        assert_eq!(self.vm.refusal(), model.refusal(), "the refusal");
        assert_eq!(self.host.borrow().events, model.events(), "the host saw");
        let platform = self.vm.platform().software();
        assert!(platform.debug_text() == model.debug(), "the debug text");
        self.host_agrees();
    }

    /// The honest server under the hook kept what the hook saw: the
    /// bytes sent, and the exit code if the guest exited.
    pub fn host_agrees(&self) {
        let host = self.host.borrow();
        let server = self.vm.platform().software().transport();
        let mut sent = server.sent();
        let mut code = None;
        for event in &host.events {
            match event {
                Event::Send(bytes) => {
                    let kept = sent.strip_prefix(&bytes[..]);
                    sent = kept.expect("what the server kept of a send");
                }
                Event::Exit(with) => {
                    assert_eq!(code, None, "two exit requests");
                    code = Some(*with);
                }
                Event::Receive { .. } | Event::Fatal => {}
            }
        }
        assert!(sent.is_empty(), "the server kept more than was sent");
        assert_eq!(server.exit_code(), code, "the exit code of the server");
        // The exit request, with that code, exactly when the verdict
        // says exited.
        let exited = match self.outcome {
            Outcome::Exit(code) => Some(code),
            _ => None,
        };
        assert_eq!(code, exited, "the exit request and the verdict");
    }

    /// The pages that the device committed in `log` are what `model` had
    /// in them at some time since its versions were forgotten.
    #[track_caller]
    pub fn commits_agree(log: &[Exchange], model: &Model) {
        for exchange in log {
            if let (Kind::Commit(entry), Some(clear)) = (exchange.kind, &exchange.clear) {
                assert!(
                    model.held(entry.addr, clear),
                    "the commit of {entry:?} is not the page of the guest"
                );
            }
        }
    }
}

/// The sections of the flat machine that mirrors `guest`, with what the
/// package provides in them.
struct Image {
    view: FlatView,
    code: Vec<u8>,
    data: Vec<u8>,
    stack: Vec<u8>,
}

impl Image {
    fn of(guest: &Guest) -> Self {
        let memory = guest.memory();
        let view = FlatView::of(&guest.layout);
        let bytes = |(base, len): (u32, u32)| -> Vec<u8> {
            let pages = (0..len).step_by(PAGE_SIZE);
            pages.flat_map(|at| memory.page(base + at)).collect()
        };
        let [code, data, stack] = view.sections.map(bytes);
        Self {
            view,
            code,
            data,
            stack,
        }
    }
}

/// Runs `guest` on the flat machine for the `steps` instructions that it
/// is documented to execute as the streaming VM does, and checks that it
/// is then where the model is: the verdict, the processor, what was sent
/// and what was printed.
fn flat_agrees(guest: &Guest, steps: u32) {
    let mut model = Model::new(guest);
    model.run(steps, u32::MAX);

    // The flat machine receives what the host gave, and has room for one
    // more message than the guest sent: a longer one is refused, as the
    // VM refuses it.
    let mut input = Vec::new();
    let mut sent = Vec::new();
    for event in model.events() {
        match event {
            Event::Receive { came, .. } => input.extend(came),
            Event::Send(bytes) => sent.extend(bytes),
            Event::Exit(_) | Event::Fatal => {}
        }
    }
    let mut output = vec![0; sent.len() + SEND_MAX_SIZE];
    let mut text = vec![0; model.debug().len() + DEBUG_MAX_SIZE as usize];
    let mut image = Image::of(guest);
    let [code, data, stack] = image.view.sections.map(|(base, _)| base);
    let sections = Sections {
        code: Section::new(code, &image.code[..]),
        data: Section::new(data, &mut image.data[..]),
        stack: Section::new(stack, &mut image.stack[..]),
        heap: Section::new(FlatView::HEAP, &mut [][..]),
    };
    let table = Syscall::UPSTREAM;
    let mut flat = Flat::new(sections, &input, &mut output, table);
    flat.collect_debug(&mut text);
    let (pc, sp) = guest.start();
    let mut cpu = Cpu::new();
    cpu.pc = pc;
    cpu.regs[reg::SP] = sp;
    let mut flow = FlowSig::new();
    let verdict = flat.run(&mut cpu, steps, &mut flow);

    assert_eq!(verdict.outcome(), model.outcome(), "the flat machine");
    assert_eq!(cpu, model.cpu, "the processor of the flat machine");
    assert!(flat.output() == sent, "what the flat machine sent");
    assert!(flat.debug_text() == model.debug(), "what it printed");
    let exited = matches!(model.outcome(), Outcome::Exit(_));
    assert_eq!(decided(verdict.exited()), exited);
    assert!(same_flow(&flow, &flow_after(&[(STEP_EXIT, exited)])));

    // The sections are the target's: what the flat machine left in them
    // is the memory of the model.
    if model.flat_memory() {
        let [_, data, stack] = image.view.sections;
        for ((base, _), bytes) in [(data, &image.data), (stack, &image.stack)] {
            for (index, held) in bytes.as_chunks().0.iter().enumerate() {
                let page = base + (index * PAGE_SIZE) as u32;
                assert!(
                    model.memory().page(page) == *held,
                    "the page at {page:#x} of the flat machine"
                );
            }
        }
    }
}

/// Counts of what a run did: for the seeds and the report, not for the
/// checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Records of the input that became code.
    pub records: usize,
    /// Instructions that the model executed.
    pub steps: u32,
    /// How the run ended, or `Running` if it was cut.
    pub outcome: Outcome,
    /// Exchanges of the run in one call.
    pub exchanges: usize,
    /// Sends, receives and the exit.
    pub events: usize,
    /// Slices of the second run.
    pub slices: usize,
    /// Instructions that the flat machine was compared on.
    pub flat: u32,
}

/// The budget of the next slice: none, one, a few, or many
/// instructions.
fn slice(random: &mut Random) -> u32 {
    let number = random.number();
    let size = (number >> 8) as u32;
    match number % 8 {
        0 => 0,
        1..=3 => 1,
        4 | 5 => 2 + size % 6,
        6 => 8 + size % 56,
        _ => 64 + size % 448,
    }
}

/// The four runs of a guest: see the [module documentation](self).
fn check<const C: usize, const S: usize, const D: usize>(guest: &Guest, slices: u8) -> Stats {
    let mut model = Model::new(guest);
    model.run(STEPS, WORK);
    let steps = model.steps();
    let ended = model.outcome() != Outcome::Running;

    // In one call: without a budget if the guest ends.
    let mut device = Device::<C, S, D>::new(guest, Vec::new(), &[]);
    device.start().expect("an honest start");
    device.run(match ended {
        true => None,
        false => Some(steps),
    });
    device.agrees_with(&model);
    let exchanges = device.exchanges();
    assert_eq!(device.start(), Err(PagerError::AlreadyStarted));
    if ended {
        // Nothing more, whatever the budget.
        device.run(Some(5));
        device.run(None);
        device.agrees_with(&model);
        device.report_fatal();
    }

    // Again, after a reset, in slices.
    device.reset();
    device.start().expect("an honest start after a reset");
    device.keep_commits(true);
    device.take_log();
    let mut second = Model::new(guest);
    let mut random = Random::new(u64::from(slices));
    let mut count = 0;
    while second.outcome() == Outcome::Running && second.steps() < steps {
        let left = steps - second.steps();
        let budget = match slices {
            0 => left,
            _ => slice(&mut random).min(left),
        };
        second.forget_versions();
        second.run(second.steps() + budget, u32::MAX);
        device.run(Some(budget));
        Device::<C, S, D>::commits_agree(&device.take_log(), &second);
        device.agrees_with(&second);
        count += 1;
    }
    // The same run again.
    device.agrees_with(&model);
    assert_eq!(second.cpu, model.cpu);
    if ended {
        device.run(None);
        device.agrees_with(&model);
    }

    // The flat machine, as far as it is documented to do the same.
    let flat = model.flat_until().unwrap_or(steps);
    flat_agrees(guest, flat);

    Stats {
        records: guest.records,
        steps,
        outcome: model.outcome(),
        exchanges,
        events: model.events().len(),
        slices: count,
        flat,
    }
}

/// Runs the guest that `data` describes: four bytes, then its
/// [records](crate::guest::Record).
///
/// | Byte | Field |
/// |---|---|
/// | 0 | the [shape](Shape) of the guest: the caches, the application, the entry point |
/// | 1 | seed of the initialized data, and of what the guest receives |
/// | 2 | how the host answers the receives: see [`Feed`] |
/// | 3 | seed of the budgets of the run in slices; 0 for one slice |
pub fn run_with_stats(data: &[u8]) -> Option<Stats> {
    let mut input = Input::new(data);
    let [shape, seed, plan, slices] = input.array::<HEADER>()?;
    // The host is honest: its platform has no length to report.
    let shape = Shape(shape & 0x7f);
    let guest = Guest::build(shape, seed, Feed { seed, plan }, &mut input);
    Some(match shape.small_caches() {
        true => check::<1, 1, 1>(&guest, slices),
        false => check::<3, 2, 2>(&guest, slices),
    })
}

/// The target: see the [module documentation](self).
pub fn run(data: &[u8]) {
    run_with_stats(data);
}
