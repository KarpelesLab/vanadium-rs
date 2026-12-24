// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the streaming VM: guests on the small honest host of the
//! tests of the pager, then on a host that lies.
//!
//! The guests are those of upstream's `vm/tests/hardening/test_programs.h`,
//! as the flat machine runs them, and a few more that are assembled here.

use std::boxed::Box;
use std::cell::{Cell, RefCell};
use std::format;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

use glitchshield::GsBool;

use super::*;
use crate::cpu::reg::{A0, A1, T0, T1};
use crate::ecall::number;
use crate::halt::Outcome;
use crate::pager::PagerState;
use crate::testutil::{TestPlatform, panic_on_glitch, sign_manifest};
use crate::wire::{Request, Section};

mod arbitrary;
mod dishonest;
// The host of the tests of the pager, and the programs of those of the
// flat machine: read where they are, which makes each a second module of
// the same file.
#[path = "../pager/tests/host.rs"]
#[allow(dead_code, clippy::duplicate_mod)]
mod host;
#[path = "../flat/tests/programs.rs"]
#[allow(clippy::duplicate_mod)]
mod programs;

use host::{Host, Layout, Reply};

/// The sections of the guests of these tests: upstream's of the flat
/// machine for the code and the data, so that its programs run here, in
/// pages. Two pages of the data are in the package, 14 are not.
const LAYOUT: Layout = Layout {
    code: Section::new(0x1_0000, 0x1_0400),
    stack: Section::new(0x7fff_f000, 0x8000_0000),
    data: Section::new(0x2_0000, 0x2_1000),
    bss: 0x2_0200,
    pc: 0x1_0000,
};

/// Where the guests start.
const ENTRY: u32 = LAYOUT.pc;

/// What the embedder of these tests releases on a clean exit: sealed
/// under a start that was accepted, then an exit.
const GRANTED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x600d_600d);

/// Writes its number to each of the 16 pages of the data, which is more
/// pages than a cache has slots, reads them back through the stack, sends
/// their sum and exits with it.
const WALK: [u32; 25] = [
    0x0002_0337, // lui  t1, 0x20           t1 = 0x20000: the data
    0x0002_13b7, // lui  t2, 0x21           t2 = 0x21000: its end
    0x0010_0593, // addi a1, x0, 1
    0x00b3_2223, // sw   a1, 4(t1)          the number of the page
    0x0015_8593, // addi a1, a1, 1
    0x1003_0313, // addi t1, t1, 256
    0xfe73_1ae3, // bne  t1, t2, -12        (fill)
    0x0002_0337, // lui  t1, 0x20
    0x0000_0513, // addi a0, x0, 0
    0x0043_2583, // lw   a1, 4(t1)
    0xfeb1_2e23, // sw   a1, -4(sp)         through the stack
    0xffc1_2603, // lw   a2, -4(sp)
    0x00c5_0533, // add  a0, a0, a2
    0x1003_0313, // addi t1, t1, 256
    0xfe73_16e3, // bne  t1, t2, -20        (sum)
    0x0002_0337, // lui  t1, 0x20
    0x00a3_2023, // sw   a0, 0(t1)          the sum, to send
    0x0005_0413, // addi s0, a0, 0          and to exit with
    0x0003_0513, // addi a0, t1, 0
    0x0040_0593, // addi a1, x0, 4
    0x0140_0293, // addi t0, x0, 20         send
    0x0000_0073, // ecall
    0x0004_0513, // addi a0, s0, 0
    0x0020_0293, // addi t0, x0, 2          exit
    0x0000_0073, // ecall
];

/// What [`WALK`] exits with, and sends: 1 + 2 + … + 16.
const WALK_EXIT: u32 = 136;

/// Where the store of [`WALK`] is, and its load of a page of the data.
const WALK_STORE: u32 = ENTRY + 3 * 4;
const WALK_LOAD: u32 = ENTRY + 9 * 4;

/// Receives at most 300 bytes and sends them back, until the host has
/// nothing more, and exits with how many bytes there were. Each buffer is
/// further up the data than the one before, across the ends of pages and
/// in pages that the guest has not touched.
const ECHO: [u32; 20] = [
    0x0002_0437, // lui  s0, 0x20           s0 = 0x20000: the data
    0x1b04_0413, // addi s0, s0, 0x1b0      the buffer: 0x201b0
    0x0000_0493, // addi s1, x0, 0          how many bytes so far
    0x0004_0513, // addi a0, s0, 0
    0x12c0_0593, // addi a1, x0, 300
    0x0150_0293, // addi t0, x0, 21         receive
    0x0000_0073, // ecall
    0x0205_0463, // beq  a0, x0, +40        nothing more
    0x0005_0913, // addi s2, a0, 0          how many came
    0x00a4_84b3, // add  s1, s1, a0
    0x0004_0513, // addi a0, s0, 0
    0x0009_0593, // addi a1, s2, 0
    0x0140_0293, // addi t0, x0, 20         send
    0x0000_0073, // ecall
    0x0124_0433, // add  s0, s0, s2         the next buffer follows
    0x1554_0413, // addi s0, s0, 0x155      after a gap
    0xfcdf_f06f, // jal  x0, -52            (again)
    0x0004_8513, // addi a0, s1, 0
    0x0020_0293, // addi t0, x0, 2          exit
    0x0000_0073, // ecall
];

/// Counts in `a0`, for ever: two instructions a round.
const COUNT: [u32; 2] = [
    0x0015_0513, // addi a0, a0, 1
    0xffdf_f06f, // jal  x0, -4
];

/// A few instructions, assembled: for the guests that a test makes.
mod asm {
    use std::vec::Vec;

    use crate::cpu::Width;
    use crate::cpu::reg::{A0, A1, T0};
    use crate::ecall::number;

    pub const ECALL: u32 = 0x0000_0073;
    pub const EBREAK: u32 = 0x0010_0073;

    pub fn i_type(imm: u32, rs1: usize, funct3: u32, rd: usize, opcode: u32) -> u32 {
        (imm & 0xfff) << 20 | (rs1 as u32) << 15 | funct3 << 12 | (rd as u32) << 7 | opcode
    }

    pub fn r_type(funct7: u32, rs2: usize, rs1: usize, funct3: u32, rd: usize) -> u32 {
        funct7 << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (rd as u32) << 7
            | 0x33
    }

    /// A conditional branch of `offset` bytes.
    pub fn branch(funct3: u32, rs1: usize, rs2: usize, offset: i32) -> u32 {
        let offset = offset as u32;
        (offset >> 12 & 1) << 31
            | (offset >> 5 & 0x3f) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (offset >> 1 & 0xf) << 8
            | (offset >> 11 & 1) << 7
            | 0x63
    }

    /// `jal rd, offset`.
    pub fn jal(rd: usize, offset: i32) -> u32 {
        let offset = offset as u32;
        (offset >> 20 & 1) << 31
            | (offset >> 1 & 0x3ff) << 21
            | (offset >> 11 & 1) << 20
            | (offset >> 12 & 0xff) << 12
            | (rd as u32) << 7
            | 0x6f
    }

    /// `jalr rd, offset(rs1)`.
    pub fn jalr(rd: usize, rs1: usize, offset: i32) -> u32 {
        i_type(offset as u32, rs1, 0, rd, 0x67)
    }

    pub fn lui(rd: usize, upper: u32) -> u32 {
        (upper & 0xf_ffff) << 12 | (rd as u32) << 7 | 0x37
    }

    pub fn addi(rd: usize, rs1: usize, imm: i32) -> u32 {
        i_type(imm as u32, rs1, 0, rd, 0x13)
    }

    /// `rd = value`, in two instructions.
    pub fn li(rd: usize, value: u32) -> [u32; 2] {
        // The low 12 bits are added as a signed number.
        [
            lui(rd, value.wrapping_add(0x800) >> 12),
            i_type(value, rd, 0, rd, 0x13),
        ]
    }

    /// `lbu`, `lhu` or `lw`.
    pub fn load(width: Width, rd: usize, rs1: usize, offset: i32) -> u32 {
        let funct3 = match width {
            Width::Byte => 4,
            Width::Half => 5,
            Width::Word => 2,
        };
        i_type(offset as u32, rs1, funct3, rd, 0x03)
    }

    /// `sb`, `sh` or `sw`.
    pub fn store(width: Width, rs2: usize, rs1: usize, offset: i32) -> u32 {
        let funct3 = match width {
            Width::Byte => 0,
            Width::Half => 1,
            Width::Word => 2,
        };
        let imm = offset as u32;
        (imm >> 5 & 0x7f) << 25
            | (rs2 as u32) << 20
            | (rs1 as u32) << 15
            | funct3 << 12
            | (imm & 0x1f) << 7
            | 0x23
    }

    /// The system call `number` with two arguments: 7 instructions.
    pub fn syscall(number: u32, a0: u32, a1: u32) -> Vec<u32> {
        [&li(A0, a0)[..], &li(A1, a1), &li(T0, number), &[ECALL]].concat()
    }

    /// The exit call, with `code`.
    pub fn exit(code: u32) -> Vec<u32> {
        [&li(A0, code)[..], &li(T0, number::EXIT), &[ECALL]].concat()
    }

    /// The exit call, with what `a0` holds.
    pub fn exit_a0() -> Vec<u32> {
        [&li(T0, number::EXIT)[..], &[ECALL]].concat()
    }
}

/// SplitMix64: small, seeded, and good enough to make guests and lies.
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

    /// Fewer than `bound` bytes.
    fn up_to(&mut self, bound: usize) -> Vec<u8> {
        let len = self.below(bound);
        self.bytes(len)
    }

    fn pick<T: Copy>(&mut self, among: &[T]) -> T {
        among[self.below(among.len())]
    }
}

/// The flow signature that holds `steps` and nothing else, as text: a
/// signature cannot be compared any other way.
fn flow_of(steps: &[(u32, GsBool)]) -> String {
    let mut flow = FlowSig::new();
    for (id, decision) in steps {
        flow.grant(*id, *decision);
    }
    format!("{flow:?}")
}

/// The host of the application whose code starts with `program`.
fn package(program: &[u32]) -> Host {
    let mut host = Host::new(LAYOUT);
    for (index, word) in program.iter().enumerate() {
        host.provide(ENTRY + 4 * index as u32, &word.to_le_bytes());
    }
    host
}

/// Upstream's calls, for the machine of a VM of any cache sizes.
fn upstream<const C: usize, const S: usize, const D: usize>()
-> &'static [Syscall<Paged<TestPlatform, C, S, D>>] {
    Syscall::UPSTREAM
}

/// A device, the host of its application, and the embedder: the flow
/// signature that follows a run from its start to its end.
///
/// The VM is called through the world, which checks each verdict against
/// its hardened answers, against the signature, and against what the
/// host was told.
struct World<const C: usize = 4, const S: usize = 4, const D: usize = 4> {
    host: Rc<RefCell<Host>>,
    vm: Box<Vm<TestPlatform, C, S, D>>,
    flow: FlowSig,
    /// What `flow` must hold.
    steps: Vec<(u32, GsBool)>,
}

impl<const C: usize, const S: usize, const D: usize> World<C, S, D> {
    /// A device that is not started, with the host of the application
    /// whose code starts with `program`.
    fn unstarted(program: &[u32]) -> Self {
        panic_on_glitch();
        let host = Rc::new(RefCell::new(package(program)));
        let transport = Rc::clone(&host);
        let platform = TestPlatform::with_host(move |request, response| {
            transport.borrow_mut().exchange(request, response)
        });
        Self {
            host,
            vm: Box::new(Vm::new(platform)),
            flow: FlowSig::new(),
            steps: Vec::new(),
        }
    }

    /// A device that has started the application whose code starts with
    /// `program`.
    fn new(program: &[u32]) -> Self {
        let mut world = Self::unstarted(program);
        world.start().expect("an honest start");
        world
    }

    /// The signature of the manifest that the host has.
    fn signature(&self) -> [u8; 32] {
        sign_manifest(&self.host.borrow().manifest.to_bytes())
    }

    fn start(&mut self) -> Result<Start, PagerError> {
        let signature = self.signature();
        self.start_with(&signature)
    }

    /// Starts the VM, and checks what the start records in the flow of
    /// its caller. After a refusal the embedder takes a new signature.
    fn start_with(&mut self, signature: &[u8]) -> Result<Start, PagerError> {
        let result = self.vm.start(signature, &mut self.flow);
        self.steps.push((STEP_START, GsBool::TRUE));
        let accepted = format!("{:?}", self.flow) == flow_of(&self.steps);
        assert_eq!(accepted, result.is_ok(), "the flow of the caller");
        if result.is_err() {
            self.forget();
        }
        result
    }

    /// The embedder takes a new flow signature.
    fn forget(&mut self) {
        self.flow = FlowSig::new();
        self.steps.clear();
    }

    /// Runs the guest with upstream's calls.
    fn run(&mut self, budget: Option<u32>) -> Outcome {
        self.run_with(upstream(), budget)
    }

    /// Runs the guest to its end.
    fn end(&mut self) -> Outcome {
        self.run(None)
    }

    /// Runs the guest, and gives the plain reading of the verdict, once
    /// its hardened answers, the flow signature and the host have been
    /// checked against it:
    ///
    /// * only an exit says "exited", and only an exit after a start
    ///   releases [`GRANTED`];
    /// * a call that ends on its budget records nothing;
    /// * the host was told of an exit if the guest exited, with its code,
    ///   and was never told of a fatal error.
    fn run_with(
        &mut self,
        table: &[Syscall<Paged<TestPlatform, C, S, D>>],
        budget: Option<u32>,
    ) -> Outcome {
        let verdict = self.vm.run(table, budget, &mut self.flow);
        let outcome = verdict.outcome();
        assert_eq!(
            self.vm.halt().verdict(&mut FlowSig::new()).outcome(),
            outcome
        );
        match outcome {
            Outcome::Exit(code) => {
                assert_eq!(verdict.exited(), GsBool::TRUE);
                assert_eq!(verdict.exited_with(code), GsBool::TRUE);
                assert_eq!(verdict.exited_with(code ^ 1), GsBool::FALSE);
                assert_eq!(verdict.code().get(), code);
                self.steps.push((STEP_EXIT, GsBool::TRUE));
                assert_eq!(self.vm.refusal(), None);
            }
            Outcome::Trap(trap, detail) => {
                assert_eq!(verdict.exited(), GsBool::FALSE);
                // Not even with the detail of the trap as the code.
                assert_eq!(verdict.exited_with(detail), GsBool::FALSE);
                assert_eq!(verdict.code().get(), detail);
                assert_ne!(trap, Trap::Exit, "an exit is not a cause");
                self.steps.push((STEP_EXIT, GsBool::FALSE));
            }
            Outcome::Running => {
                assert_eq!(verdict.exited(), GsBool::FALSE);
                assert_eq!(verdict.exited_with(0), GsBool::FALSE);
                assert!(budget.is_some(), "a run without a budget ends");
                assert_eq!(self.vm.refusal(), None);
            }
            Outcome::NotStarted => {
                assert_eq!(verdict.exited(), GsBool::FALSE);
                assert_eq!(verdict.exited_with(0), GsBool::FALSE);
                self.steps.push((STEP_EXIT, GsBool::FALSE));
                assert_eq!(self.vm.refusal(), None);
            }
        }
        assert_eq!(format!("{:?}", self.flow), flow_of(&self.steps), "the flow");
        if self.steps == [(STEP_START, GsBool::TRUE), (STEP_EXIT, GsBool::TRUE)] {
            assert_eq!(self.flow.unseal(GRANTED), 0x600d_600d);
        }

        let host = self.host.borrow();
        assert_eq!(host.fatal, 0, "the device does not report a fatal error");
        let exits = host
            .requests
            .iter()
            .filter(|request| matches!(Request::parse(request), Ok(Request::Exit { .. })));
        match outcome {
            Outcome::Exit(code) => {
                assert_eq!(host.exit, Some(code), "what the host was told");
                assert_eq!(exits.count(), 1, "one exit request");
                let last = host.requests.last().expect("the exit request");
                assert_eq!(Request::parse(last), Ok(Request::Exit { code }));
            }
            _ => {
                assert_eq!(host.exit, None, "the host was told of an exit");
                assert_eq!(exits.count(), 0);
            }
        }
        outcome
    }

    /// The host lies from now on, as `tamper` says.
    fn tamper(&mut self, tamper: impl FnMut(&[u8], Reply) -> Reply + 'static) {
        self.host.borrow_mut().tamper = Some(Box::new(tamper));
    }

    /// The host lies once: to the request number `nth`, counted from 0,
    /// among those that `wanted` picks, it replies with what `lie` makes
    /// of the honest reply. The answer tells, once the lie is told, how
    /// many requests the host had received by then.
    fn lie(
        &mut self,
        wanted: fn(&Request) -> bool,
        nth: usize,
        mut lie: impl FnMut(Reply) -> Reply + 'static,
    ) -> Rc<Cell<Option<usize>>> {
        let told = Rc::new(Cell::new(None));
        let (mut seen, mut requests, at) = (0, self.requests(), Rc::clone(&told));
        self.tamper(move |request, reply| {
            requests += 1;
            let request = Request::parse(request).expect("a request of the device");
            if !wanted(&request) {
                return reply;
            }
            seen += 1;
            if seen != nth + 1 {
                return reply;
            }
            at.set(Some(requests));
            lie(reply)
        });
        told
    }

    /// What the guest receives.
    fn feed(&mut self, bytes: &[u8]) {
        self.host.borrow_mut().feed.extend(bytes);
    }

    /// Every message that the guest sent.
    fn sent(&self) -> Vec<Vec<u8>> {
        self.host.borrow().sent.clone()
    }

    /// How many requests the host has received.
    fn requests(&self) -> usize {
        self.host.borrow().requests.len()
    }

    /// The run has ended with `outcome`, and nothing runs any more:
    /// another call gives the same verdict, executes nothing and asks the
    /// host for nothing.
    #[track_caller]
    fn assert_ended(&mut self, outcome: Outcome) {
        let cpu = self.vm.cpu().clone();
        let (requests, exchanges) = (self.requests(), self.vm.platform().exchanges);
        let refusal = self.vm.refusal();
        for budget in [None, Some(0), Some(1), Some(1000)] {
            self.forget();
            assert_eq!(self.run(budget), outcome);
            assert_eq!(*self.vm.cpu(), cpu, "an instruction was executed");
            assert_eq!(self.requests(), requests, "the host was asked");
            assert_eq!(self.vm.platform().exchanges, exchanges);
            assert_eq!(self.vm.refusal(), refusal);
        }
    }
}

/// Is `request` the request of a page?
fn page(request: &Request) -> bool {
    matches!(request, Request::RequestPage { .. })
}

/// Is `request` the commit of a page?
fn commit(request: &Request) -> bool {
    matches!(request, Request::CommitPage { .. })
}

/// The scenarios of upstream's `test_vanadium.c`, with upstream's
/// programs: the streaming VM ends them as the flat machine does, with
/// the same cause and the same detail.
#[test]
fn the_programs_of_upstream_end_as_on_the_flat_machine() {
    use PagerError::{OutOfSection, ReadOnly};

    let cases: [(&[u32], Outcome, Option<PagerError>); 10] = [
        (&programs::OK, Outcome::Exit(programs::OK_EXIT), None),
        (
            &programs::REVERSE,
            Outcome::Exit(programs::REVERSE_EXIT),
            None,
        ),
        (&programs::RECV, Outcome::Exit(programs::RECV_EXIT), None),
        (
            &programs::OOB_STORE,
            Outcome::Trap(Trap::Store, ENTRY + 16),
            Some(OutOfSection),
        ),
        (
            &programs::OOB_LOAD,
            Outcome::Trap(Trap::Load, ENTRY + 8),
            Some(OutOfSection),
        ),
        (
            &programs::RO_WRITE,
            Outcome::Trap(Trap::Store, ENTRY + 8),
            Some(ReadOnly),
        ),
        (
            &programs::BAD_SYSCALL,
            Outcome::Trap(Trap::Syscall, programs::BAD_SYSCALL_NUMBER),
            None,
        ),
        (
            &programs::EVIL_SEND,
            Outcome::Trap(Trap::Buffer, ENTRY + 16),
            Some(OutOfSection),
        ),
        (
            &programs::ILLEGAL,
            Outcome::Trap(Trap::IllegalInstruction, 0xffff_ffff),
            None,
        ),
        (
            &programs::BREAK,
            Outcome::Trap(Trap::Breakpoint, ENTRY + 4),
            None,
        ),
    ];
    for (program, expected, refusal) in cases {
        let mut world: World = World::new(program);
        world.feed(programs::RECV_INPUT);
        assert_eq!(world.end(), expected);
        assert_eq!(world.vm.refusal(), refusal, "{expected:?}");
        assert_eq!(world.sent(), Vec::<Vec<u8>>::new());
        world.assert_ended(expected);
    }

    // The loop goes on for as long as it is given.
    let mut world: World = World::new(&programs::LOOP);
    assert_eq!(world.run(Some(1000)), Outcome::Running);
    assert_eq!(world.vm.cpu().pc, ENTRY);
    assert_eq!(world.run(Some(1000)), Outcome::Running);
}

/// A guest that uses more pages than the caches hold, of the three
/// sections, ends as it must, whatever the sizes of the caches: pages are
/// committed to the host and asked for again on the way.
#[test]
fn a_guest_runs_in_more_pages_than_the_caches_hold() {
    fn run<const C: usize, const S: usize, const D: usize>() -> (usize, usize) {
        let mut world: World<C, S, D> = World::new(&WALK);
        assert_eq!(world.end(), Outcome::Exit(WALK_EXIT));
        assert_eq!(world.sent(), [WALK_EXIT.to_le_bytes()]);
        world.assert_ended(Outcome::Exit(WALK_EXIT));
        world.host.borrow().traffic()
    }

    // With room for every page, the host is asked for what the package
    // has: the page of the code and two of the data. The 14 others of
    // the data and the one of the stack are new: each is committed when
    // it is made, and never again.
    assert_eq!(run::<2, 2, 16>(), (3, 15));
    // 16 pages of data through 4 slots: while the guest fills them, 12
    // make room for the next one and are committed as they are then;
    // while it reads them back, at least 12 are asked for again.
    let (pages, commits) = run::<4, 4, 4>();
    assert!(pages >= 3 + 12, "{pages} pages");
    assert!(commits >= 15 + 12, "{commits} commits");
    // With one slot a cache, every page makes room for the next one.
    let (pages, commits) = run::<1, 1, 1>();
    assert!(pages >= 3 + 15, "{pages} pages");
    assert!(commits >= 15 + 15, "{commits} commits");
}

/// What the guest sends and receives goes through its pages: buffers
/// across the ends of pages, in pages that the guest has not touched and
/// that the host does not have.
#[test]
fn a_guest_echoes_what_it_receives() {
    let mut rng = Rng(0xec40);
    for len in [0, 1, 299, 300, 301, 600, 1000, 1700] {
        let input = rng.bytes(len);
        let mut world: World = World::new(&ECHO);
        world.feed(&input);
        assert_eq!(world.end(), Outcome::Exit(len as u32));
        assert_eq!(world.sent().concat(), input);
        let chunks: Vec<usize> = world.sent().iter().map(Vec::len).collect();
        assert!(
            chunks
                .iter()
                .all(|chunk| *chunk == 300 || *chunk == len % 300)
        );
        assert_eq!(chunks.len(), len.div_ceil(300));
    }
}

/// Every refusal that a guest can bring on itself stops it, with the
/// cause of the access that was refused: the fetch, the load, the store,
/// the buffer of a call, the call.
#[test]
fn what_the_pager_refuses_the_guest_stops_it() {
    use crate::cpu::Width::{Half, Word};
    use PagerError::{NotExecutable, OutOfSection, PageBoundary, ReadOnly, TooLong};

    let jump = |to: u32| [&asm::li(T1, to)[..], &[asm::jalr(0, T1, 0)]].concat();
    let access = |addr: u32, inst: u32| [&asm::li(T1, addr)[..], &[inst]].concat();
    // The address after the `ecall` of `asm::syscall`, and after the
    // access of `access`.
    let (after_call, after_access) = (ENTRY + 7 * 4, ENTRY + 3 * 4);

    let cases: Vec<(Vec<u32>, Outcome, PagerError)> = Vec::from([
        // An instruction outside the code: in the data, in no section,
        // right after the code.
        (
            jump(0x2_0000),
            Outcome::Trap(Trap::Fetch, 0x2_0000),
            NotExecutable,
        ),
        (jump(0), Outcome::Trap(Trap::Fetch, 0), NotExecutable),
        (
            jump(LAYOUT.code.end),
            Outcome::Trap(Trap::Fetch, LAYOUT.code.end),
            NotExecutable,
        ),
        // A load and a store in no section, across two pages, and a
        // store to the code.
        (
            access(0x2_1000, asm::load(Word, A0, T1, 0)),
            Outcome::Trap(Trap::Load, after_access),
            OutOfSection,
        ),
        (
            access(0x2_00fe, asm::load(Word, A0, T1, 0)),
            Outcome::Trap(Trap::Load, after_access),
            PageBoundary,
        ),
        (
            access(0x3000_0000, asm::store(Word, A0, T1, 0)),
            Outcome::Trap(Trap::Store, after_access),
            OutOfSection,
        ),
        (
            access(0x7fff_f0ff, asm::store(Half, A0, T1, 0)),
            Outcome::Trap(Trap::Store, after_access),
            PageBoundary,
        ),
        (
            access(ENTRY + 0x100, asm::store(Word, A0, T1, 0)),
            Outcome::Trap(Trap::Store, after_access),
            ReadOnly,
        ),
        // The buffer of a call: sent from no section and across the end
        // of the data, reversed in the code and across the end of the
        // stack.
        (
            asm::syscall(number::SEND, 0x4000_0000, 16),
            Outcome::Trap(Trap::Buffer, after_call),
            OutOfSection,
        ),
        (
            asm::syscall(number::SEND, 0x2_0ff0, 17),
            Outcome::Trap(Trap::Buffer, after_call),
            OutOfSection,
        ),
        (
            asm::syscall(number::REVERSE, ENTRY, 8),
            Outcome::Trap(Trap::Buffer, after_call),
            ReadOnly,
        ),
        (
            asm::syscall(number::REVERSE, 0x7fff_fffc, 8),
            Outcome::Trap(Trap::Buffer, after_call),
            OutOfSection,
        ),
        // A call that asks for too much: one byte more than a message
        // holds.
        (
            asm::syscall(number::SEND, 0x2_0000, 513),
            Outcome::Trap(Trap::Syscall, number::SEND),
            TooLong,
        ),
    ]);
    for (program, expected, refusal) in cases {
        let mut world: World = World::new(&program);
        assert_eq!(world.end(), expected, "{refusal:?}");
        assert_eq!(world.vm.refusal(), Some(refusal), "{expected:?}");
        assert_eq!(world.sent(), Vec::<Vec<u8>>::new());
        world.assert_ended(expected);
    }
}

/// A send of exactly what a message holds is sent, from the code as from
/// the data: the guest may read what it runs.
#[test]
fn the_longest_message_is_sent() {
    for from in [0x2_0080, ENTRY + 0x80] {
        let program = [asm::syscall(number::SEND, from, 512), asm::exit_a0()].concat();
        let mut world: World = World::new(&program);
        // The send answers 1.
        assert_eq!(world.end(), Outcome::Exit(1));
        // What the package has there: nothing above its `bss`.
        let package = |addr: u32| match addr {
            0x2_0200.. => 0,
            addr => host::content(addr),
        };
        let expected: Vec<u8> = (from..from + 512).map(package).collect();
        assert_eq!(world.sent(), [expected]);
    }
}

/// A receive into memory that the guest may not write is not a reason to
/// stop it: as upstream, it is told that it received nothing, and goes
/// on. The bytes before the page that is refused are written.
#[test]
fn a_refused_receive_is_an_empty_one() {
    for (addr, size) in [
        // In the code, in no section, after the data, across its end.
        (ENTRY + 0x200, 4),
        (0x5000_0000, 4),
        (0x2_1000, 1),
        (0x2_0ffe, 4),
    ] {
        let program = [
            asm::syscall(number::RECV, addr, size),
            // What the call answered, in the high half of the code, with
            // the byte at 0x20ffe in the low half.
            Vec::from([asm::i_type(8, A0, 1, A0, 0x13)]), // slli a0, a0, 8
            Vec::from(asm::li(T1, 0x2_0ffe)),
            Vec::from([asm::load(crate::cpu::Width::Byte, A1, T1, 0)]),
            Vec::from([asm::r_type(0, A1, A0, 0, A0)]), // add a0, a0, a1
            asm::exit_a0(),
        ]
        .concat();
        let mut world: World = World::new(&program);
        world.feed(b"WXYZ");
        let written = if addr == 0x2_0ffe { u32::from(b'W') } else { 0 };
        assert_eq!(world.end(), Outcome::Exit(written), "{addr:#x}");
        // The host gave the bytes: they are lost.
        assert_eq!(world.host.borrow().feed.len(), 4 - size as usize);
    }
}

/// The host is told of an exit when the guest exits, once, and it is the
/// last thing it is told; a guest that is stopped tells it nothing.
/// [`World::run_with`] checks it for every run of these tests: here is
/// what goes on the wire.
#[test]
fn the_host_is_told_of_an_exit_and_of_nothing_else() {
    let mut world: World = World::new(&asm::exit(0xdead_beef));
    assert_eq!(world.end(), Outcome::Exit(0xdead_beef));
    let requests = world.host.borrow().requests.clone();
    // The manifest, the page of the code, the exit.
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2], [0x01, 0x65, 0xef, 0xbe, 0xad, 0xde]);

    let mut world: World = World::new(&[asm::EBREAK]);
    assert_eq!(world.end(), Outcome::Trap(Trap::Breakpoint, ENTRY + 4));
    // The manifest and the page of the code.
    assert_eq!(world.requests(), 2);
}

/// The exit request is sent for the exit that the halt state holds, and
/// for nothing else: an exit call on a guest that was stopped, or that
/// has exited, or that was never started, tells the host nothing.
#[test]
fn an_exit_that_is_not_latched_tells_the_host_nothing() {
    // Stopped.
    let mut world: World = World::new(&[asm::EBREAK]);
    let stopped = world.end();
    let requests = world.requests();
    Machine::exit(&mut world.vm.machine, 0);
    Machine::exit(&mut world.vm.machine, ENTRY + 4);
    assert_eq!(world.requests(), requests);
    world.assert_ended(stopped);

    // Exited: with another code, and with the same one again.
    let mut world: World = World::new(&asm::exit(7));
    assert_eq!(world.end(), Outcome::Exit(7));
    let requests = world.requests();
    Machine::exit(&mut world.vm.machine, 8);
    assert_eq!(world.requests(), requests);
    assert_eq!(world.host.borrow().exit, Some(7));
    world.assert_ended(Outcome::Exit(7));

    // Not started.
    let mut world: World = World::unstarted(&asm::exit(7));
    Machine::exit(&mut world.vm.machine, 7);
    assert_eq!(world.requests(), 0);
    assert_eq!(world.end(), Outcome::NotStarted);
}

/// The embedder can tell the host of a fatal error; the VM does not.
#[test]
fn a_fatal_error_is_reported_on_request() {
    let mut world: World = World::new(&[asm::EBREAK]);
    let stopped = world.end();
    assert_eq!(world.vm.report_fatal(), Ok(()));
    let host = world.host.borrow();
    assert_eq!(host.fatal, 1);
    assert_eq!(host.requests.last().unwrap(), &[0x01, 0x66]);
    drop(host);
    assert_eq!(
        world.vm.halt().verdict(&mut FlowSig::new()).outcome(),
        stopped
    );

    // Without a host to tell.
    let mut vm: Box<Vm<TestPlatform>> = Box::new(Vm::new(TestPlatform::new()));
    assert_eq!(vm.report_fatal(), Err(PagerError::Transport));
}

/// A VM that is not started runs nothing, and one whose start was
/// refused is not started: the host is asked for the manifest, and for
/// nothing after it.
#[test]
fn nothing_runs_before_an_accepted_start() {
    let mut world: World = World::unstarted(&programs::OK);
    assert_eq!(world.end(), Outcome::NotStarted);
    assert_eq!(world.requests(), 0);
    assert_eq!(*world.vm.cpu(), Cpu::new());

    // A signature of something else, then a host that does not answer,
    // then one whose manifest is not the one that was signed.
    world.forget();
    assert_eq!(world.start_with(&[0; 32]), Err(PagerError::Signature));
    assert_eq!(world.requests(), 1);
    assert_eq!(world.end(), Outcome::NotStarted);
    assert_eq!(world.requests(), 1);
    assert_eq!(*world.vm.cpu(), Cpu::new());

    world.forget();
    world.tamper(|_, _| Err(crate::platform::TransportError));
    assert_eq!(world.start(), Err(PagerError::Transport));
    assert_eq!(world.end(), Outcome::NotStarted);

    world.forget();
    world.tamper(|_, reply| {
        let mut reply = reply?;
        reply[40] ^= 1;
        Ok(reply)
    });
    assert_eq!(world.start(), Err(PagerError::Signature));
    assert_eq!(world.end(), Outcome::NotStarted);
    assert_eq!(world.requests(), 3);

    // A refusal leaves a VM that can still be started.
    world.forget();
    world.host.borrow_mut().tamper = None;
    assert!(world.start().is_ok());
    assert_eq!(world.end(), Outcome::Exit(programs::OK_EXIT));
}

/// The start of the VM gives what the start of its pager gives: which
/// application was accepted, as the signed manifest names it. The VM is
/// no larger for it, and its pager says where it is.
#[test]
fn the_start_says_which_application_runs() {
    let mut world: World = World::unstarted(&programs::OK);
    assert_eq!(world.vm.pager().state(), PagerState::NotStarted);
    assert!(world.vm.pager().tree().is_none());

    let manifest = world.host.borrow().manifest.clone();
    let start = world.start().expect("an honest start");
    assert_eq!(start.name(), &manifest.name);
    assert_eq!(start.version(), &manifest.version);
    assert_eq!(start.app_hash(), &manifest.app_hash);
    assert_eq!(start.pc(), world.vm.cpu().pc);
    assert_eq!(start.sp(), world.vm.cpu().regs[crate::cpu::reg::SP]);
    assert_eq!(world.vm.pager().state(), PagerState::Running);
    assert!(world.vm.pager().tree().is_some());

    assert_eq!(world.end(), Outcome::Exit(programs::OK_EXIT));
    world.vm.reset();
    assert_eq!(world.vm.pager().state(), PagerState::NotStarted);
    assert!(world.vm.pager().tree().is_none());
}

/// The start sets the processor as upstream does: the entry point and
/// the stack pointer of the application, every other register at zero.
#[test]
fn the_start_sets_the_processor() {
    let mut world: World = World::new(&programs::OK);
    let mut expected = Cpu::new();
    expected.pc = ENTRY;
    expected.regs[crate::cpu::reg::SP] = 0x7fff_fff0;
    assert_eq!(*world.vm.cpu(), expected);
    // No instruction was asked for yet: the manifest only.
    assert_eq!(world.requests(), 1);
    assert_eq!(world.run(Some(0)), Outcome::Running);
    assert_eq!(world.requests(), 1);
}

/// A VM starts once: a second start is refused, while the guest runs as
/// after its end, and changes nothing.
#[test]
fn a_second_start_is_refused() {
    let mut world: World = World::new(&COUNT);
    assert_eq!(world.run(Some(10)), Outcome::Running);
    let cpu = world.vm.cpu().clone();
    let requests = world.requests();

    assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
    assert_eq!(*world.vm.cpu(), cpu);
    assert_eq!(world.requests(), requests);
    // The guest goes on where it was.
    assert_eq!(world.run(Some(10)), Outcome::Running);
    assert_eq!(world.vm.cpu().regs[A0], 10);

    let mut world: World = World::new(&programs::OK);
    assert_eq!(world.end(), Outcome::Exit(programs::OK_EXIT));
    assert_eq!(world.start(), Err(PagerError::AlreadyStarted));
    world.assert_ended(Outcome::Exit(programs::OK_EXIT));
}

/// A reset makes a VM that was never started, whatever it was: one that
/// runs, one that has exited, one that was stopped. It can then be
/// started again, on the application as the host has it.
#[test]
fn a_reset_vm_was_never_started() {
    let run_to: [(&[u32], Option<u32>, Outcome); 3] = [
        (&COUNT, Some(100), Outcome::Running),
        (&WALK, None, Outcome::Exit(WALK_EXIT)),
        (
            &programs::OOB_STORE,
            None,
            Outcome::Trap(Trap::Store, ENTRY + 16),
        ),
    ];
    for (program, budget, outcome) in run_to {
        let mut world: World = World::new(program);
        assert_eq!(world.run(budget), outcome);
        let requests = world.requests();

        world.vm.reset();
        world.forget();
        assert_eq!(*world.vm.cpu(), Cpu::new());
        assert_eq!(world.vm.refusal(), None);
        // Nothing was committed, and the host was told nothing.
        assert_eq!(world.requests(), requests);
        // The exit that the host was told of is of the run before.
        world.host.borrow_mut().exit = None;
        world.host.borrow_mut().requests.clear();
        assert_eq!(world.end(), Outcome::NotStarted);
        assert_eq!(world.requests(), 0);
        // The pager serves nothing: its keys are gone.
        let machine = &mut world.vm.machine;
        assert_eq!(
            machine.pager.fetch(&mut machine.platform, ENTRY),
            Err(PagerError::NotStarted)
        );

        // The host starts the application again: it runs from its entry
        // point.
        *world.host.borrow_mut() = package(&WALK);
        world.forget();
        assert!(world.start().is_ok());
        assert_eq!(world.end(), Outcome::Exit(WALK_EXIT));
    }
}

/// A budget is a number of instructions: the run stops when it is spent,
/// with nothing lost, and the next call goes on.
#[test]
fn a_budget_is_a_number_of_instructions() {
    let mut world: World = World::new(&COUNT);
    let mut executed = 0;
    for budget in [0, 1, 1, 2, 5, 0, 100, 1001] {
        assert_eq!(world.run(Some(budget)), Outcome::Running);
        executed += budget;
        // Two instructions a round, the count first.
        assert_eq!(world.vm.cpu().regs[A0], executed.div_ceil(2));
        assert_eq!(world.vm.cpu().pc, ENTRY + 4 * (executed % 2));
    }
    // The page of the code was asked for once.
    assert_eq!(world.requests(), 2);

    // The instruction that ends the run is within the budget or not.
    let program = asm::exit(5);
    let length = program.len() as u32;
    let mut world: World = World::new(&program);
    assert_eq!(world.run(Some(length - 1)), Outcome::Running);
    assert_eq!(world.run(Some(1)), Outcome::Exit(5));

    let mut world: World = World::new(&program);
    assert_eq!(world.run(Some(length)), Outcome::Exit(5));

    let mut world: World = World::new(&program);
    assert_eq!(world.run(Some(u32::MAX)), Outcome::Exit(5));
}

/// A run in slices is the run: the same end, the same processor, the same
/// requests to the host, byte for byte, and the same bytes sent.
#[test]
fn a_run_in_slices_is_the_run() {
    let programs: [(&[u32], &[u8]); 4] = [
        (&WALK, b""),
        (&ECHO, &[0x5a; 700]),
        (&programs::REVERSE, b""),
        (&programs::EVIL_SEND, b""),
    ];
    let mut rng = Rng(0x51ce);
    for (program, input) in programs {
        let mut whole: World = World::new(program);
        whole.feed(input);
        let expected = whole.end();
        assert_ne!(expected, Outcome::Running);

        for slice in [1, 2, 3, 7, 64, 0] {
            let mut world: World = World::new(program);
            world.feed(input);
            let outcome = loop {
                // A slice of 0 instructions here is one of any length.
                let budget = match slice {
                    0 => rng.below(40) as u32,
                    slice => slice,
                };
                match world.run(Some(budget)) {
                    Outcome::Running => {}
                    outcome => break outcome,
                }
            };
            assert_eq!(outcome, expected);
            assert_eq!(world.vm.cpu(), whole.vm.cpu());
            assert_eq!(world.vm.refusal(), whole.vm.refusal());
            assert_eq!(world.host.borrow().requests, whole.host.borrow().requests);
            assert_eq!(world.sent(), whole.sent());
        }
    }
}

/// The text of a debug call goes to the platform in a build with the
/// `debug` feature, call after call, and nowhere in a build without it:
/// the guest runs the same in both.
#[test]
fn the_text_of_a_debug_call_goes_to_the_platform() {
    // The guest prints 8 bytes of its own code, then 3, then nothing.
    let program = [
        asm::syscall(number::DEBUG, ENTRY, 8),
        asm::syscall(number::DEBUG, ENTRY + 1, 3),
        asm::syscall(number::DEBUG, ENTRY, 0),
        asm::exit(5),
    ]
    .concat();
    let code: Vec<u8> = program.iter().flat_map(|word| word.to_le_bytes()).collect();

    let mut world = World::<4, 4, 4>::new(&program);
    assert_eq!(world.end(), Outcome::Exit(5));
    let text = &world.vm.platform().debug;
    if cfg!(feature = "debug") {
        assert_eq!(text[..], [&code[..8], &code[1..4]].concat());
    } else {
        assert_eq!(text[..], []);
    }

    // A text that the pager refuses stops the guest where the text is
    // read, which is in a build with the feature: nothing of it is
    // printed. Without the feature the call reads nothing.
    let program = [asm::syscall(number::DEBUG, 0x4000_0000, 4), asm::exit(6)].concat();
    let mut world = World::<4, 4, 4>::new(&program);
    let end = world.end();
    if cfg!(feature = "debug") {
        // The detail is the address after the call: 7 instructions.
        assert_eq!(end, Outcome::Trap(Trap::Buffer, ENTRY + 7 * 4));
        assert_eq!(world.vm.refusal(), Some(PagerError::OutOfSection));
    } else {
        assert_eq!(end, Outcome::Exit(6));
        assert_eq!(world.vm.refusal(), None);
    }
    assert_eq!(world.vm.platform().debug[..], []);
}

/// The calls of the guest are those of the table that the embedder gives:
/// its own calls, which reach the platform and the memory of the guest,
/// and none that it leaves out.
#[test]
fn the_calls_are_those_of_the_table() {
    use crate::platform::Platform;

    /// 8 random bytes of the device, at `a0`.
    fn random(machine: &mut Paged<TestPlatform>, cpu: &mut Cpu) -> Result<(), Trap> {
        let mut bytes = [0; 8];
        machine.platform_mut().random(&mut bytes);
        machine.write_guest(cpu.regs[A0], &bytes)
    }

    /// Fails without a word to the machine.
    fn fail(_: &mut Paged<TestPlatform>, _: &mut Cpu) -> Result<(), Trap> {
        Err(Trap::Syscall)
    }

    /// Says that the guest exited, and does not make it exit.
    fn pretend(_: &mut Paged<TestPlatform>, _: &mut Cpu) -> Result<(), Trap> {
        Err(Trap::Exit)
    }

    let table: [Syscall<Paged<TestPlatform>>; 5] = [
        Syscall::new(number::EXIT, ecall::exit),
        Syscall::new(number::SEND, ecall::send),
        Syscall::new(100, random),
        Syscall::new(101, fail),
        Syscall::new(102, pretend),
    ];

    // The bytes that the device draws after those of the keys.
    let mut platform = TestPlatform::new();
    let mut drawn = [0; 72];
    platform.random(&mut drawn);
    let expected = drawn[64..].to_vec();

    let draw_and_send = [
        asm::syscall(100, 0x2_00fc, 0),
        asm::syscall(number::SEND, 0x2_00fc, 8),
        asm::exit(3),
    ]
    .concat();
    let mut world: World = World::new(&draw_and_send);
    assert_eq!(world.run_with(&table, None), Outcome::Exit(3));
    assert_eq!(world.sent(), [expected]);
    assert_eq!(world.vm.platform().exchanges, world.requests());

    // Into the code: the buffer is refused.
    let mut world: World = World::new(&asm::syscall(100, ENTRY, 0));
    let stopped = Outcome::Trap(Trap::Buffer, ENTRY + 28);
    assert_eq!(world.run_with(&table, None), stopped);
    assert_eq!(world.vm.refusal(), Some(PagerError::ReadOnly));

    // A call that fails stops the guest, with its number; and a handler
    // cannot make an exit of a failure.
    for call in [101, 102] {
        let mut world: World = World::new(&asm::syscall(call, 0, 0));
        let stopped = Outcome::Trap(Trap::Syscall, call);
        assert_eq!(world.run_with(&table, None), stopped);
        assert_eq!(world.vm.refusal(), None);
    }

    // A call of upstream that this table does not have, and the exit
    // call with no table at all.
    let mut world: World = World::new(&programs::RECV);
    let stopped = Outcome::Trap(Trap::Syscall, number::RECV);
    assert_eq!(world.run_with(&table, None), stopped);

    let mut world: World = World::new(&asm::exit(0));
    let stopped = Outcome::Trap(Trap::Syscall, number::EXIT);
    assert_eq!(world.run_with(&[], None), stopped);
    world.assert_ended(stopped);
}

/// A VM says nothing of what it holds when it is printed.
#[test]
fn a_vm_is_printed_without_its_content() {
    let world: World = World::new(&programs::OK);
    assert_eq!(format!("{:?}", world.vm), "Vm { .. }");
    assert_eq!(format!("{:?}", world.vm.machine), "Paged { .. }");
}

/// The sizes that the documentation of the module gives.
#[test]
fn a_vm_is_as_large_as_documented() {
    use core::mem::size_of;

    assert_eq!(size_of::<Vm<()>>(), 5072);
    assert_eq!(size_of::<Vm<(), 1, 1, 1>>(), 2624);
    assert_eq!(size_of::<Pager>(), 4896);
    assert_eq!(size_of::<Cpu>(), 132);
    assert_eq!(size_of::<Halt>(), 24);
}
