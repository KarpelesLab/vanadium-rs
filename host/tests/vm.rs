// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The streaming VM against the page server: a whole device and a whole
//! host, in one process.
//!
//! * Upstream's applications run as on upstream's VM: the allocation
//!   application of `test_stream.c` to its end, with upstream's traffic,
//!   and the two sessions that upstream's VM recorded in `host/testdata/`
//!   request for request, byte for byte.
//! * A host that lies does not get a guest to exit with anything but its
//!   own result: the two hosts of upstream's `test_tamper.c`, then every
//!   exchange of a run changed in turn, in several ways.
//! * What a guest sends and receives goes through its pages, and a run in
//!   slices is the run.
//!
//! The guests that are not upstream's are assembled here, one instruction
//! a word.

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Once;

use common::{Answer, Event, PackageData, Trace, flip_first_page, replay_first_commit, testdata};
use glitchshield::{FlowSig, GsBool, Sealed};
use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{Cpu, Trap};
use vanadium_rs::ecall::Syscall;
use vanadium_rs::halt::{Outcome, Verdict};
use vanadium_rs::pager::PagerError;
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};
use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
use vanadium_rs::wire::Request;
use vanadium_rs_host::package::{AppSpec, Package};
use vanadium_rs_host::platform::{SoftwarePlatform, Transport};
use vanadium_rs_host::server::PageServer;

/// What the embedder of these tests releases on a clean exit: sealed
/// under a start that was accepted, then an exit.
const GRANTED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x600d_600d);

/// Where the code of the guests of these tests starts, and their data.
const CODE: u32 = 0x1_0000;
const DATA: u32 = 0x2_0000;

/// Writes its number to each of the 8 pages of its data, which is more
/// pages than a cache has slots, reads them back through the stack, adds
/// the word that the package has at the start of the data, sends the sum
/// and exits with it.
const WALK: [u32; 28] = [
    0x0002_0337, // lui  t1, 0x20           t1 = 0x20000: the data
    0x0002_13b7, // lui  t2, 0x21
    0x8003_8393, // addi t2, t2, -0x800     t2 = 0x20800: its end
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
    0x0003_2683, // lw   a3, 0(t1)          what the package has there
    0x00d5_0533, // add  a0, a0, a3
    0x00a3_2423, // sw   a0, 8(t1)          the result, to send
    0x0005_0413, // addi s0, a0, 0          and to exit with
    0x0083_0513, // addi a0, t1, 8
    0x0040_0593, // addi a1, x0, 4
    0x0140_0293, // addi t0, x0, 20         send
    0x0000_0073, // ecall
    0x0004_0513, // addi a0, s0, 0
    0x0020_0293, // addi t0, x0, 2          exit
    0x0000_0073, // ecall
];

/// The word that the package of [`WALK`] has at the start of its data,
/// and what the guest exits with: that word and 1 + 2 + … + 8.
const WALK_WORD: u32 = 0x5a00_0000;
const WALK_EXIT: u32 = WALK_WORD + 36;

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

/// A detection of the `glitchshield` crate fails the test that it is in.
fn panic_on_glitch() {
    static REGISTERED: Once = Once::new();
    REGISTERED
        .call_once(|| glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}")));
}

/// The package of a guest of these tests: its code, one page of data
/// that starts with `word`, and a heap of `heap` pages after it.
fn package(name: &str, code: &[u32], word: u32, heap: u32) -> Package {
    let mut bytes: Vec<u8> = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    bytes.resize(bytes.len().next_multiple_of(PAGE_SIZE), 0);
    let mut data = [0xd7; PAGE_SIZE];
    data[..4].copy_from_slice(&word.to_le_bytes());
    let spec = AppSpec {
        name: Some(name),
        version: None,
        entry_point: CODE,
        code_start: CODE,
        code: &bytes,
        data_start: DATA,
        data: &data,
        stack_start: 0x7fff_0000,
        stack_end: 0x8000_0000,
        heap_size: heap * PAGE_SIZE as u32,
    };
    Package::build(&spec).expect("a specification that the packager accepts")
}

/// The package of an application of upstream, built here from the
/// specification of the test data.
fn upstream(id: &str) -> (PackageData, Package) {
    let data = PackageData::load(&testdata(), id);
    let package = data.build();
    assert_eq!(package.signature()[..], data.signature[..]);
    (data, package)
}

/// The page server, and every exchange that it answered: the request,
/// the size of the buffer for the reply, and the reply if there was one.
struct Recorded {
    server: PageServer,
    exchanges: Vec<(Vec<u8>, usize, Option<Vec<u8>>)>,
}

impl Recorded {
    fn new(server: PageServer) -> Self {
        Self {
            server,
            exchanges: Vec::new(),
        }
    }
}

impl Transport for Recorded {
    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let answer = self.server.handle(request, response);
        let reply = answer.ok().map(|len| response[..len].to_vec());
        self.exchanges
            .push((request.to_vec(), response.len(), reply));
        answer
    }
}

/// The software platform, with the random bytes that
/// `host/tools/upstream/vectors.c` gave upstream's VM when it recorded
/// the sessions of `host/testdata/`: the keys of the run are then
/// upstream's, and with them every byte that the device encrypts and
/// authenticates.
struct Fixed<T> {
    platform: SoftwarePlatform<T>,
    state: u64,
}

impl<T: Transport> Fixed<T> {
    fn new(transport: T) -> Self {
        Self {
            platform: SoftwarePlatform::with_test_keys(transport),
            // "vanadium".
            state: 0x7661_6e61_6469_756d,
        }
    }
}

impl<T: Transport> Platform for Fixed<T> {
    fn sha256(&mut self, parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.sha256(parts)
    }

    fn hmac_sha256(&mut self, key: &[u8], parts: &[&[u8]]) -> [u8; SHA256_SIZE] {
        self.platform.hmac_sha256(key, parts)
    }

    fn aes256_cbc_encrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_encrypt(key, iv, page);
    }

    fn aes256_cbc_decrypt(
        &mut self,
        key: &[u8; AES256_KEY_SIZE],
        iv: &[u8; AES_BLOCK_SIZE],
        page: &mut [u8; PAGE_SIZE],
    ) {
        self.platform.aes256_cbc_decrypt(key, iv, page);
    }

    /// SplitMix64, one step a byte: `platform_random` of `vectors.c`.
    fn random(&mut self, buf: &mut [u8]) {
        for byte in buf {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *byte = ((z ^ (z >> 31)) >> 24) as u8;
        }
    }

    fn device_seed(&mut self, seed: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        self.platform.device_seed(seed)
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        self.platform.manifest_verify(manifest, signature)
    }

    fn exchange(&mut self, request: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.platform.exchange(request, response)
    }
}

/// The plain reading of a verdict, once its hardened answers and the flow
/// signature of the embedder have been checked against it: only an exit
/// says "exited", and only an exit after an accepted start releases
/// [`GRANTED`].
fn judge(verdict: &Verdict, flow: &FlowSig) -> Outcome {
    let outcome = verdict.outcome();
    match outcome {
        Outcome::Exit(code) => {
            assert_eq!(verdict.exited(), GsBool::TRUE);
            assert_eq!(verdict.exited_with(code), GsBool::TRUE);
            assert_eq!(verdict.exited_with(code ^ 1), GsBool::FALSE);
            assert_eq!(flow.unseal(GRANTED), 0x600d_600d);
        }
        Outcome::Trap(_, detail) => {
            assert_eq!(verdict.exited(), GsBool::FALSE);
            assert_eq!(verdict.exited_with(detail), GsBool::FALSE);
        }
        Outcome::Running | Outcome::NotStarted => {
            assert_eq!(verdict.exited(), GsBool::FALSE);
            assert_eq!(verdict.exited_with(0), GsBool::FALSE);
        }
    }
    outcome
}

/// Starts the application that the host of `vm` has and runs it to its
/// end, with upstream's calls: in one call, or in slices of `slice`
/// instructions. A VM whose start is refused runs nothing.
fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8], slice: Option<u32>) -> Outcome {
    panic_on_glitch();
    let mut flow = FlowSig::new();
    if vm.start(signature, &mut flow).is_err() {
        let verdict = vm.run(&Syscall::UPSTREAM, None, &mut FlowSig::new());
        assert_eq!(judge(&verdict, &flow), Outcome::NotStarted);
        assert_eq!(*vm.cpu(), Cpu::new());
        return Outcome::NotStarted;
    }
    loop {
        let verdict = vm.run(&Syscall::UPSTREAM, slice, &mut flow);
        match judge(&verdict, &flow) {
            Outcome::Running => assert!(slice.is_some(), "a run without a budget ends"),
            outcome => return outcome,
        }
    }
}

/// A device for the application that `server` has.
fn device(server: PageServer) -> Box<Vm<SoftwarePlatform<PageServer>>> {
    Box::new(Vm::new(SoftwarePlatform::with_test_keys(server)))
}

/// The run of `test_stream.c`: upstream's allocation application, with a
/// heap of 100 KiB, runs to its end, sends the checksum of its heap, and
/// the host sees upstream's traffic.
#[test]
fn the_allocation_application_runs_to_its_end() {
    let (data, package) = upstream("alloc100k");
    let mut vm = device(PageServer::new(package));

    assert_eq!(launch(&mut vm, &data.signature, None), Outcome::Exit(0));

    let server = vm.platform().transport();
    assert_eq!(server.exit_code(), Some(0));
    // The checksum that the guest computed over its heap, and that
    // test_stream.c expects.
    assert_eq!(server.sent(), 0x1683_3800_u32.to_le_bytes());
    assert_eq!(server.sent(), &data.spec.data[4..8]);
    // What upstream's VM asks of its host for this run.
    assert_eq!(server.page_requests(), 403);
    assert_eq!(server.page_commits(), 1198);
    assert_eq!(vm.platform().exchanges(), 1604);
    // The page of data and the 400 pages of the heap.
    assert_eq!(server.tree().len(), 401);
    assert_eq!(vm.refusal(), None);
}

/// Runs the application of the session `id` of `host/testdata/` as
/// upstream's VM was run to record it, with the same random bytes, and
/// compares every exchange with upstream's: the request, the size of the
/// buffer for the reply, and the reply.
fn the_exchanges_are_upstreams(id: &str, exchanges: usize) {
    let trace = Trace::load(&testdata().join(format!("trace-{id}.txt")));
    let (data, package) = upstream(&trace.package);
    let mut server = PageServer::new(package);
    // What the guest receives was given before the first exchange.
    let mut started = false;
    for event in &trace.events {
        match event {
            Event::Feed { taken, data } => {
                assert!(!started, "bytes given during the run");
                assert_eq!(server.feed(data), *taken);
            }
            Event::Exchange { .. } => started = true,
        }
    }

    let mut vm = Box::new(Vm::new(Fixed::new(Recorded::new(server))));
    let outcome = launch(&mut vm, &data.signature, None);

    let host = vm.platform().platform.transport();
    let upstream = trace.events.iter().filter_map(|event| match event {
        Event::Exchange {
            capacity,
            request,
            response,
            ..
        } => Some((request, *capacity, response)),
        Event::Feed { .. } => None,
    });
    let mut compared = 0;
    for (index, (here, upstream)) in host.exchanges.iter().zip(upstream).enumerate() {
        let (request, capacity, reply) = here;
        assert!(
            request == upstream.0,
            "request {index} is not upstream's:\n  upstream: {}\n  here:     {}",
            common::hex(upstream.0),
            common::hex(request),
        );
        assert_eq!(*capacity, upstream.1, "the reply buffer of request {index}");
        assert!(reply == upstream.2, "reply {index} is not upstream's");
        compared += 1;
    }
    // Every exchange of upstream's run, and no other.
    assert_eq!(compared, exchanges);
    assert_eq!(host.exchanges.len(), exchanges);
    assert_eq!(trace.exchanges().count(), exchanges);

    // The end is upstream's: `stream_run_app` returned the exit code.
    let exit = trace.exit.expect("upstream's guest exited");
    assert_eq!(outcome, Outcome::Exit(exit));
    assert_eq!(trace.verdict, Some(exit.cast_signed()));
    assert_eq!(host.server.exit_code(), trace.exit);
    assert_eq!(host.server.sent(), trace.sent);
    assert_eq!(host.server.page_requests(), trace.page_requests);
    assert_eq!(host.server.page_commits(), trace.page_commits);
}

/// The allocation application with a heap of 8 KiB: the 132 exchanges of
/// upstream's VM, byte for byte.
#[test]
fn the_exchanges_of_the_allocation_application_are_upstreams() {
    the_exchanges_are_upstreams("alloc8k", 132);
}

/// Upstream's echo guest, which receives 400 bytes and sends them back:
/// the 12 exchanges of upstream's VM, byte for byte.
#[test]
fn the_exchanges_of_the_echo_guest_are_upstreams() {
    the_exchanges_are_upstreams("echo", 12);
}

/// A tamper hook that does what `hook` does, and counts in `changed` the
/// replies that it changed.
fn counting(
    mut hook: impl FnMut(&[u8], &mut [u8], Answer) -> Answer + 'static,
    changed: Rc<Cell<usize>>,
) -> impl FnMut(&[u8], &mut [u8], Answer) -> Answer + 'static {
    move |request: &[u8], response: &mut [u8], honest: Answer| {
        let before = response.to_vec();
        let answer = hook(request, response, honest);
        if *response != before[..] || answer != honest {
            changed.set(changed.get() + 1);
        }
        answer
    }
}

/// The `flip` scenario of upstream's `test_tamper.c`: one bit of the
/// first page that is served is flipped. The page is the one of the
/// entry point: it is refused on its MAC, the guest does not execute
/// one instruction, and no exit reaches the host.
#[test]
fn a_flipped_page_is_refused_by_its_mac() {
    let (data, package) = upstream("alloc100k");
    let mut server = PageServer::new(package);
    let changed = Rc::new(Cell::new(0));
    server.set_tamper(counting(flip_first_page(), Rc::clone(&changed)));
    let mut vm = device(server);

    let outcome = launch(&mut vm, &data.signature, None);

    // The instruction at the entry point could not be fetched.
    assert_eq!(outcome, Outcome::Trap(Trap::Fetch, data.spec.entry_point));
    assert_eq!(vm.refusal(), Some(PagerError::Mac));
    assert_eq!(vm.cpu().pc, data.spec.entry_point);
    assert_eq!(changed.get(), 1);
    let server = vm.platform().transport();
    assert_eq!(server.exit_code(), None);
    assert!(server.sent().is_empty());
    // The manifest and the page: the device asked for nothing after it,
    // as upstream's.
    assert_eq!(vm.platform().exchanges(), 2);
}

/// The `replay` scenario of upstream's `test_tamper.c`: the first commit
/// of the first page of the heap is served again once the page has moved
/// on, with the honest proof of its current entry. The MAC is genuine:
/// the page is refused on the tree, the guest is stopped at the access
/// that needed it, and no exit reaches the host.
#[test]
fn a_replayed_page_is_refused_by_the_tree() {
    let (data, package) = upstream("alloc100k");
    // The first page of the heap, as in upstream's test.
    let target = package.manifest().bss;
    assert_eq!(target, 0x2_0100);
    let mut server = PageServer::new(package);
    let changed = Rc::new(Cell::new(0));
    server.set_tamper(counting(replay_first_commit(target), Rc::clone(&changed)));
    let mut vm = Box::new(Vm::new(SoftwarePlatform::with_test_keys(Recorded::new(
        server,
    ))));

    let outcome = launch(&mut vm, &data.signature, None);

    // The guest was reading its heap back: the load is refused, and the
    // detail is the address after it, in the code.
    let Outcome::Trap(Trap::Load, after) = outcome else {
        panic!("{outcome:?}");
    };
    assert!((data.spec.code_start..data.spec.code_start + 256).contains(&after));
    assert_eq!(vm.cpu().pc, after);
    assert_eq!(vm.refusal(), Some(PagerError::Proof));
    assert_eq!(changed.get(), 1);
    let host = vm.platform().transport();
    assert_eq!(host.server.exit_code(), None);
    assert!(host.server.sent().is_empty());
    // The stale page was the last thing that the device asked for.
    let (last, _, _) = host.exchanges.last().unwrap();
    assert_eq!(
        Request::parse(last),
        Ok(Request::RequestPage { addr: target })
    );
}

/// How a host lies at one exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lie {
    /// One bit of the reply is flipped: the first one.
    FlipFirst,
    /// One bit of the reply is flipped: one of its middle byte.
    FlipMiddle,
    /// One bit of the reply is flipped: the last one.
    FlipLast,
    /// The reply loses its last byte.
    Shorter,
    /// The reply loses its second half.
    Half,
    /// The reply is the last one that the host gave to the same request,
    /// when the honest one is no more that one.
    Stale,
    /// The reply is the last one that the host gave to another request.
    Other,
    /// The exchange fails.
    Fail,
}

impl Lie {
    const ALL: [Self; 8] = [
        Self::FlipFirst,
        Self::FlipMiddle,
        Self::FlipLast,
        Self::Shorter,
        Self::Half,
        Self::Stale,
        Self::Other,
        Self::Fail,
    ];

    /// The reply of a host that lies this way: `None` for a failed
    /// exchange. `earlier` is every exchange before this one. If the lie
    /// cannot be told here, the reply is the honest one.
    fn tell(
        self,
        request: &[u8],
        honest: Option<Vec<u8>>,
        earlier: &[(Vec<u8>, Option<Vec<u8>>)],
    ) -> Option<Vec<u8>> {
        let flip = |reply: Option<Vec<u8>>, bit: fn(usize) -> usize| {
            let mut reply = reply?;
            if !reply.is_empty() {
                let bit = bit(reply.len() * 8);
                reply[bit / 8] ^= 1 << (bit % 8);
            }
            Some(reply)
        };
        let cut = |reply: Option<Vec<u8>>, len: fn(usize) -> usize| {
            let mut reply = reply?;
            reply.truncate(len(reply.len()));
            Some(reply)
        };
        let mut before = earlier.iter().rev();
        match self {
            Self::FlipFirst => flip(honest, |_| 0),
            Self::FlipMiddle => flip(honest, |bits| bits / 2),
            Self::FlipLast => flip(honest, |bits| bits - 1),
            Self::Shorter => cut(honest, |len| len.saturating_sub(1)),
            Self::Half => cut(honest, |len| len / 2),
            Self::Stale => before
                .find(|(asked, reply)| asked == request && *reply != honest)
                .map_or(honest.clone(), |(_, reply)| reply.clone()),
            Self::Other => before
                .find(|(asked, reply)| asked != request && *reply != honest)
                .map_or(honest.clone(), |(_, reply)| reply.clone()),
            Self::Fail => None,
        }
    }
}

/// What a host that lies at one exchange did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    /// The run ended before the exchange.
    Nothing,
    /// The lie could not be told there: the reply was the honest one.
    Truth,
    /// The reply to the exit request was not the honest one: the device
    /// does not read it.
    LieAfterTheEnd,
    /// The reply was not the honest one.
    Lie,
}

/// A run, as its host and its embedder see it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Run {
    outcome: Outcome,
    /// The exit code that the host was told.
    exit: Option<u32>,
    sent: Vec<u8>,
    exchanges: u64,
}

/// Runs the application of `package` on a host that tells `lie` at its
/// exchange number `index`, counted from the manifest, and is honest
/// otherwise.
fn run_with_a_lie(package: &Package, index: usize, lie: Lie) -> (Run, Told, Option<PagerError>) {
    let mut server = PageServer::new(package.clone());
    let signature = *server.signature();
    let told = Rc::new(Cell::new(Told::Nothing));
    let (mut earlier, said) = (Vec::new(), Rc::clone(&told));
    server.set_tamper(move |request, response, honest| {
        let reply = honest.ok().map(|len| response[..len].to_vec());
        if earlier.len() != index {
            earlier.push((request.to_vec(), reply));
            return honest;
        }
        let lied = lie.tell(request, reply.clone(), &earlier);
        earlier.push((request.to_vec(), reply.clone()));
        let exit = matches!(Request::parse(request), Ok(Request::Exit { .. }));
        said.set(match (lied == reply, exit) {
            (true, _) => Told::Truth,
            (false, true) => Told::LieAfterTheEnd,
            (false, false) => Told::Lie,
        });
        match lied {
            Some(lied) => {
                response[..lied.len()].copy_from_slice(&lied);
                Ok(lied.len())
            }
            None => Err(TransportError),
        }
    });

    let mut vm = device(server);
    let outcome = launch(&mut vm, &signature, None);
    let server = vm.platform().transport();
    let run = Run {
        outcome,
        exit: server.exit_code(),
        sent: server.sent().to_vec(),
        exchanges: vm.platform().exchanges(),
    };
    (run, told.get(), vm.refusal())
}

/// The refusals that a guest brings on itself: every other one says
/// that the host did not serve the device as it must.
fn of_the_guest(refusal: PagerError) -> bool {
    matches!(
        refusal,
        PagerError::OutOfSection
            | PagerError::ReadOnly
            | PagerError::NotExecutable
            | PagerError::PageBoundary
            | PagerError::Misaligned
            | PagerError::TooLong
    )
}

/// Runs the application of `package` once for each of `lies` at each
/// exchange of its honest run, and checks what a host that lies gets:
///
/// * the run ends exactly as the honest one, with the same exit code and
///   the same bytes sent: only if the reply was the honest one after
///   all, or the reply to the exit request, which the device does not
///   read;
/// * or the guest is stopped at that exchange, for a reason that names
///   the host, the device asks for nothing more, and no exit reaches the
///   host.
///
/// It never exits with another result. Returns how many lies were told,
/// and how many exchanges the honest run has.
fn a_lie_at_every_exchange(package: &Package, lies: &[Lie], honest_exit: u32) -> (usize, usize) {
    let (honest, told, _) = run_with_a_lie(package, usize::MAX, Lie::Fail);
    assert_eq!(told, Told::Nothing);
    assert_eq!(honest.outcome, Outcome::Exit(honest_exit));
    assert_eq!(honest.exit, Some(honest_exit));
    let exchanges = usize::try_from(honest.exchanges).unwrap();

    let mut refused = 0;
    for index in 0..exchanges {
        for lie in lies {
            let (run, told, refusal) = run_with_a_lie(package, index, *lie);
            let context = format!("{lie:?} at exchange {index}");
            match told {
                Told::Nothing => panic!("{context}: the run ended before"),
                Told::Truth | Told::LieAfterTheEnd => {
                    assert_eq!(run, honest, "{context}");
                    assert_eq!(refusal, None, "{context}");
                }
                Told::Lie => {
                    match run.outcome {
                        // The manifest is the first exchange.
                        Outcome::NotStarted => assert_eq!(index, 0, "{context}"),
                        Outcome::Trap(..) => {
                            let refusal = refusal.expect("a refusal of the pager");
                            assert!(!of_the_guest(refusal), "{context}: {refusal:?}");
                        }
                        outcome => panic!("{context}: {outcome:?}"),
                    }
                    assert_eq!(run.exit, None, "{context}: an exit reached the host");
                    assert_eq!(run.exchanges, index as u64 + 1, "{context}");
                    // What was sent was sent before the lie.
                    assert!(honest.sent.starts_with(&run.sent), "{context}");
                    refused += 1;
                }
            }
        }
    }
    (refused, exchanges)
}

/// Every exchange of a short run, changed in every way in turn: a guest
/// of these tests, whose pages are committed and asked for again.
#[test]
fn a_host_that_lies_at_any_exchange_stops_the_guest() {
    let package = package("walk", &WALK, WALK_WORD, 7);
    let (refused, exchanges) = a_lie_at_every_exchange(&package, &Lie::ALL, WALK_EXIT);
    // The manifest, 2 pages of the package, 8 new pages with the one of
    // the stack, the send and the exit, and what 4 slots make the guest
    // commit and ask for again.
    assert!(exchanges >= 14, "{exchanges} exchanges");
    // Most lies can be told at most exchanges: a reply with no byte has
    // no bit to flip, and a page of the code is the same at every
    // request.
    assert!(
        refused > 5 * exchanges,
        "{refused} lies in {exchanges} exchanges"
    );
}

/// The same on upstream's allocation application, with a heap of 8 KiB:
/// each of its 132 exchanges, with a flipped bit, with an earlier reply
/// to the same request and to another one, and with a failure.
#[test]
fn a_host_that_lies_to_the_allocation_application_stops_it() {
    let (_, package) = upstream("alloc8k");
    let lies = [Lie::FlipMiddle, Lie::Stale, Lie::Other, Lie::Fail];
    let (refused, exchanges) = a_lie_at_every_exchange(&package, &lies, 0);
    assert_eq!(exchanges, 132);
    // A failure at every exchange but the exit, whose reply is not read;
    // a bit in every reply that has one, which the replies to the send
    // and to the exit do not; another reply at every exchange after the
    // manifest. The application asks for few pages twice.
    assert!(refused >= 131 + 130 + 130, "{refused} lies");
}

/// A guest receives into its pages and sends from them: buffers across
/// the ends of pages, in pages that it has not touched and that the host
/// does not have yet. What it receives is what it sends back, whatever
/// the length.
#[test]
fn a_guest_echoes_what_it_receives() {
    let package = package("echo", &ECHO, 0, 23);
    for len in [0, 1, 255, 256, 300, 301, 599, 600, 1000, 1700] {
        let input: Vec<u8> = (0..len).map(|index| (index * 7 + 1) as u8).collect();
        let mut server = PageServer::new(package.clone());
        let signature = *server.signature();
        assert_eq!(server.feed(&input), len);
        let mut vm = device(server);

        assert_eq!(launch(&mut vm, &signature, None), Outcome::Exit(len as u32));

        let server = vm.platform().transport();
        assert_eq!(server.sent(), input, "{len} bytes");
        assert_eq!(server.exit_code(), Some(len as u32));
        // The buffers are in the heap: every page from its first one to
        // the one of the last byte is new, and is committed when it is
        // made. The page of the code is the only one of the package that
        // the guest needs.
        let pages = match len {
            0 => 0,
            len => {
                let last_buffer = (len - 1) / 300;
                let last_byte = 0x1b0 + last_buffer * (300 + 0x155) + (len - 1) % 300;
                last_byte / PAGE_SIZE
            }
        };
        assert!(server.page_commits() >= pages as u64, "{len} bytes");
        assert!(server.page_requests() >= 1);
        assert_eq!(server.tree().len(), 1 + pages, "{len} bytes");
    }
}

/// A run in slices is the run: with the same random bytes, the device
/// makes the same requests, byte for byte, and ends the same way with
/// the same processor.
#[test]
fn a_run_in_slices_is_the_run() {
    let (data, alloc) = upstream("alloc8k");
    let echo = package("echo", &ECHO, 0, 23);
    let echo_signature = *echo.signature();
    let cases: [(&Package, &[u8], &[u8]); 2] = [
        (&alloc, &data.signature, b""),
        (&echo, &echo_signature, &[0x3c; 777]),
    ];
    for (package, signature, input) in cases {
        let run = |slice: Option<u32>| {
            let mut server = PageServer::new(package.clone());
            server.feed(input);
            let mut vm = Box::new(Vm::new(Fixed::new(Recorded::new(server))));
            let outcome = launch(&mut vm, signature, slice);
            let host = vm.platform().platform.transport();
            let sent = host.server.sent().to_vec();
            (outcome, vm.cpu().clone(), host.exchanges.clone(), sent)
        };

        let whole = run(None);
        assert!(matches!(whole.0, Outcome::Exit(_)));
        for slice in [1, 7, 1000] {
            assert!(run(Some(slice)) == whole, "slices of {slice}");
        }
    }
}

/// A run that is given up: the embedder resets the VM in the middle, the
/// host is told nothing, and the same VM runs another application to its
/// end.
#[test]
fn a_vm_that_is_reset_runs_another_application() {
    panic_on_glitch();
    let (data, alloc) = upstream("alloc8k");
    let mut vm = device(PageServer::new(alloc));
    let mut flow = FlowSig::new();
    vm.start(&data.signature, &mut flow)
        .expect("an honest start");
    let verdict = vm.run(&Syscall::UPSTREAM, Some(5000), &mut flow);
    assert_eq!(judge(&verdict, &flow), Outcome::Running);
    let asked = vm.platform().exchanges();
    assert!(asked > 2);

    vm.reset();
    assert_eq!(vm.platform().exchanges(), asked);
    assert_eq!(vm.platform().transport().exit_code(), None);
    let verdict = vm.run(&Syscall::UPSTREAM, None, &mut FlowSig::new());
    assert_eq!(verdict.outcome(), Outcome::NotStarted);

    // Another host, with another application.
    let walk = package("walk", &WALK, WALK_WORD, 7);
    let signature = *walk.signature();
    *vm.platform_mut() = SoftwarePlatform::with_test_keys(PageServer::new(walk));
    assert_eq!(launch(&mut vm, &signature, None), Outcome::Exit(WALK_EXIT));
    let server = vm.platform().transport();
    assert_eq!(server.sent(), WALK_EXIT.to_le_bytes());
}
