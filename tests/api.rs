// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The public API, used as an embedder uses it, and what it promises.
//!
//! Most of this file is checked when it is compiled, not when it runs: a
//! change of the API that breaks an embedder breaks it first. What it
//! pins is what the documentation of the crate promises under
//! "Stability":
//!
//! * the traits that an embedder implements, with the methods that it
//!   has to write today: one more without a default does not compile
//!   here;
//! * the auto traits and the derives of the public types, and that the
//!   types that hold keys cannot be cloned;
//! * the sizes that the documentation gives;
//! * what is `const`, and what can be used as `dyn`;
//! * which enums are matched in full, and which structures are built
//!   field by field;
//! * the re-export of `glitchshield`.
//!
//! A change that is meant is made here too, in the same commit, where a
//! reviewer sees it.

use core::fmt::Debug;

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{self, Bus, Cpu, Op, Trap, Width, decode, instruction_size, reg};
use vanadium_rs::ecall::{self, Handler, Machine, Syscall, number};
use vanadium_rs::flat::{self, Flat, Sections};
use vanadium_rs::glitchshield::{FlowSig, GsBool, Sealed, ct, gs_if};
use vanadium_rs::halt::{Halt, Outcome, Verdict};
use vanadium_rs::merkle::MerkleTree;
use vanadium_rs::pager::{Pager, PagerError, PagerState, Start};
use vanadium_rs::platform::{
    AES_BLOCK_SIZE, AES256_KEY_SIZE, Platform, SEED_SIZE, SHA256_SIZE, Seed, SeedUnavailable,
    TransportError,
};
use vanadium_rs::proof::{Entry, InvalidProof, Proof, ProofNode, Side};
use vanadium_rs::vm::{Paged, STEP_EXIT, STEP_START, Vm};
use vanadium_rs::wire::{
    self, Command, CommitRequest, MANIFEST_NAME_SIZE, MANIFEST_VERSION,
    MANIFEST_VERSION_STRING_SIZE, Manifest, PageResponse, Request, SectionId, SendRequest,
    WireError,
};

/// A device, as an embedder writes one: every method that the trait
/// asks for, and none of those that it gives. Its host is not there.
#[derive(Debug)]
struct Device;

impl Platform for Device {
    fn sha256(&mut self, _: &[&[u8]]) -> [u8; SHA256_SIZE] {
        [0; SHA256_SIZE]
    }

    fn hmac_sha256(&mut self, _: &[u8], _: &[&[u8]]) -> [u8; SHA256_SIZE] {
        [0; SHA256_SIZE]
    }

    fn aes256_cbc_encrypt(
        &mut self,
        _: &[u8; AES256_KEY_SIZE],
        _: &[u8; AES_BLOCK_SIZE],
        _: &mut [u8; PAGE_SIZE],
    ) {
    }

    fn aes256_cbc_decrypt(
        &mut self,
        _: &[u8; AES256_KEY_SIZE],
        _: &[u8; AES_BLOCK_SIZE],
        _: &mut [u8; PAGE_SIZE],
    ) {
    }

    fn random(&mut self, _: &mut [u8]) {}

    fn device_seed(&mut self, _: Seed) -> Result<[u8; SEED_SIZE], SeedUnavailable> {
        Err(SeedUnavailable)
    }

    fn manifest_verify(&mut self, manifest: &[u8], signature: &[u8]) -> GsBool {
        ct::eq(manifest, signature)
    }

    fn exchange(&mut self, _: &[u8], _: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError)
    }
}

/// A machine of the embedder's own: the interpreter and the system calls
/// of the crate on a memory that is not the crate's, with a state that
/// its calls reach. Every method that the two traits ask for, and none
/// of those that they give.
#[derive(Debug)]
struct Own {
    /// The memory of the guest, at address 0.
    memory: [u8; 64],
    /// How the run ended.
    halt: Halt,
    /// The state of the embedder: what its call adds.
    bonus: u32,
}

impl Own {
    /// The `N` bytes at `addr`, if they are in the memory.
    fn bytes<const N: usize>(&mut self, addr: u32) -> Option<&mut [u8; N]> {
        self.memory.get_mut(addr as usize..)?.first_chunk_mut::<N>()
    }
}

impl Bus for Own {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let read = match width {
            Width::Byte => self.bytes::<1>(addr).map(|bytes| u32::from(bytes[0])),
            Width::Half => self
                .bytes::<2>(addr)
                .map(|bytes| u32::from(u16::from_le_bytes(*bytes))),
            Width::Word => self
                .bytes::<4>(addr)
                .map(|bytes| u32::from_le_bytes(*bytes)),
        };
        read.ok_or_else(|| {
            self.halt.trap(Trap::Load, addr);
            Trap::Load
        })
    }

    fn store(&mut self, addr: u32, _: Width, _: u32) -> Result<(), Trap> {
        self.halt.trap(Trap::Store, addr);
        Err(Trap::Store)
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        ecall::dispatch(OWN_CALLS, self, cpu)
    }
}

impl Machine for Own {
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        let from = (addr as usize..).zip(buf.iter_mut());
        for (at, to) in from {
            *to = *self.memory.get(at).ok_or(Trap::Buffer)?;
        }
        Ok(())
    }

    fn write_guest(&mut self, _: u32, _: &[u8]) -> Result<(), Trap> {
        Err(Trap::Buffer)
    }

    fn send(&mut self, _: u32, _: u32) -> Result<(), Trap> {
        Err(Trap::Syscall)
    }

    fn recv(&mut self, _: u32, _: u32) -> Result<u32, Trap> {
        Err(Trap::Syscall)
    }

    fn exit(&mut self, code: u32) {
        self.halt.exit(code);
    }

    fn trap(&mut self, trap: Trap, code: u32) {
        self.halt.trap(trap, code);
    }
}

/// A call of the embedder on its own machine: it reaches the state of
/// the machine, which is where the state of a call lives.
fn add_bonus(machine: &mut Own, cpu: &mut Cpu) -> Result<(), Trap> {
    cpu.regs[reg::A0] = cpu.regs[reg::A0].wrapping_add(machine.bonus);
    Ok(())
}

/// A call of the embedder on the VM: it reaches the platform.
fn draw<P: Platform>(machine: &mut Paged<P>, cpu: &mut Cpu) -> Result<(), Trap> {
    let mut bytes = [0; 4];
    machine.platform_mut().random(&mut bytes);
    machine.write_guest(cpu.regs[reg::A0], &bytes)
}

// --- What is `const` -------------------------------------------------

/// A table is a constant: `Syscall::new` is `const`, and the handlers of
/// the crate are functions like those of the embedder.
const OWN_CALLS: &[Syscall<Own>] = &[
    Syscall::new(number::EXIT, ecall::exit),
    Syscall::new(100, add_bonus),
];

/// The table of a VM, of the embedder's too.
const VM_CALLS: [Syscall<Paged<Device>>; 3] = [
    Syscall::new(number::EXIT, ecall::exit),
    Syscall::new(number::SEND, ecall::send),
    Syscall::new(100, draw),
];

/// A VM is made where it stays: `Vm::new` is `const`.
static VM: Vm<Device> = Vm::new(Device);

/// So is a pager without a VM, of any cache sizes.
static _PAGER: Pager = Pager::new();
/// See [`_PAGER`].
static _SMALL_PAGER: Pager<1, 1, 1> = Pager::new();

/// So are the other parts, and the messages that are only bytes.
const _: () = {
    let _: Halt = Halt::new();
    let _: Cpu = Cpu::new();
    let _: Entry = Entry::new(0x100, 1);
    let _: [u8; 8] = Entry::new(0x100, 1).to_bytes();
    let _: flat::Section<&[u8]> = flat::Section::new(0, &[]);
    let _: wire::Section = wire::Section::new(0, 0x100);
    let _: [u8; 6] = wire::page_request(0x100);
    let _: [u8; 6] = wire::exit_request(0);
    let _: [u8; 4] = wire::recv_request(16);
    let _: [u8; 2] = wire::fatal_request();
    let _: [u8; 2] = wire::manifest_request();
    let _: Option<Command> = Command::from_id(0x6101);
    let _: Option<Op> = decode(0x13);
    let _: u32 = instruction_size(0x13);
    let _: u32 = Width::Word.bytes();
    let _: u32 = VM_CALLS[0].number();
    let _: Handler<Own> = add_bonus;
};

// --- Auto traits and derives -----------------------------------------

/// Can go to another thread, be shared, and be moved when pinned.
const fn send_sync_unpin<T: Send + Sync + Unpin + ?Sized>() {}

/// A plain value: copied, compared, printed.
const fn plain<T: Copy + Eq + Debug + Send + Sync + Unpin>() {}

/// An error: a plain value that says what it is, and can be boxed as an
/// error.
const fn error<T: core::error::Error + Copy + Eq + Send + Sync + Unpin + 'static>() {}

/// Can be printed.
const fn printed<T: Debug + ?Sized>() {}

const _: () = {
    // The machines, which hold a state.
    send_sync_unpin::<Vm<Device>>();
    send_sync_unpin::<Vm<&mut Device>>();
    send_sync_unpin::<Paged<Device>>();
    send_sync_unpin::<Pager>();
    send_sync_unpin::<Halt>();
    send_sync_unpin::<Verdict>();
    send_sync_unpin::<Cpu>();
    send_sync_unpin::<MerkleTree>();
    send_sync_unpin::<Flat<'static>>();
    send_sync_unpin::<Sections<'static>>();
    send_sync_unpin::<CommitRequest<'static>>();
    send_sync_unpin::<SendRequest<'static>>();
    send_sync_unpin::<Manifest>();
    printed::<Vm<Device>>();
    printed::<Paged<Device>>();
    printed::<Pager>();
    printed::<Halt>();
    printed::<Verdict>();
    printed::<MerkleTree>();
    printed::<Flat<'static>>();
    printed::<Sections<'static>>();
    printed::<CommitRequest<'static>>();
    printed::<SendRequest<'static>>();
    printed::<Manifest>();
    // A section is printed whatever lends its bytes: none is shown.
    printed::<flat::Section<&mut dyn Bus>>();

    // The errors.
    error::<PagerError>();
    error::<Trap>();
    error::<WireError>();
    error::<InvalidProof>();
    error::<SeedUnavailable>();
    error::<TransportError>();

    // The plain values.
    plain::<Start>();
    plain::<PagerState>();
    plain::<Outcome>();
    plain::<Op>();
    plain::<Width>();
    plain::<Seed>();
    plain::<Entry>();
    plain::<Side>();
    plain::<ProofNode<'static>>();
    plain::<Proof<'static>>();
    plain::<Command>();
    plain::<SectionId>();
    plain::<Request<'static>>();
    plain::<PageResponse<'static>>();
    plain::<wire::Section>();

    // An entry of a table is copied whatever its machine is, a machine
    // that is not `Sized` included.
    const fn copied<T: Copy + Send + Sync + Unpin>() {}
    copied::<Syscall<Own>>();
    copied::<Syscall<Paged<Device>>>();
    copied::<Syscall<dyn Machine>>();
};

/// `T` is not `Clone`. If it is, both implementations apply, the marker
/// cannot be inferred, and this file does not compile.
trait NotClone<Marker> {
    const HOLDS: () = ();
}
impl<T: ?Sized> NotClone<()> for T {}
impl<T: Clone> NotClone<u8> for T {}

/// What holds the keys of a session is not copied behind the back of its
/// owner: there is one, and it is wiped when it is dropped or reset.
const _: () = {
    let (): () = <Vm<Device> as NotClone<_>>::HOLDS;
    let (): () = <Paged<Device> as NotClone<_>>::HOLDS;
    let (): () = <Pager as NotClone<_>>::HOLDS;
};

// --- Sizes -----------------------------------------------------------

/// The sizes that the documentation and `docs/ram-budget.md` give. They
/// are the same on a 32-bit device.
const _: () = {
    assert!(size_of::<Vm<Device>>() == 5064);
    assert!(size_of::<Vm<Device, 1, 1, 1>>() == 2616);
    assert!(size_of::<Pager>() == 4888);
    assert!(size_of::<Cpu>() == 132);
    assert!(size_of::<Halt>() == 24);
    // What a start says is returned, and is not in the VM: 8 bytes for
    // the entry point and the stack pointer, 80 for the application.
    assert!(
        size_of::<Start>() == 8 + MANIFEST_NAME_SIZE + MANIFEST_VERSION_STRING_SIZE + SHA256_SIZE
    );
    assert!(size_of::<Start>() == 88);
};

// --- What can be used as `dyn` ---------------------------------------

/// A VM runs on a platform that is only known as `dyn`.
fn _a_vm_on_any_platform(platform: &mut dyn Platform, signature: &[u8]) -> Option<Start> {
    let mut vm: Vm<&mut dyn Platform, 1, 1, 1> = Vm::new(platform);
    let mut flow = FlowSig::new();
    vm.start(signature, &mut flow).ok()
}

/// The calls of the crate are served on a machine that is only known as
/// `dyn`, from the table of upstream.
fn _calls_on_any_machine(machine: &mut dyn Machine, cpu: &mut Cpu) -> Result<(), Trap> {
    ecall::dispatch(Syscall::UPSTREAM, machine, cpu)
}

/// The processor runs on a bus that is only known as `dyn`.
fn _a_processor_on_any_bus(bus: &mut dyn Bus, cpu: &mut Cpu, inst: u32) -> Result<(), Trap> {
    cpu.execute(inst, bus)
}

// --- The table of upstream -------------------------------------------

/// The table of upstream is a slice, for a machine of any lifetime: one
/// that borrows its memory, and a VM that borrows its platform.
fn _upstream_on_flat<'a>() -> &'a [Syscall<Flat<'a>>] {
    Syscall::UPSTREAM
}

/// See [`_upstream_on_flat`].
fn _upstream_on_a_lent_platform<'a>() -> &'a [Syscall<Paged<&'a mut Device>>] {
    Syscall::UPSTREAM
}

// --- Enums that are closed, and those that are not -------------------

/// These are matched in full: a variant more is a breaking change, and
/// does not compile here.
fn _closed(outcome: Outcome, width: Width, side: Side, section: SectionId) {
    match outcome {
        Outcome::NotStarted | Outcome::Running | Outcome::Exit(_) | Outcome::Trap(..) => {}
    }
    match width {
        Width::Byte | Width::Half | Width::Word => {}
    }
    match side {
        Side::Left | Side::Right => {}
    }
    match section {
        SectionId::Code | SectionId::Stack | SectionId::Data => {}
    }
    let _: [SectionId; wire::SECTION_COUNT] = SectionId::ALL;
}

/// These can grow: the arm for what is not known is not unreachable,
/// which the compiler would say if one of them stopped being
/// `#[non_exhaustive]`.
#[deny(unreachable_patterns)]
fn _open(trap: Trap, error: PagerError, state: PagerState, request: Request<'_>, seed: Seed) {
    match trap {
        Trap::Fetch | Trap::Load | Trap::Store | Trap::IllegalInstruction => {}
        Trap::Breakpoint | Trap::Syscall | Trap::Buffer | Trap::Exit => {}
        _ => {}
    }
    match error {
        PagerError::NotStarted | PagerError::AlreadyStarted | PagerError::Stopped => {}
        PagerError::Transport | PagerError::Response | PagerError::Signature => {}
        PagerError::Manifest | PagerError::NoSeed | PagerError::Mac => {}
        PagerError::Counter | PagerError::Proof | PagerError::CounterExhausted => {}
        PagerError::ReadOnly | PagerError::OutOfSection | PagerError::NotExecutable => {}
        PagerError::PageBoundary | PagerError::Misaligned | PagerError::TooLong => {}
        PagerError::Inconsistent => {}
        _ => {}
    }
    match state {
        PagerState::NotStarted | PagerState::Running | PagerState::Stopped => {}
        _ => {}
    }
    match request {
        Request::RequestManifest | Request::Fatal => {}
        Request::RequestPage { addr: _ } | Request::Exit { code: _ } => {}
        Request::CommitPage {
            entry: _,
            data: _,
            mac: _,
        } => {}
        Request::SendBuffer { data: _ } | Request::RecvBuffer { max_size: _ } => {}
        _ => {}
    }
    match request.command() {
        Command::RequestPage | Command::CommitPage | Command::SendBuffer => {}
        Command::RecvBuffer | Command::Exit | Command::Fatal | Command::RequestManifest => {}
        _ => {}
    }
    // One seed today: a `match` that says so, not an `if`.
    #[allow(clippy::single_match)]
    match seed {
        Seed::AppHmac => {}
        _ => {}
    }
}

// --- Structures that are built field by field ------------------------

/// The layouts of the protocol are written field by field, by a host and
/// by a packager: a field more is another protocol.
fn _layouts<'a>(digest: &'a [u8; SHA256_SIZE], page: &'a [u8; PAGE_SIZE]) -> Manifest {
    let _ = ProofNode {
        side: Side::Left,
        digest,
    };
    let _ = PageResponse {
        data: page,
        counter: 0,
        mac: digest,
    };
    Manifest {
        manifest_version: MANIFEST_VERSION,
        name: [0; MANIFEST_NAME_SIZE],
        version: [0; MANIFEST_VERSION_STRING_SIZE],
        app_hash: *digest,
        pc: 0x1_0000,
        bss: 0x2_0000,
        code: wire::Section {
            start: 0x1_0000,
            end: 0x1_0100,
        },
        stack: wire::Section::new(0x7fff_ff00, 0x8000_0000),
        data: wire::Section::new(0x2_0000, 0x2_0100),
        tree_root: *digest,
        tree_size: 0,
        last_entry: Entry {
            addr: 0,
            counter: 0,
        },
    }
}

/// The sections of the flat machine too: its caller lends them.
fn _sections<'a>(code: &'a [u8], data: [&'a mut [u8]; 3]) -> Sections<'a> {
    let [data, stack, heap] = data;
    Sections {
        code: flat::Section {
            base: 0,
            bytes: code,
        },
        data: flat::Section::new(0x1000, data),
        stack: flat::Section::new(0x2000, stack),
        heap: flat::Section::new(0x3000, heap),
    }
}

/// The processor is made by `new`, and its fields are read and written.
fn _a_processor() -> Cpu {
    let mut cpu = Cpu::new();
    cpu.pc = 0x1_0000;
    cpu.regs[reg::SP] = 0x8000_0000;
    let _: usize = cpu::reg::A0;
    cpu
}

// --- The public dependency -------------------------------------------

/// `vanadium_rs::glitchshield` is the `glitchshield` that the crate was
/// built with: a value of one is a value of the other.
fn _the_same_glitchshield(
    flow: &mut vanadium_rs::glitchshield::FlowSig,
) -> &mut glitchshield::FlowSig {
    flow
}

// --- A launch, and a run ---------------------------------------------

/// What a clean exit of a started application releases.
const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);

/// The launch of the documentation, with the application that was
/// started: what an integration is made of.
fn launch<P: Platform>(
    vm: &mut Vm<P>,
    signature: &[u8],
) -> Result<(Start, Option<u32>), PagerError> {
    let mut flow = FlowSig::new();
    let start = vm.start(signature, &mut flow)?;
    let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
    vm.reset();
    let released = gs_if!((verdict.exited_with(0)) {
        Some(flow.unseal(RELEASED))
    } else {
        None
    });
    Ok((start, released))
}

/// A check of the perimeter that fails is a failure of the test: nothing
/// here injects a fault.
fn panic_on_glitch() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        glitchshield::set_glitch_handler(|reason| {
            panic!("the glitch handler was called: {reason:?}")
        });
    });
}

/// A device whose host is not there starts nothing, says why, and is
/// left as it was: the whole of the API of a VM, on a start that is
/// refused.
#[test]
fn a_device_without_a_host_starts_nothing() {
    panic_on_glitch();
    assert_eq!(VM.pager().state(), PagerState::NotStarted);

    let mut vm: Vm<Device> = Vm::new(Device);
    let refused = launch(&mut vm, &[0; 32]).unwrap_err();
    assert_eq!(refused, PagerError::Transport);
    assert_eq!(refused.to_string(), "the exchange with the host failed");
    let error: Box<dyn std::error::Error + Send + Sync> = Box::new(refused);
    assert!(error.source().is_none());

    assert_eq!(vm.pager().state(), PagerState::NotStarted);
    assert!(vm.pager().tree().is_none());
    assert_eq!(vm.refusal(), None);
    assert!(!vm.halt().is_running());
    assert_eq!(*vm.cpu(), Cpu::new());

    // A run of a VM that is not started executes nothing.
    let mut flow = FlowSig::new();
    let verdict = vm.run(&VM_CALLS, Some(10), &mut flow);
    assert_eq!(verdict.outcome(), Outcome::NotStarted);
    assert_eq!(vm.report_fatal(), Err(PagerError::Transport));
    let _: &Device = vm.platform();
    let _: &mut Device = vm.platform_mut();
    let _: Device = vm.into_platform();

    // Nothing of it is printed.
    assert_eq!(format!("{VM:?}"), "Vm { .. }");
}

/// The interpreter and the calls of the crate on a machine of the
/// embedder, whose own call reaches the state of that machine: what the
/// documentation says to write for a state on a memory of one's own.
#[test]
fn a_machine_of_the_embedder_runs_its_own_calls() {
    panic_on_glitch();
    const PROGRAM: [u32; 5] = [
        0x0070_0513, // addi a0, x0, 7
        0x0640_0293, // addi t0, x0, 100
        0x0000_0073, // ecall: the call of the embedder
        0x0020_0293, // addi t0, x0, 2
        0x0000_0073, // ecall: exit
    ];
    let mut machine = Own {
        memory: [0; 64],
        halt: Halt::new(),
        bonus: 35,
    };
    for (bytes, word) in machine
        .memory
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(PROGRAM)
    {
        *bytes = word.to_le_bytes();
    }

    let mut cpu = Cpu::new();
    machine.halt.start();
    for _ in 0..100 {
        if !machine.halt.is_running() {
            break;
        }
        let Ok(inst) = machine.load(cpu.pc, Width::Word) else {
            break;
        };
        if let Err(trap) = cpu.execute(inst, &mut machine) {
            // What the machine did not latch itself.
            machine.halt.trap(trap, cpu.pc);
        }
    }

    let mut flow = FlowSig::new();
    let verdict = machine.halt.verdict(&mut flow);
    assert_eq!(verdict.outcome(), Outcome::Exit(42));
    let granted = gs_if!((verdict.exited_with(42)) {
        Some(flow.unseal(FlowSig::seal(&[STEP_EXIT], 7)))
    } else {
        None
    });
    assert_eq!(granted, Some(7));
}
