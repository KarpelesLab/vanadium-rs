// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The streaming VM: the interpreter on paged memory, behind the hardened
//! perimeter.
//!
//! A [`Vm`] is the whole machine of one guest, as one value that the
//! embedder owns:
//!
//! * the processor of [`cpu`](crate::cpu);
//! * its memory, in pages that the untrusted host keeps: the
//!   [`Pager`];
//! * its system calls: the table that the embedder gives to each run,
//!   behind the dispatch of [`ecall`];
//! * the halt state of [`halt`](crate::halt), and its verdict;
//! * the [`Platform`] that all of this runs on.
//!
//! This is the port of the machine of upstream's `vm/src/stream.c`:
//! `struct app_s`, `stream_init_app`, `stream_run_app`, `stream_halt`, and
//! the functions that upstream's system calls are linked with on the
//! streaming VM (`exit_impl`, `send_impl`, `recv_impl`, and the two copies
//! of a buffer). The run loop is the one of the flat machine.
//!
//! ```
//! use glitchshield::{FlowSig, Sealed, gs_if};
//! use vanadium_rs::ecall::Syscall;
//! use vanadium_rs::platform::Platform;
//! use vanadium_rs::vm::{STEP_EXIT, STEP_START, Vm};
//!
//! /// What the device releases when the application ends with code 0,
//! /// sealed under the only path that may use it: a start that was
//! /// accepted, then an exit.
//! const RELEASED: Sealed = FlowSig::seal(&[STEP_START, STEP_EXIT], 0x5EA1_ED00);
//!
//! /// Starts the application that the host has, runs it to its end, and
//! /// returns what an exit with code 0 releases.
//! fn launch<P: Platform>(vm: &mut Vm<P>, signature: &[u8]) -> Option<u32> {
//!     let mut flow = FlowSig::new();
//!     vm.start(signature, &mut flow).ok()?;
//!     let verdict = vm.run(Syscall::UPSTREAM, None, &mut flow);
//!     // The keys are not needed any more.
//!     vm.reset();
//!     gs_if!((verdict.exited_with(0)) {
//!         Some(flow.unseal(RELEASED))
//!     } else {
//!         None
//!     })
//! }
//! ```
//!
//! # A run
//!
//! 1. [`Vm::start`] asks the host for the manifest and checks everything
//!    that [`Pager::start`] checks. The processor is then set to the entry
//!    point of the application and to its stack pointer, and only then is
//!    the run latched as running. It returns a [`Start`]: the name, the
//!    version and the hash of the application that was started, from the
//!    manifest that was accepted.
//! 2. [`Vm::run`] executes the guest until it halts: an instruction is
//!    fetched through the pager, executed by the interpreter, and the halt
//!    state is tested once, cheaply, before the next one. The answer is
//!    the hardened [`Verdict`] of [`Halt::verdict`], as the flat machine
//!    gives it.
//! 3. A run that has ended executes nothing more: `run` gives the same
//!    verdict again. [`Vm::reset`] wipes the keys and makes the machine
//!    one that was never started; dropping it wipes the keys too.
//!
//! `run` takes an optional budget of instructions. Without one it returns
//! when the guest has halted, as upstream. With one, it also returns when
//! the budget is spent: the verdict then reads
//! [`Outcome::Running`](crate::halt::Outcome::Running), and the next call
//! goes on where this one stopped. The embedder can do something else in
//! between; the guest sees nothing of it.
//!
//! # The platform is in the VM
//!
//! The [`Pager`] takes the platform as an argument of each operation. The
//! VM holds it. The reason is the table of system calls: a handler is a
//! function on the machine it serves, so the embedder names that machine
//! in the type of its table ([`Syscall<M>`]), and that type is invariant
//! in `M`. A machine that borrowed the platform for the time of a run
//! would have the lifetime of that borrow in its name: a table kept in a
//! variable would fix it, and a second call of `run`, which is how a run
//! in slices goes on, would not compile. With the platform in the VM the
//! machine of a handler is [`Paged`], a type without a lifetime, and a
//! table is a constant like any other.
//!
//! The platform can be reached between two calls
//! ([`Vm::platform_mut`]), and from a system call of the embedder
//! ([`Paged::platform_mut`]).
//!
//! # When the guest is stopped
//!
//! A refusal is latched in the [`Halt`] state where the machine receives
//! it, before a [`Trap`] goes back to the interpreter: the [`Trap`] is a
//! plain value, and a fault that turns it into a success finds the run
//! halted at the next instruction. The decisions themselves are taken
//! behind it, in the hardened domain: by the pager for the memory, by the
//! dispatch for the number of a call.
//!
//! Every [`PagerError`] is a cause, by the access that it refused:
//!
//! | Refused | [`PagerError`] | Cause | Detail |
//! |---|---|---|---|
//! | the fetch of an instruction | any | [`Trap::Fetch`] | its address |
//! | a load | any | [`Trap::Load`] | the address after the instruction |
//! | a store | any | [`Trap::Store`] | the address after the instruction |
//! | the buffer of a system call | [`OutOfSection`](PagerError::OutOfSection), [`ReadOnly`](PagerError::ReadOnly) | [`Trap::Buffer`] | the address after the `ecall` |
//! | a system call | any other | [`Trap::Syscall`] | the number of the call |
//!
//! "Any" is what the guest did (an address in no section, a store to the
//! code, an access across two pages) as well as what the host did (a page
//! whose MAC is wrong, a page that is not the current one, a transport
//! that fails): the cause says which access of the guest could not be
//! served. Which of the two it was is kept beside it, as a plain value
//! for diagnostics: [`Vm::refusal`].
//!
//! The other causes are those of every machine: a number that is not in
//! the table and a call that fails are [`Trap::Syscall`] with the number,
//! an unknown instruction is [`Trap::IllegalInstruction`] with the
//! instruction as fetched, `ebreak` is [`Trap::Breakpoint`] with the
//! address 4 bytes after it. [`Trap::Exit`] is not a cause: an exit is
//! what the exit call latches, and a handler that answers with it
//! without that has failed.
//!
//! One refusal does not stop the guest. A receive into a buffer that is
//! not writeable memory of the guest answers 0, as upstream, and the
//! guest goes on: the bytes are lost, those that were copied before the
//! page that was refused stay copied.
//!
//! # What the host is told
//!
//! What upstream's device tells it, and nothing else:
//!
//! * **when the guest exits**, the exit request, `0x6501` and the code:
//!   once, from the exit call, after the exit is latched. The reply is
//!   not waited on for anything: whether the host got the request or not,
//!   the guest has ended (upstream's `exit_impl`);
//! * **when the guest is stopped**, whatever the cause, when a start is
//!   refused, when a budget is spent: nothing. Upstream's `stream_run_app`
//!   returns to its caller without an exchange, and upstream's device
//!   never sends the fatal request, `0x6601`. [`Vm::report_fatal`] sends
//!   it for the embedder who wants the host to know.
//!
//! # Differences from upstream
//!
//! With a guest and a host that are upstream's, the requests on the wire
//! are upstream's, byte for byte. What differs:
//!
//! * **Causes.** Upstream's streaming VM has three: the guest exited, an
//!   instruction could not be fetched, anything else; and its detail is
//!   the program counter. Here the causes and the details are those of
//!   the flat machine, which are upstream's harness's.
//! * **A dishonest host and a receive.** A receive whose exchange fails,
//!   whose reply is longer than what was asked, or one of whose
//!   destination pages is refused stops the guest. Upstream answers 0 to
//!   the guest, which goes on.
//! * **A dishonest host and a send.** A reply to a send that is not empty
//!   stops the guest. Upstream does not look at it.
//! * **The exit request** is sent in a branch that the halt state opens,
//!   with what the halt state holds: see below. Upstream sends what the
//!   call was given.
//! * **The verdict** is a [`Verdict`], which keeps an exit code and a
//!   stop apart. Upstream's is an integer: the exit code, or a negative
//!   error.
//! * **Budget and reset** are additions.
//!
//! # Hardening
//!
//! The decisions of the perimeter are not taken here: they are in
//! [`pager`](crate::pager) (is this page the guest's, is it authentic,
//! is it current), in [`ecall`] (is this number a call of the machine)
//! and in [`halt`](crate::halt) (how did the run end). What this module
//! adds to them:
//!
//! * the run is latched as running last, by [`Vm::start`], when the pager
//!   has accepted the manifest and the processor is set. A machine whose
//!   start was cut short does not run; and a pager that is not started
//!   serves nothing to one that would;
//! * every refusal is latched where it is received, before the
//!   interpreter is told;
//! * the host is told of an exit only in a branch that the verdict of the
//!   halt state opens ([`Verdict::exited_with`]), and the code that is
//!   sent is combined with a word of the flow signature of that verdict:
//!   an exit request does not leave the device for a run that is not
//!   latched as exited with that code;
//! * the verdict of a run is the one of [`Halt::verdict`], with its
//!   record in the flow signature of the caller. A start that was
//!   accepted is recorded there too, by the pager, under [`STEP_START`]:
//!   what the embedder does on a clean exit can be sealed under both.
//!
//! The processor, its registers and the instruction that was fetched are
//! plain: a fault there changes what the untrusted guest computes.
//!
//! # No panic
//!
//! Nothing that the guest executes and nothing that the host answers
//! leads to a panic.
//!
//! # Memory
//!
//! A `Vm` with 4 slots in each cache is 5072 bytes beside its platform,
//! on a device as on a 64-bit host: the pager (4896), the processor
//! (132), the halt state (24) and what the machine adds, 9 bytes and
//! their padding. With one slot in each cache it is 2624 bytes.
//!
//! A VM that is made at run time is made on the stack and moved, which
//! costs more than its size once. [`Vm::new`] is `const`: a `static` is
//! made where it stays. Its value is not all zeros, so that such a
//! `static` is in `.data` and not in `.bss`: the 5072 bytes are in RAM,
//! and their initial value is in the flash of the image as well, where
//! the startup code copies it from.
//!
//! A run needs little stack beside that of the functions of the platform,
//! and none that depends on the guest: there is no recursion, and the
//! buffers of the system calls are those of the [pager](crate::pager#memory),
//! of which the largest is the reply to a receive, 1349 bytes.

use core::fmt;

use glitchshield::{FlowSig, Sealed, gs_if};

use crate::cpu::{Bus, Cpu, Trap, Width, reg};
use crate::ecall::{self, Machine, Syscall};
use crate::halt::{Halt, Verdict};
use crate::pager::{Pager, PagerError, Start};
use crate::platform::Platform;
use crate::run::{self, Runnable};

#[cfg(test)]
mod tests;

/// Identifier under which [`Vm::run`] records in the flow signature of
/// its caller that the guest exited: the one of [`Halt::verdict`].
pub use crate::halt::STEP_EXIT;
/// Identifier under which [`Vm::start`] records in the flow signature of
/// its caller that the start was accepted: the one of [`Pager::start`].
pub use crate::pager::STEP_START;

/// What the code of an exit is combined with before the host is told:
/// zero, on the path of a run that the halt state holds as exited, and on
/// no other.
const TOLD: Sealed = FlowSig::seal(&[STEP_EXIT], 0);

/// The streaming VM of one guest: see the [module documentation](self).
///
/// `P` is the platform of the device. `CODE`, `STACK` and `DATA` are the
/// numbers of slots of the three page caches, as for [`Pager`]: 4 each
/// unless said otherwise.
///
/// The keys of the session are in the pager, and are overwritten with
/// zeros when the VM is dropped or [`reset`](Self::reset), within the
/// limits that [`Pager`] documents: a VM is best created where it stays,
/// which [`new`](Self::new) being `const` allows, and reset when its run
/// is over. A `static` VM costs its size in RAM and as much in flash: see
/// [the memory of a VM](self#memory).
pub struct Vm<P, const CODE: usize = 4, const STACK: usize = 4, const DATA: usize = 4> {
    /// The processor of the guest.
    cpu: Cpu,
    /// The rest of the machine: what the processor and the system calls
    /// reach.
    machine: Paged<P, CODE, STACK, DATA>,
}

/// The machine of a [`Vm`] without its processor: the paged memory of the
/// guest, the host on the other side, and the halt state of the run.
///
/// This is what a system call is called on: it is the [`Machine`] of the
/// handlers of a `Vm<P, CODE, STACK, DATA>`, and the type that a table of
/// system calls for that VM names. The embedder does not make one: it is
/// in the VM.
///
/// ```
/// use vanadium_rs::cpu::{Cpu, Trap, reg};
/// use vanadium_rs::ecall::{self, Syscall, number};
/// use vanadium_rs::platform::Platform;
/// use vanadium_rs::vm::Paged;
///
/// /// A call of the embedder: 8 random bytes of the device, at `a0`.
/// fn random<P: Platform>(machine: &mut Paged<P>, cpu: &mut Cpu) -> Result<(), Trap> {
///     use vanadium_rs::ecall::Machine;
///
///     let mut bytes = [0; 8];
///     machine.platform_mut().random(&mut bytes);
///     machine.write_guest(cpu.regs[reg::A0], &bytes)
/// }
///
/// /// The table of a VM that ends, sends, and draws.
/// fn table<P: Platform>() -> [Syscall<Paged<P>>; 3] {
///     [
///         Syscall::new(number::EXIT, ecall::exit),
///         Syscall::new(number::SEND, ecall::send),
///         Syscall::new(100, random),
///     ]
/// }
/// ```
pub struct Paged<P, const CODE: usize = 4, const STACK: usize = 4, const DATA: usize = 4> {
    /// The device.
    platform: P,
    /// The memory of the guest, and the keys of the session.
    pager: Pager<CODE, STACK, DATA>,
    /// How the run ended, once it has.
    halt: Halt,
    /// Why the pager refused the access that stopped the guest, if that
    /// is how it was stopped. Plain: nothing is decided on it.
    refusal: Option<PagerError>,
    /// The address after the instruction that is being executed: the
    /// detail of a refused access, as upstream records it.
    after: u32,
    /// The number of the system call that is being served: the detail of
    /// a call that fails.
    number: u32,
}

impl<P, const CODE: usize, const STACK: usize, const DATA: usize> Vm<P, CODE, STACK, DATA> {
    /// A VM on `platform` that is not started: [`run`](Self::run)
    /// executes nothing, and its verdict reads
    /// [`Outcome::NotStarted`](crate::halt::Outcome::NotStarted).
    ///
    /// The VM owns its platform. A `&mut P` is a platform too: an
    /// embedder that keeps the platform lends it with
    /// `Vm::new(&mut platform)`.
    ///
    /// The sizes of the caches are those of the type that is asked for:
    /// `let vm: Vm<_> = Vm::new(platform);` has 4 slots a cache, and
    /// `Vm::<_, 2, 2, 8>::new(platform)` has 2 for the code, 2 for the
    /// stack and 8 for the data.
    pub const fn new(platform: P) -> Self {
        Self {
            cpu: Cpu::new(),
            machine: Paged {
                platform,
                pager: Pager::new(),
                halt: Halt::new(),
                refusal: None,
                after: 0,
                number: 0,
            },
        }
    }

    /// The processor of the guest, as the last instruction left it: for
    /// diagnostics.
    pub fn cpu(&self) -> &Cpu {
        &self.cpu
    }

    /// The halt state of the run, for a verdict outside of
    /// [`run`](Self::run).
    pub fn halt(&self) -> &Halt {
        &self.machine.halt
    }

    /// Why the pager refused the access that stopped the guest: `None` if
    /// the guest was not stopped, or not by its memory.
    ///
    /// It tells a guest that reached outside its memory
    /// ([`OutOfSection`](PagerError::OutOfSection),
    /// [`ReadOnly`](PagerError::ReadOnly), …) from a host that did not
    /// serve it ([`Mac`](PagerError::Mac), [`Proof`](PagerError::Proof),
    /// [`Transport`](PagerError::Transport), …), which the cause of the
    /// verdict does not. A plain value, for logs and diagnostics: the
    /// answer to act on is the verdict.
    pub fn refusal(&self) -> Option<PagerError> {
        self.machine.refusal
    }

    /// The pager of the VM, to read: where it is
    /// ([`Pager::state`]) and the anti-replay tree as the device holds it
    /// ([`Pager::tree`]), for diagnostics. Its operations are the VM's to
    /// call.
    pub fn pager(&self) -> &Pager<CODE, STACK, DATA> {
        &self.machine.pager
    }

    /// The platform of the device.
    pub fn platform(&self) -> &P {
        &self.machine.platform
    }

    /// The platform of the device, for what the embedder does with it
    /// between two calls.
    pub fn platform_mut(&mut self) -> &mut P {
        &mut self.machine.platform
    }

    /// Ends the VM and gives its platform back. The keys are overwritten
    /// with zeros, as when the VM is dropped.
    pub fn into_platform(self) -> P {
        // The rest of the VM is dropped here, the pager with its keys.
        self.machine.platform
    }
}

impl<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize>
    Vm<P, CODE, STACK, DATA>
{
    /// Starts the application that the host has: upstream's
    /// `stream_init_app`.
    ///
    /// The manifest is asked for and checked against `signature`, the keys
    /// are derived, and the sections, the caches and the tree are set up:
    /// all of it by [`Pager::start`]. The processor is then cleared and
    /// set to the entry point and to the stack pointer of the
    /// application, and the run is latched as running, last.
    ///
    /// The [`Start`] that is returned is the pager's: it says which
    /// application was started, by the name, the version and the hash of
    /// the manifest that was accepted. The VM does not keep them: an
    /// embedder that needs them later keeps them. [`Start`] shows how to
    /// act for one application only.
    ///
    /// A [`Start`] is 88 bytes, in the frame of the caller for as long
    /// as that frame lives. A caller that calls [`run`](Self::run) next
    /// has them on its stack for the whole run, looked at or not. A
    /// device that counts its stack starts the guest in a function of its
    /// own, which takes what it needs of the [`Start`] and returns before
    /// the run: `docs/ram-budget.md` of the repository has the figures.
    ///
    /// # Errors
    ///
    /// Those of [`Pager::start`], among them
    /// [`AlreadyStarted`](PagerError::AlreadyStarted) for a VM that was
    /// started and not [`reset`](Self::reset) since. The VM is then as it
    /// was: one that was not started stays so, and the host was told
    /// nothing.
    ///
    /// # What `Ok` has established
    ///
    /// What [`Pager::start`] has: the manifest is the one that was signed,
    /// it describes an application that this VM runs, and the keys are
    /// there. And only then the run counts as running.
    ///
    /// # Flow
    ///
    /// The answer is recorded in `flow` under [`STEP_START`], by the
    /// pager: after a refusal the signature is one that nothing expects.
    pub fn start(&mut self, signature: &[u8], flow: &mut FlowSig) -> Result<Start, PagerError> {
        let machine = &mut self.machine;
        let start = machine
            .pager
            .start(&mut machine.platform, signature, flow)?;

        // The processor as upstream starts it: every register at zero but
        // the stack pointer.
        self.cpu = Cpu::new();
        self.cpu.pc = start.pc();
        self.cpu.regs[reg::SP] = start.sp();
        machine.refusal = None;
        machine.after = 0;
        machine.number = 0;

        // Last, when everything the run relies on is in place. A halt
        // state that is not the one of a machine that never ran is
        // reported there: the pager only starts once.
        machine.halt.start();
        Ok(start)
    }

    /// Runs the guest until it halts, or for `budget` instructions if
    /// there is a budget and the guest has not halted by then, and
    /// returns the verdict of the run: upstream's `stream_run_app`.
    ///
    /// `syscalls` is the table of the system calls of the guest, for
    /// instance [`Syscall::UPSTREAM`]: a number that is not in it stops
    /// the guest. A run in slices is given the same table at each call.
    ///
    /// The verdict reads
    ///
    /// * [`Outcome::Exit`](crate::halt::Outcome::Exit) when the guest
    ///   called exit: the host was told, see the
    ///   [module documentation](self#what-the-host-is-told);
    /// * [`Outcome::Trap`](crate::halt::Outcome::Trap) when it was
    ///   stopped, with the cause and the detail of the
    ///   [table](self#when-the-guest-is-stopped);
    /// * [`Outcome::Running`](crate::halt::Outcome::Running) when the
    ///   budget is spent: calling `run` again resumes the guest;
    /// * [`Outcome::NotStarted`](crate::halt::Outcome::NotStarted) when
    ///   [`start`](Self::start) did not accept, or was not called.
    ///
    /// A guest that has halted executes nothing more, and the verdict is
    /// the same again.
    ///
    /// # Flow
    ///
    /// When the run has ended, "the guest exited" is recorded in `flow`
    /// under [`STEP_EXIT`]: see [`Halt::verdict`]. A call that ends on
    /// its budget records nothing: one signature can follow a run through
    /// its slices, from the start to the exit. A call on a run that had
    /// ended already records the answer once more: it is for a signature
    /// that does not hold it yet.
    pub fn run(
        &mut self,
        syscalls: &[Syscall<Paged<P, CODE, STACK, DATA>>],
        budget: Option<u32>,
        flow: &mut FlowSig,
    ) -> Verdict {
        let mut wired = Wired {
            machine: &mut self.machine,
            syscalls,
        };
        // The loop of both machines: one cheap test of the halt state
        // per instruction. The judgement is here, after it.
        run::run(&mut wired, &mut self.cpu, budget);

        let halt = &self.machine.halt;
        if halt.is_running() {
            // The budget is spent and the guest can go on. Nothing is
            // decided yet: the verdict says so, and the signature of the
            // caller is left for the call that ends the run.
            return halt.verdict(&mut FlowSig::new());
        }
        halt.verdict(flow)
    }

    /// Ends the run: the keys are overwritten with zeros, the cached
    /// pages and the registers of the guest are erased, and the VM is one
    /// that was never started. Nothing is committed, and the host is told
    /// nothing.
    ///
    /// For the end of a run, and for a run that is given up. The VM can
    /// be started again: on the application as the host has it then,
    /// from its entry point, with other keys.
    pub fn reset(&mut self) {
        // The run first: whatever comes next, nothing executes.
        self.machine.halt = Halt::new();
        self.machine.pager.reset();
        self.machine.refusal = None;
        self.machine.after = 0;
        self.machine.number = 0;
        self.cpu = Cpu::new();
    }

    /// Tells the host that the run stopped on a fatal error: the request
    /// `0x6601`.
    ///
    /// The VM never sends it by itself, as upstream's device does not:
    /// this is for the embedder who wants the host to know that it waits
    /// for nothing. The VM need not be started, and is not changed.
    ///
    /// # Errors
    ///
    /// [`Transport`](PagerError::Transport), and
    /// [`Response`](PagerError::Response) if the host answers with
    /// anything.
    pub fn report_fatal(&mut self) -> Result<(), PagerError> {
        let machine = &mut self.machine;
        machine.pager.report_fatal(&mut machine.platform)
    }
}

/// Shows nothing of the VM: it holds keys and guest memory.
impl<P, const CODE: usize, const STACK: usize, const DATA: usize> fmt::Debug
    for Vm<P, CODE, STACK, DATA>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vm").finish_non_exhaustive()
    }
}

impl<P, const CODE: usize, const STACK: usize, const DATA: usize> Paged<P, CODE, STACK, DATA> {
    /// The platform of the device.
    pub fn platform(&self) -> &P {
        &self.platform
    }

    /// The platform of the device, for a system call of the embedder that
    /// needs it.
    pub fn platform_mut(&mut self) -> &mut P {
        &mut self.platform
    }

    /// Stops the guest on a refusal of the pager: latches `trap` with
    /// `detail`, keeps `error` for whoever asks why, and returns the trap
    /// for the interpreter.
    ///
    /// This is called in the branch that receives the refusal. If the run
    /// has halted already, its first cause stays, and so does the reason
    /// that goes with it.
    fn stop(&mut self, trap: Trap, detail: u32, error: PagerError) -> Trap {
        if self.halt.is_running() {
            self.refusal = Some(error);
        }
        self.halt.trap(trap, detail);
        trap
    }

    /// Stops the guest on a refusal of the pager in a system call.
    fn fail(&mut self, error: PagerError) -> Trap {
        let trap = call_cause(error);
        let detail = match trap {
            Trap::Buffer => self.after,
            _ => self.number,
        };
        self.stop(trap, detail, error)
    }
}

impl<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize>
    Paged<P, CODE, STACK, DATA>
{
    /// Fetches the instruction at `pc` through the pager. A refusal stops
    /// the guest ([`Trap::Fetch`], with `pc`), whatever refused.
    fn fetch(&mut self, pc: u32) -> Result<u32, Trap> {
        match self.pager.fetch(&mut self.platform, pc) {
            Ok(inst) => Ok(inst),
            // Stopped here, where the refusal is received.
            Err(error) => Err(self.stop(Trap::Fetch, pc, error)),
        }
    }

    /// [`Bus::load`] on the pager. A refusal stops the guest
    /// ([`Trap::Load`], with the address after the instruction).
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        match self.pager.load(&mut self.platform, addr, width) {
            Ok(value) => Ok(value),
            Err(error) => Err(self.stop(Trap::Load, self.after, error)),
        }
    }

    /// [`Bus::store`] on the pager. A refusal stops the guest
    /// ([`Trap::Store`], with the address after the instruction).
    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        match self.pager.store(&mut self.platform, addr, width, value) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.stop(Trap::Store, self.after, error)),
        }
    }
}

/// Shows nothing of the machine: it holds keys and guest memory.
impl<P, const CODE: usize, const STACK: usize, const DATA: usize> fmt::Debug
    for Paged<P, CODE, STACK, DATA>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Paged").finish_non_exhaustive()
    }
}

/// What a refusal of the pager is for the system call that met it.
///
/// Every error is listed: one that the pager gains has to be given its
/// cause here.
const fn call_cause(error: PagerError) -> Trap {
    match error {
        // The buffer is not memory that the guest may use this way.
        PagerError::OutOfSection | PagerError::ReadOnly => Trap::Buffer,
        // The call cannot be served: it asks for too much, the host did
        // not take or give what it is about, a page of its buffer was
        // refused, or the pager is in no state to serve. The last six
        // are not the answer to an access of a buffer: listed so that
        // nothing is left to a default.
        PagerError::TooLong
        | PagerError::Transport
        | PagerError::Response
        | PagerError::Mac
        | PagerError::Counter
        | PagerError::Proof
        | PagerError::CounterExhausted
        | PagerError::Stopped
        | PagerError::NotStarted
        | PagerError::Inconsistent
        | PagerError::AlreadyStarted
        | PagerError::Signature
        | PagerError::Manifest
        | PagerError::NoSeed
        | PagerError::NotExecutable
        | PagerError::PageBoundary
        | PagerError::Misaligned => Trap::Syscall,
    }
}

/// The system calls on the paged memory: the functions that upstream's
/// calls are linked with on the streaming VM.
impl<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize> Machine
    for Paged<P, CODE, STACK, DATA>
{
    /// Copies guest memory to `buf`, page after page: upstream's
    /// `copy_guest_buffer`. A buffer of no byte is at any address.
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        match self.pager.read(&mut self.platform, addr, buf) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Copies `bytes` to guest memory, page after page: upstream's
    /// `copy_host_buffer`. On `Err`, the bytes before the page that was
    /// refused are written.
    fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
        match self.pager.write(&mut self.platform, addr, bytes) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Sends the buffer of the guest to the host, in one message of at
    /// most [`SEND_MAX_SIZE`](crate::wire::SEND_MAX_SIZE) bytes:
    /// upstream's `send_impl`.
    ///
    /// A longer buffer is a failed call, and nothing is sent. So is a
    /// message that the host does not take, or answers with anything.
    fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap> {
        match self.pager.send(&mut self.platform, addr, size) {
            Ok(()) => Ok(()),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Asks the host for at most `size` bytes, and copies what it gives
    /// to guest memory: upstream's `recv_impl`. One request, for at most
    /// [`RECEIVE_MAX_SIZE`](crate::pager::RECEIVE_MAX_SIZE) bytes.
    ///
    /// As upstream, a buffer that is not writeable memory of the guest is
    /// not a reason to stop it: the answer is 0, the bytes of the host
    /// are lost, and those before the page that was refused are written.
    ///
    /// Anything else that the pager refuses stops the guest: an exchange
    /// that fails, a reply that is longer than what was asked for, a
    /// destination page that the host does not serve as it is. The host
    /// chooses what the guest receives, and may give it nothing; it does
    /// so with a reply, not by breaking the memory under the copy.
    fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap> {
        match self.pager.receive(&mut self.platform, addr, size) {
            Ok(count) => Ok(count),
            Err(PagerError::OutOfSection | PagerError::ReadOnly) => Ok(0),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Latches the exit, then tells the host: upstream's `exit_impl`.
    ///
    /// The request is sent in the branch that the verdict of the halt
    /// state opens, with the code that it holds: the exit of a run that
    /// was stopped before, or with another code, tells the host nothing.
    fn exit(&mut self, code: u32) {
        self.halt.exit(code);

        let mut flow = FlowSig::new();
        let verdict = self.halt.verdict(&mut flow);
        gs_if!((verdict.exited_with(code)) {
            // Reached any other way, `unseal` calls the glitch handler,
            // and the code that leaves is another one.
            let code = code ^ flow.unseal(TOLD);
            // Best effort, as upstream: the guest has ended, whatever
            // the host makes of it.
            let _ = self.pager.report_exit(&mut self.platform, code);
        });
    }

    fn trap(&mut self, trap: Trap, code: u32) {
        self.halt.trap(trap, code);
    }

    /// Gives the text to the platform: [`Platform::debug`].
    fn debug(&mut self, text: &[u8]) {
        self.platform.debug(text);
    }
}

/// A machine and the table of its system calls, for the time of a call
/// of [`Vm::run`]: what the processor is given as its [`Bus`].
struct Wired<'a, P, const CODE: usize, const STACK: usize, const DATA: usize> {
    machine: &'a mut Paged<P, CODE, STACK, DATA>,
    syscalls: &'a [Syscall<Paged<P, CODE, STACK, DATA>>],
}

impl<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize> Bus
    for Wired<'_, P, CODE, STACK, DATA>
{
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        self.machine.load(addr, width)
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        self.machine.store(addr, width, value)
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        // Kept for the detail of a call that the machine fails.
        self.machine.number = cpu.regs[reg::T0];
        ecall::dispatch(self.syscalls, self.machine, cpu)
    }
}

impl<P: Platform, const CODE: usize, const STACK: usize, const DATA: usize> Runnable
    for Wired<'_, P, CODE, STACK, DATA>
{
    fn halt_mut(&mut self) -> &mut Halt {
        &mut self.machine.halt
    }

    fn fetch(&mut self, pc: u32) -> Result<u32, Trap> {
        self.machine.fetch(pc)
    }

    fn executing(&mut self, after: u32) {
        self.machine.after = after;
    }
}
