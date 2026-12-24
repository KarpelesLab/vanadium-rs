// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The latched halt state of a run, and its hardened verdict.
//!
//! A run is in one of these states, and only moves down the list:
//!
//! 1. not started: [`Halt::new`];
//! 2. running: [`Halt::start`];
//! 3. halted, for good: the guest exited ([`Halt::exit`]) or was stopped
//!    ([`Halt::trap`]).
//!
//! The run loop of a machine asks [`Halt::is_running`] before each
//! instruction, and [`Halt::verdict`] once, when it has stopped: that is
//! where a run becomes the one answer its caller acts on.
//!
//! This is the port of the halt state that upstream keeps twice: in
//! `vm/tests/hardening/mapper_protected.c` (`vh_halt`, and the end of
//! `vh_run`) and in `vm/src/stream.c` (`stream_halt`, and the end of
//! `stream_run_app`). Both machines of this crate use this one.
//!
//! # Hardening
//!
//! * The state is a [`SecState`]: one word with its complement, whose
//!   values are far apart. A fault does not turn "stopped on a refused
//!   store" into "exited": it leaves a word that is no state, which the
//!   verdict reports to the glitch handler.
//! * "Exited" is only ever written by [`Halt::exit`]. [`Halt::trap`] takes
//!   its cause from a [`Trap`], and no [`Trap`] is recorded as an exit.
//! * A state that has left "running" is not written again: the first
//!   cause stays. Nothing leads back to "running".
//! * Each change is read back: a store that did not happen is reported
//!   where it was skipped, not left for the verdict to trip on.
//! * The test of the run loop is cheap, one plain comparison of a
//!   protected word: anything but the one value that means "running"
//!   stops the loop. The verdict then checks that this word and the state
//!   say the same.
//! * The verdict answers "did the guest exit?" with a [`GsBool`], and
//!   records the answer in the [`FlowSig`] of its caller under
//!   [`STEP_EXIT`]: what the caller does on a clean exit can take a word
//!   it needs from [`FlowSig::unseal`], and is then out of reach of a
//!   fault that jumps past the test of the answer.
//!
//! ```
//! use glitchshield::{FlowSig, GsBool, Sealed, gs_if};
//! use vanadium_rs::cpu::Trap;
//! use vanadium_rs::halt::{Halt, Outcome, STEP_EXIT};
//!
//! /// What the caller releases when the guest exits with code 0, sealed
//! /// under the only path that may use it.
//! const APPROVED: Sealed = FlowSig::seal(&[STEP_EXIT], 0x5EA1_ED00);
//!
//! # glitchshield::set_glitch_handler(|reason| panic!("glitch: {reason:?}"));
//! let mut halt = Halt::new();
//! halt.start();
//! assert!(halt.is_running());
//!
//! // The guest calls exit(0)...
//! halt.exit(0);
//! assert!(!halt.is_running());
//! // ...and nothing that comes after changes how the run ended.
//! halt.trap(Trap::Store, 0x1234);
//!
//! let mut flow = FlowSig::new();
//! let verdict = halt.verdict(&mut flow);
//! assert_eq!(verdict.outcome(), Outcome::Exit(0));
//! let word = gs_if!((verdict.exited_with(0)) {
//!     Some(flow.unseal(APPROVED))
//! } else {
//!     None
//! });
//! assert_eq!(word, Some(0x5EA1_ED00));
//! ```

use glitchshield::consts::ENUM_11;
use glitchshield::{FlowSig, GsBool, SecState, SecU32, gs_enum, gs_if};

use crate::cpu::Trap;

#[cfg(test)]
mod tests;

/// Identifier under which [`Halt::verdict`] records in the flow signature
/// that the guest exited.
pub const STEP_EXIT: u32 = ENUM_11;

/// What the gate holds while the run is running.
const OPEN: u32 = GsBool::TRUE.to_raw();

/// What the gate holds before the run starts and after it halts.
const SHUT: u32 = GsBool::FALSE.to_raw();

gs_enum! {
    /// Where a run is. The codes are far apart: see [`gs_enum!`].
    enum State {
        /// Not started.
        Idle,
        /// The guest is running, or can go on: nothing stopped it.
        Running,
        /// The guest exited, with the exit system call.
        Exited,
        /// Stopped: an instruction could not be fetched.
        Fetch,
        /// Stopped: a load was refused.
        Load,
        /// Stopped: a store was refused.
        Store,
        /// Stopped: not an instruction of the machine.
        Illegal,
        /// Stopped: a system call was refused.
        Syscall,
        /// Stopped: a breakpoint.
        Break,
        /// Stopped: a system call was given a buffer outside guest memory.
        Buffer,
    }
}

impl State {
    /// The state that records `trap`.
    ///
    /// No trap gives [`State::Exited`]. A [`Trap::Exit`] that reaches this
    /// function is one that [`Halt::exit`] did not latch: it is recorded
    /// as what it then is, a system call that failed.
    const fn of(trap: Trap) -> Self {
        match trap {
            Trap::Fetch => Self::Fetch,
            Trap::Load => Self::Load,
            Trap::Store => Self::Store,
            Trap::IllegalInstruction => Self::Illegal,
            Trap::Breakpoint => Self::Break,
            Trap::Syscall | Trap::Exit => Self::Syscall,
            Trap::Buffer => Self::Buffer,
        }
    }
}

/// How a run ended, or where it is: the plain reading of a [`Verdict`].
///
/// The four cases are all there are, and a `match` on them needs no arm
/// for another: a run was not started, is running, has exited or was
/// stopped. What can grow is the list of the causes of a stop: [`Trap`]
/// may be given one more, and a `match` on the cause has an arm for those
/// that it does not know, which all say that the guest was stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The run was never started.
    NotStarted,
    /// The guest has not halted. A run loop that returns this has stopped
    /// for a reason of its own: its fuel ran out.
    Running,
    /// The guest exited with this code.
    Exit(u32),
    /// The guest was stopped: why, and the detail that the machine
    /// recorded with it (an address, an instruction, the number of a
    /// system call).
    ///
    /// The cause is never [`Trap::Exit`].
    Trap(Trap, u32),
}

/// The latched state of a run: not started, running, or halted with a
/// cause and a code. 24 bytes.
///
/// See the [module documentation](self).
#[derive(Debug)]
pub struct Halt {
    /// Where the run is.
    state: SecState<State>,
    /// The exit code, or the detail of a trap. Zero until the run halts.
    code: SecU32,
    /// [`OPEN`] while the state is [`State::Running`], [`SHUT`] otherwise:
    /// the word that [`Halt::is_running`] reads.
    gate: SecU32,
}

impl Halt {
    /// The state of a run that has not started.
    ///
    /// A machine creates it first and starts it last, when everything the
    /// run relies on has been checked: a machine whose setup was cut short
    /// does not run.
    pub const fn new() -> Self {
        Self {
            state: State::Idle.into_state(),
            code: SecU32::new(0),
            gate: SecU32::new(SHUT),
        }
    }

    /// Starts the run: from "not started" to "running".
    ///
    /// This is the only way to "running", and it only leaves "not
    /// started": on a run that has started, halted or not, it calls the
    /// glitch handler.
    pub fn start(&mut self) {
        self.state.transition(State::Idle, State::Running);
        self.gate.set(OPEN);
        // A store that did not happen leaves a state that does not run:
        // it is reported here rather than as a run that never started.
        (self.state.is(State::Running) & self.gate.eq(OPEN)).assert_true();
    }

    /// Is the guest to execute its next instruction?
    ///
    /// This is the test of the run loop, once per instruction: one
    /// integrity check and one plain comparison, not a hardened decision.
    /// It errs on the side of stopping: it is `true` for one value of the
    /// gate only, and a gate that is not a protected value at all is
    /// reported to the glitch handler. What the run then amounts to is for
    /// [`verdict`](Self::verdict) to say.
    pub fn is_running(&self) -> bool {
        self.gate.get() == OPEN
    }

    /// The guest exited with `code`: halts the run, for good.
    ///
    /// Only the exit system call calls this. If the run is not running,
    /// nothing changes: a guest that was stopped stays stopped for the
    /// reason it was stopped for.
    pub fn exit(&mut self, code: u32) {
        self.latch(State::Exited, code);
    }

    /// The guest is stopped because of `trap`: halts the run, for good.
    ///
    /// `code` is a detail for whoever reads the verdict: the address that
    /// was refused, the instruction, the number of the system call. A
    /// [`Trap::Exit`] is recorded as [`Trap::Syscall`]: an exit is latched
    /// by [`exit`](Self::exit) and by nothing else.
    ///
    /// If the run is not running, nothing changes: the first cause stays.
    pub fn trap(&mut self, trap: Trap, code: u32) {
        self.latch(State::of(trap), code);
    }

    /// Leaves "running" for `to`, with `code`. Does nothing in any other
    /// state.
    fn latch(&mut self, to: State, code: u32) {
        gs_if!((self.state.is(State::Running)) {
            self.code.set(code);
            self.state.set(to);
            // Last: the run loop goes on until the gate is shut, and by
            // then the state says why.
            self.gate.set(SHUT);
            // A store that did not happen leaves the previous value, which
            // is a valid one: "running", or a code of zero.
            (self.state.is(to) & self.code.eq(code) & self.gate.eq(SHUT)).assert_true();
        } else {
            // Halted already, or not started. It must be one of the two:
            // a word that is no state is not left for later.
            self.state.verify();
        });
    }

    /// The verdict of the run: the one hardened judgement, to be taken
    /// when the run loop has stopped.
    ///
    /// It checks the state before it reads it: the three words must be
    /// protected values, the state must be one of the states, and the
    /// gate that the run loop tested must say what the state says. A run
    /// that fails any of these is reported to the glitch handler.
    ///
    /// # Flow
    ///
    /// "The guest exited" is recorded in `flow` under [`STEP_EXIT`]. After
    /// any other end the signature is one that nothing expects.
    pub fn verdict(&self, flow: &mut FlowSig) -> Verdict {
        self.state.verify();
        self.code.verify();

        // The loop stopped on the gate, or on its fuel with the gate
        // open. Either way the gate is open for one state only.
        gs_if!((self.state.is(State::Running)) {
            self.gate.eq(OPEN).assert_true();
        } else {
            self.gate.eq(SHUT).assert_true();
        });

        let exited = self.state.is(State::Exited);
        flow.grant(STEP_EXIT, exited);

        Verdict {
            exited,
            code: self.code.clone(),
            outcome: self.outcome(),
        }
    }

    /// The state, decoded.
    fn outcome(&self) -> Outcome {
        let code = self.code.get();
        match self.state.get() {
            State::Idle => Outcome::NotStarted,
            State::Running => Outcome::Running,
            State::Exited => Outcome::Exit(code),
            State::Fetch => Outcome::Trap(Trap::Fetch, code),
            State::Load => Outcome::Trap(Trap::Load, code),
            State::Store => Outcome::Trap(Trap::Store, code),
            State::Illegal => Outcome::Trap(Trap::IllegalInstruction, code),
            State::Syscall => Outcome::Trap(Trap::Syscall, code),
            State::Break => Outcome::Trap(Trap::Breakpoint, code),
            State::Buffer => Outcome::Trap(Trap::Buffer, code),
        }
    }
}

impl Default for Halt {
    fn default() -> Self {
        Self::new()
    }
}

/// How a run ended: what [`Halt::verdict`] returns.
///
/// The answers that a caller acts on are [`GsBool`]: branch on them with
/// [`gs_if!`]. [`outcome`](Self::outcome) is the same verdict as a plain
/// value, for logs, diagnostics and tests.
#[derive(Clone, Debug)]
pub struct Verdict {
    /// Did the guest exit?
    exited: GsBool,
    /// The exit code, or the detail of a trap.
    code: SecU32,
    /// The plain reading.
    outcome: Outcome,
}

impl Verdict {
    /// Did the guest exit, with the exit system call?
    ///
    /// # What `TRUE` has established
    ///
    /// The run was started, the guest called exit while it was running,
    /// and the state was the one of an exit when the verdict was taken.
    /// `FALSE` is every other end: stopped on a trap, out of fuel, never
    /// started.
    pub fn exited(&self) -> GsBool {
        self.exited
    }

    /// Did the guest exit with this code?
    ///
    /// [`exited`](Self::exited), and the code that the guest gave to the
    /// exit system call is `code`. The comparison is a hardened one: use
    /// this where the code is what the caller acts on.
    pub fn exited_with(&self, code: u32) -> GsBool {
        self.exited & self.code.eq(code)
    }

    /// The code of the run: the exit code after an exit, the detail of the
    /// trap after a trap, zero otherwise.
    ///
    /// It is the protected value, for a caller that compares it: `get` on
    /// it gives a plain integer.
    pub fn code(&self) -> &SecU32 {
        &self.code
    }

    /// The verdict as a plain value.
    ///
    /// Not for a decision that matters: a plain value is one flipped bit
    /// away from another one. Decide on [`exited`](Self::exited) or
    /// [`exited_with`](Self::exited_with).
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }
}
