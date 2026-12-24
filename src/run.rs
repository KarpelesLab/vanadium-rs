// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The run loop of a machine: fetch, execute, and stop when the halt
//! state says so.
//!
//! The flat machine ([`flat`](crate::flat)) and the streaming one
//! ([`vm`](crate::vm)) differ in their memory, not in how they run a
//! guest. This is the loop of both, so that there is one piece of code to
//! read, to test and to fault: the port of the loop of upstream's `vh_run`
//! (`vm/tests/hardening/mapper_protected.c`) and of `stream_run_app`
//! (`vm/src/stream.c`).
//!
//! The loop decides nothing. It tests the halt state once per instruction,
//! cheaply, and latches what only it can see: what the interpreter itself
//! reports, and a system call that failed without stopping the guest. The
//! judgement is [`Halt::verdict`], once, by the machine that called.

use crate::cpu::{Bus, Cpu, Trap, instruction_size, reg};
use crate::halt::Halt;

/// What the run loop needs of a machine, besides the [`Bus`] that the
/// processor reaches it through.
pub(crate) trait Runnable: Bus {
    /// The halt state of the run.
    fn halt_mut(&mut self) -> &mut Halt;

    /// Fetches the instruction at `pc`: 32 bits, of which a 16-bit
    /// instruction is the low half.
    ///
    /// A refusal is latched in the halt state by the machine, in the
    /// branch that refuses and before the `Err` is returned
    /// ([`Trap::Fetch`], with `pc`): the loop only stops on it.
    fn fetch(&mut self, pc: u32) -> Result<u32, Trap>;

    /// Tells the machine where the instruction that is about to be
    /// executed ends: the detail that upstream records with an access
    /// that the instruction is refused.
    fn executing(&mut self, after: u32);
}

/// Runs the guest of `machine` on `cpu` until it halts, or for `budget`
/// instructions if there is a budget and the guest has not halted by
/// then.
///
/// Nothing is executed if the run is not running: not started, or halted.
/// When the loop ends on a halt, the halt state holds its cause, with
/// upstream's detail:
///
/// | Cause | Detail |
/// |---|---|
/// | [`Trap::IllegalInstruction`] | the instruction as fetched |
/// | [`Trap::Syscall`] | the number of the call |
/// | any other | the program counter after the instruction: see [`Cpu::execute`] |
///
/// The first cause stays: what the machine latched while it served the
/// instruction is not replaced here.
pub(crate) fn run<M: Runnable + ?Sized>(machine: &mut M, cpu: &mut Cpu, budget: Option<u32>) {
    let mut left = budget;
    loop {
        if let Some(left) = left.as_mut() {
            let Some(rest) = left.checked_sub(1) else {
                break;
            };
            *left = rest;
        }

        // The cheap test, once per instruction. Whatever stopped the
        // guest latched it; the judgement is after the loop.
        if !machine.halt_mut().is_running() {
            break;
        }

        let pc = cpu.pc;
        let Ok(inst) = machine.fetch(pc) else {
            break;
        };
        // Only the low 16 bits tell the length.
        machine.executing(pc.wrapping_add(instruction_size(inst as u16)));

        if let Err(trap) = cpu.execute(inst, machine) {
            // What the memory, the dispatch or the exit call stopped is
            // latched already. The rest is latched here: what the
            // interpreter reports, and a system call that failed.
            let halt = machine.halt_mut();
            if halt.is_running() {
                let detail = match trap {
                    Trap::IllegalInstruction => inst,
                    Trap::Syscall | Trap::Exit => cpu.regs[reg::T0],
                    Trap::Fetch | Trap::Load | Trap::Store | Trap::Breakpoint | Trap::Buffer => {
                        cpu.pc
                    }
                };
                halt.trap(trap, detail);
            }
            break;
        }
    }
}
