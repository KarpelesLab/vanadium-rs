// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The debug call of upstream's `vm/src/ecall_debug.c`: a text of the
//! guest for whoever debugs it.

#[cfg(feature = "debug")]
use glitchshield::{SecU32, gs_if};

use super::Machine;
#[cfg(feature = "debug")]
use crate::cpu::reg;
use crate::cpu::{Cpu, Trap};

#[cfg(test)]
mod tests;

/// The most bytes that one debug call prints. Upstream's buffer has 1024
/// bytes, and keeps one for the end of a C string.
pub const DEBUG_MAX_SIZE: u32 = 1023;

/// The debug call: the `a1` bytes of guest memory at `a0` are a text for
/// whoever debugs the guest. The registers are left as they are.
///
/// What the call does is decided when the crate is built, as upstream's
/// is by `HAS_DEBUG`:
///
/// * **without the `debug` feature**, which is the default, the call
///   succeeds and does nothing: the arguments are not read, whatever they
///   are, and neither is guest memory;
/// * **with the `debug` feature**, the bytes are copied from guest memory
///   and handed to the machine ([`Machine::debug`]), which prints them,
///   keeps them or drops them.
///
/// With the feature, a size above [`DEBUG_MAX_SIZE`] is a refused call:
/// the guest is stopped with [`Trap::Syscall`]. The size is what bounds
/// the bytes of the guest on the host stack, so it is compared in the
/// hardened domain, and the branch that refuses stops the guest
/// ([`Machine::trap`]). A text that is not all guest memory stops the
/// guest with [`Trap::Buffer`]: the machine refuses it, and for a text of
/// no byte the address is the machine's to judge too.
///
/// The text is on the stack while the call runs: 1023 bytes, in a build
/// with the feature.
///
/// Upstream prints the bytes as a C string: up to the first zero byte, if
/// there is one. Here the machine is handed all of them.
pub fn debug<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    #[cfg(feature = "debug")]
    {
        hand_over(machine, cpu)
    }
    #[cfg(not(feature = "debug"))]
    {
        let _ = (machine, cpu);
        Ok(())
    }
}

/// Copies the text of the guest and hands it to the machine.
#[cfg(feature = "debug")]
fn hand_over<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let (addr, size) = (cpu.regs[reg::A0], cpu.regs[reg::A1]);
    let mut buffer = [0u8; DEBUG_MAX_SIZE as usize];

    // What bounds the guest's bytes on the host stack.
    gs_if!((SecU32::from(size).le(DEBUG_MAX_SIZE)) {
        let Some(text) = buffer.get_mut(..size as usize) else {
            // Not reached: the size is at most that of the buffer.
            return refuse(machine, cpu);
        };
        machine.read_guest(addr, text)?;
        machine.debug(text);
        Ok(())
    } else {
        refuse(machine, cpu)
    })
}

/// Stops the guest in the branch that refuses the size of its text.
#[cfg(feature = "debug")]
fn refuse<M: Machine + ?Sized>(machine: &mut M, cpu: &Cpu) -> Result<(), Trap> {
    machine.trap(Trap::Syscall, cpu.regs[reg::T0]);
    Err(Trap::Syscall)
}
