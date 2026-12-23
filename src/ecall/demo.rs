// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The two demonstration calls of upstream's `vm/src/ecall_demo.c`: small
//! enough to be checked from a hand-assembled guest.

use glitchshield::{SecU32, gs_if};

use super::{MAX_IO_SIZE, Machine};
use crate::cpu::{Cpu, Trap, reg};

/// How many bytes [`reverse`] holds of each end of the buffer at a time.
/// Twice this is what the call costs in host stack.
const CHUNK: usize = 64;

/// The host-add call: `a0 = a0 + 100`, wrapping. Host computation only,
/// no guest memory.
pub fn host_add<M: Machine + ?Sized>(_machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    cpu.regs[reg::A0] = cpu.regs[reg::A0].wrapping_add(100);
    Ok(())
}

/// The reverse call: reverses in place the `a1` bytes of guest memory at
/// `a0`. The registers are left as they are.
///
/// As upstream, the size is from 1 to [`MAX_IO_SIZE`], and anything else
/// is a failed call ([`Trap::Syscall`]). A buffer that is not all
/// writeable guest memory stops the guest with [`Trap::Buffer`]: the
/// machine refuses it.
///
/// Upstream reverses through a pointer to the whole buffer. Here the
/// bytes go through the machine and are held on the host side, so they
/// are bounded: the call swaps the two ends of the buffer 64 bytes at a
/// time, towards the middle, and needs 128 bytes of stack whatever the
/// size. The bound is the size of the two arrays, and the count of each
/// round is compared with it in the hardened domain before it is used.
///
/// What follows from the rounds: each access is decided by the machine on
/// its own, so a buffer that the machine would refuse as a whole is
/// refused at the round that reaches the part it refuses, and the rounds
/// before it stay done. The guest is stopped all the same.
pub fn reverse<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let addr = cpu.regs[reg::A0];
    let size = cpu.regs[reg::A1];

    if size == 0 || size > MAX_IO_SIZE {
        return Err(Trap::Syscall);
    }
    // The last byte must have an address. Each access is checked again
    // by the machine: this only keeps the two ends from meeting around
    // the top of the address space.
    if addr.checked_add(size.wrapping_sub(1)).is_none() {
        return Err(Trap::Buffer);
    }

    let mut front = [0u8; CHUNK];
    let mut back = [0u8; CHUNK];
    // The bytes from `low` up to `low + left` are still to be swapped.
    let mut low = addr;
    let mut left = size;

    while left >= 2 {
        // At least one byte and at most half of what is left: the two
        // ends do not overlap.
        let count = (left / 2).min(CHUNK as u32);
        let high = low.wrapping_add(left.wrapping_sub(count));

        // What bounds the guest's bytes on the host stack.
        gs_if!((SecU32::from(count).le(CHUNK as u32)) {
            let (Some(first), Some(last)) = (
                front.get_mut(..count as usize),
                back.get_mut(..count as usize),
            ) else {
                // Not reached: `count` is at most `CHUNK`.
                return Err(Trap::Syscall);
            };
            machine.read_guest(low, first)?;
            machine.read_guest(high, last)?;
            // Each byte of one end for the byte of the other end that is
            // as far from the middle.
            for (near, far) in first.iter_mut().zip(last.iter_mut().rev()) {
                core::mem::swap(near, far);
            }
            machine.write_guest(low, first)?;
            machine.write_guest(high, last)?;
        } else {
            // Not reached either.
            return Err(Trap::Syscall);
        });

        low = low.wrapping_add(count);
        left = left.wrapping_sub(count.wrapping_mul(2));
    }

    if left == 1 {
        // The middle byte of an odd size stays where it is. It is part of
        // the buffer all the same, and must be writeable guest memory as
        // the rest: it is written back as it was read.
        let mut middle = [0u8; 1];
        machine.read_guest(low, &mut middle)?;
        machine.write_guest(low, &middle)?;
    }

    Ok(())
}
