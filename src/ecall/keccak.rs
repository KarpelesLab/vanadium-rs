// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The three Keccak-256 calls of upstream's `vm/src/ecall_keccak256.c`,
//! and the hash itself.
//!
//! What a guest sees of them, the context it keeps and the rule a context
//! has to meet are in the documentation of [`ecall`](super). This is how
//! they are made.
//!
//! * **One buffer.** A call holds the context of the guest on its stack
//!   as the 400 bytes it read, and works in them: the message is read
//!   from guest memory straight into the `message` field, a block is
//!   absorbed from there, and the same bytes are written back. The
//!   permutation has the state as 25 words on the stack for as long as
//!   it runs. A call takes the same stack whatever the size of the
//!   message: about 1 KiB on a Cortex-M0.
//! * **The hash** is written from FIPS 202: the five steps of Keccak-f on
//!   the 25 lanes of the state, lane `(x, y)` at index `x + 5 * y`, and
//!   the sponge at the rate of Keccak-256, 136 bytes. The round constants
//!   and the walk of rho and pi are computed by the compiler from the
//!   formulas of the standard. The padding is the original one of Keccak,
//!   the bytes `01 00 .. 00 80`: SHA3-256 pads with `06`, and is another
//!   hash.
//! * **No index.** The fields are reached through checked splits and the
//!   lanes through iterators, so that nothing here can panic.

use glitchshield::{GsBool, SecU32, SecUsize, ct, gs_if};

use super::Machine;
use crate::cpu::{Cpu, Trap, reg};

#[cfg(test)]
mod kat;
#[cfg(test)]
pub(crate) mod reference;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// Size of the context of a Keccak-256 hash in guest memory, in bytes:
/// upstream's `sizeof(SHA3_CTX)`.
pub const KECCAK256_CONTEXT_SIZE: usize = 400;

/// Size of a Keccak-256 digest, in bytes.
pub const KECCAK256_DIGEST_SIZE: usize = 32;

/// Size of the `hash` field: the 1600 bits of the state.
const STATE_SIZE: usize = 200;

/// Size of the `message` field: upstream's library has room for the
/// longest block of its family.
const MESSAGE_SIZE: usize = 192;

/// The rate of Keccak-256, in bytes: the size of a block of the message,
/// and what the `block_size` field holds.
const RATE: usize = 136;

/// The round constants of iota: FIPS 202, algorithms 5 and 6.
///
/// Bit `2^j - 1` of the constant of round `i` is the bit `j + 7 * i` of a
/// shift register of polynomial `x^8 + x^6 + x^5 + x^4 + 1` that starts
/// at 1.
static ROUND_CONSTANTS: [u64; 24] = {
    let mut constants = [0u64; 24];
    let mut register: u8 = 1;
    let mut round = 0;
    while round < 24 {
        let mut j = 0;
        while j < 7 {
            if register & 1 != 0 {
                constants[round] |= 1 << ((1u32 << j) - 1);
            }
            let feedback = if register & 0x80 != 0 { 0x71 } else { 0 };
            register = (register << 1) ^ feedback;
            j += 1;
        }
        round += 1;
    }
    constants
};

/// Rho and pi as one walk: FIPS 202, algorithms 2 and 3.
///
/// Rho rotates the lane at the `t`-th position of a walk that starts at
/// `(1, 0)` and goes from `(x, y)` to `(y, 2x + 3y)`, by
/// `(t + 1)(t + 2) / 2` bits. Pi moves the lane at `(x, y)` to
/// `(y, 2x + 3y)`: to the next position of the same walk. So step `t` of
/// the walk has an index, where the lane it carries goes, and the
/// rotation of that lane.
static WALK: [(u8, u8); 24] = {
    let mut walk = [(0u8, 0u8); 24];
    let (mut x, mut y) = (1usize, 0usize);
    let mut t = 0;
    while t < 24 {
        (x, y) = (y, (2 * x + 3 * y) % 5);
        walk[t] = ((x + 5 * y) as u8, ((t + 1) * (t + 2) / 2 % 64) as u8);
        t += 1;
    }
    walk
};

/// Keccak-f\[1600\]: the 24 rounds, on the 25 lanes of the state.
fn permute(lanes: &mut [u64; 25]) {
    for constant in &ROUND_CONSTANTS {
        // Theta: each lane takes the parity of two columns, the one
        // before its own and, rotated by one bit, the one after.
        let (rows, _) = lanes.as_chunks_mut::<5>();
        let mut parity = [0u64; 5];
        for row in rows.iter() {
            for (parity, lane) in parity.iter_mut().zip(row) {
                *parity ^= *lane;
            }
        }
        let [p0, p1, p2, p3, p4] = parity;
        let mix = [
            p4 ^ p1.rotate_left(1),
            p0 ^ p2.rotate_left(1),
            p1 ^ p3.rotate_left(1),
            p2 ^ p4.rotate_left(1),
            p3 ^ p0.rotate_left(1),
        ];
        for row in rows.iter_mut() {
            for (lane, mix) in row.iter_mut().zip(&mix) {
                *lane ^= *mix;
            }
        }

        // Rho and pi: the lane that the walk carries is rotated and put
        // down at the next position, whose lane is carried on.
        let mut carried = match lanes.get(1) {
            Some(lane) => *lane,
            // Not reached: there are 25 lanes.
            None => 0,
        };
        for &(to, by) in &WALK {
            if let Some(lane) = lanes.get_mut(usize::from(to)) {
                carried = core::mem::replace(lane, carried.rotate_left(u32::from(by)));
            }
        }

        // Chi: each lane takes the two that follow it in its row.
        let (rows, _) = lanes.as_chunks_mut::<5>();
        for row in rows.iter_mut() {
            let [a, b, c, d, e] = *row;
            *row = [
                a ^ (!b & c),
                b ^ (!c & d),
                c ^ (!d & e),
                d ^ (!e & a),
                e ^ (!a & b),
            ];
        }

        // Iota.
        if let Some(lane) = lanes.first_mut() {
            *lane ^= *constant;
        }
    }
}

/// Absorbs the block that is in the first 136 bytes of `message`: adds it
/// to the state, and permutes the state.
///
/// The state is in `hash` as the guest keeps it, 25 lanes of 8 bytes,
/// little-endian. It is 25 words on this stack while the permutation
/// runs.
fn absorb(hash: &mut [u8; STATE_SIZE], message: &[u8; MESSAGE_SIZE]) {
    let mut lanes = [0u64; 25];
    let (words, _) = hash.as_chunks::<8>();
    for (lane, word) in lanes.iter_mut().zip(words) {
        *lane = u64::from_le_bytes(*word);
    }
    // The rate is 17 lanes. The lanes after them are the capacity: no
    // byte of the message reaches them.
    let (block, _) = message.as_chunks::<8>();
    for (lane, word) in lanes.iter_mut().zip(block).take(RATE / 8) {
        *lane ^= u64::from_le_bytes(*word);
    }

    permute(&mut lanes);

    let (words, _) = hash.as_chunks_mut::<8>();
    for (word, lane) in words.iter_mut().zip(&lanes) {
        *word = lane.to_le_bytes();
    }
}

/// The context of a hash on the host side: the bytes of the guest, as
/// they are read from its memory and written to it.
struct Context([u8; KECCAK256_CONTEXT_SIZE]);

impl Context {
    /// Zeroes: where the bytes of the guest are read to. It is not a
    /// context that a call takes, so a read that did not happen ends in
    /// a refusal.
    const fn zeroed() -> Self {
        Self([0; KECCAK256_CONTEXT_SIZE])
    }

    /// The four fields. Always `Some`: they are the 400 bytes.
    fn fields(&mut self) -> Option<Fields<'_>> {
        let (hash, after) = self.0.split_first_chunk_mut::<STATE_SIZE>()?;
        let (message, after) = after.split_first_chunk_mut::<MESSAGE_SIZE>()?;
        let (rest, after) = after.split_first_chunk_mut::<4>()?;
        let block_size = after.first_chunk_mut::<4>()?;
        Some(Fields {
            hash,
            message,
            rest,
            block_size,
        })
    }
}

/// The fields of a [`Context`], in the layout of upstream's `SHA3_CTX`.
struct Fields<'c> {
    /// The state of the sponge.
    hash: &'c mut [u8; STATE_SIZE],
    /// The bytes of the message that do not make a block yet, in the
    /// first [`RATE`] bytes.
    message: &'c mut [u8; MESSAGE_SIZE],
    /// How many bytes of `message` wait, little-endian.
    rest: &'c mut [u8; 4],
    /// The rate, little-endian.
    block_size: &'c mut [u8; 4],
}

impl Fields<'_> {
    /// Is this a context that the calls of this module write?
    ///
    /// This is the decision of the update and final calls: what the guest
    /// hands over is used as a context after it, and not before.
    ///
    /// # What `TRUE` has established
    ///
    /// `block_size` is 136 and `rest` is below 136, both compared in the
    /// hardened domain: `rest` is an offset in the first 136 bytes of
    /// `message`, where it is used as one. And the bytes of `message`
    /// after those 136 are zero, as these calls leave them.
    fn acceptable(&self) -> GsBool {
        let block_size = SecU32::from(u32::from_le_bytes(*self.block_size)).eq(RATE as u32);
        let rest = SecU32::from(u32::from_le_bytes(*self.rest)).lt(RATE as u32);
        let unused = match self.message.get(RATE..) {
            Some(unused) => ct::eq(unused, &[0; MESSAGE_SIZE - RATE]),
            // Not reached: `message` is longer than a block.
            None => GsBool::FALSE,
        };
        block_size & rest & unused
    }

    /// Adds the `left` bytes of guest memory at `from` to the message of
    /// an acceptable context.
    ///
    /// The bytes are read into `message` after those that wait there, at
    /// most a block at a time, and a block that is complete is absorbed.
    /// On `Err` the guest is stopped, and the context is not to be
    /// written back.
    fn add<M: Machine + ?Sized>(
        &mut self,
        machine: &mut M,
        number: u32,
        mut from: u32,
        mut left: u32,
    ) -> Result<(), Trap> {
        // The last byte of the message must have an address. The machine
        // decides on each piece: this only keeps the pieces from going on
        // at address zero.
        if left != 0 && from.checked_add(left.wrapping_sub(1)).is_none() {
            return Err(Trap::Buffer);
        }

        let mut rest = u32::from_le_bytes(*self.rest) as usize;
        while left > 0 {
            // What is left of the message, or what completes the block.
            let count = left.min(RATE.saturating_sub(rest) as u32);
            let end = rest.wrapping_add(count as usize);

            // What bounds the guest's bytes in the buffer of the context.
            gs_if!((SecUsize::from(end).le(RATE)) {
                let Some(piece) = self.message.get_mut(rest..end) else {
                    // Not reached: the piece is in the block.
                    return refuse(machine, number);
                };
                machine.read_guest(from, piece)?;
            } else {
                // Not reached either.
                return refuse(machine, number);
            });

            rest = end;
            if rest == RATE {
                absorb(self.hash, self.message);
                rest = 0;
            }
            from = from.wrapping_add(count);
            left = left.wrapping_sub(count);
        }

        *self.rest = (rest as u32).to_le_bytes();
        Ok(())
    }

    /// Ends the message of an acceptable context, and returns its digest:
    /// the padding of Keccak (a 1 bit, zeroes, a 1 bit) fills the block
    /// after the bytes that wait, the block is absorbed, and the digest
    /// is the start of the state.
    ///
    /// `None` is not reached: `rest` is below a block.
    fn finish(&mut self) -> Option<&[u8; KECCAK256_DIGEST_SIZE]> {
        let rest = u32::from_le_bytes(*self.rest) as usize;
        let padding = self.message.get_mut(rest..RATE)?;
        padding.fill(0);
        *padding.first_mut()? = 0x01;
        *padding.last_mut()? |= 0x80;
        absorb(self.hash, self.message);
        self.hash.first_chunk()
    }
}

/// Stops the guest in the branch that refuses its context.
fn refuse<M: Machine + ?Sized>(machine: &mut M, number: u32) -> Result<(), Trap> {
    machine.trap(Trap::Syscall, number);
    Err(Trap::Syscall)
}

/// Writes the answer of a call to the whole of `a0`: 1 if it succeeded,
/// 0 if not.
fn answer(cpu: &mut Cpu, result: Result<(), Trap>) -> Result<(), Trap> {
    cpu.regs[reg::A0] = u32::from(result.is_ok());
    result
}

/// The Keccak-256 init call: starts a hash in the context at `a0`.
///
/// The [`KECCAK256_CONTEXT_SIZE`] bytes at `a0` become the context of an
/// empty message: zeroes, and the rate in the last field. What they held
/// does not matter. As upstream, they are read before they are written,
/// and what was read is dropped: a machine that fetches guest memory from
/// a host fetches the same pages in the same order.
///
/// The result is in the whole of `a0`: 1. A context that is not all
/// writeable guest memory stops the guest with [`Trap::Buffer`], and
/// nothing is written.
pub fn keccak256_init<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let result = init(machine, cpu.regs[reg::A0]);
    answer(cpu, result)
}

fn init<M: Machine + ?Sized>(machine: &mut M, at: u32) -> Result<(), Trap> {
    let mut context = Context::zeroed();
    machine.read_guest(at, &mut context.0)?;

    context.0.fill(0);
    let Some(fields) = context.fields() else {
        // Not reached.
        return Err(Trap::Syscall);
    };
    *fields.block_size = (RATE as u32).to_le_bytes();
    machine.write_guest(at, &context.0)
}

/// The Keccak-256 update call: adds the `a2` bytes of guest memory at
/// `a1` to the message of the context at `a0`.
///
/// The context is read, checked against
/// [the rule](super#the-context-of-a-hash), and written back when the
/// whole message has been taken; the result is then 1, in the whole of
/// `a0`. An update of no byte reads no message: it checks the context and
/// writes it back as it is.
///
/// The guest is stopped, and its memory is as it was:
///
/// * with [`Trap::Syscall`], if the context is not one that these calls
///   write. The refusal is decided in the hardened domain, and the branch
///   that refuses stops the guest ([`Machine::trap`]);
/// * with [`Trap::Buffer`], if the context is not all writeable guest
///   memory, or the message not all guest memory.
///
/// # The message
///
/// As upstream, the size has no limit of its own. The message is read
/// from the machine in pieces: what completes the block that waits in the
/// context, then a block at a time, at most 136 bytes each, into the
/// context that the call holds. The call takes the same stack whatever
/// the size.
///
/// The end of each piece in that buffer is compared with the size of a
/// block in the hardened domain before the piece is read: it is what
/// keeps bytes of the guest inside the buffer. The loop itself is plain.
/// A piece that a fault skips or repeats gives the digest of another
/// message, to the guest that asked: nothing of the host depends on it.
///
/// What follows from the pieces: each one is decided by the machine on
/// its own, so a message that the machine would refuse as a whole is
/// refused at the piece that reaches what it refuses, and the context of
/// the guest is not written.
pub fn keccak256_update<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let number = cpu.regs[reg::T0];
    let (at, from, size) = (cpu.regs[reg::A0], cpu.regs[reg::A1], cpu.regs[reg::A2]);
    let result = update(machine, number, at, from, size);
    answer(cpu, result)
}

fn update<M: Machine + ?Sized>(
    machine: &mut M,
    number: u32,
    at: u32,
    from: u32,
    size: u32,
) -> Result<(), Trap> {
    let mut context = Context::zeroed();
    machine.read_guest(at, &mut context.0)?;
    let Some(mut fields) = context.fields() else {
        // Not reached.
        return Err(Trap::Syscall);
    };

    gs_if!((fields.acceptable()) {
        fields.add(machine, number, from, size)?;
    } else {
        return refuse(machine, number);
    });

    machine.write_guest(at, &context.0)
}

/// The Keccak-256 final call: writes to `a1` the digest of the message of
/// the context at `a0`, [`KECCAK256_DIGEST_SIZE`] bytes.
///
/// The context is read and checked against
/// [the rule](super#the-context-of-a-hash). As upstream, it is not
/// written: after the call it still is the context of the message so far,
/// and the guest can add to it, or end it again. A digest buffer that
/// overlaps the context overwrites that part of it.
///
/// The result is 1, in the whole of `a0`. The guest is stopped, and its
/// memory is as it was:
///
/// * with [`Trap::Syscall`], if the context is not one that these calls
///   write: decided in the hardened domain, as for
///   [an update](keccak256_update);
/// * with [`Trap::Buffer`], if the context is not all guest memory, or
///   the 32 bytes at `a1` not all writeable guest memory.
pub fn keccak256_final<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let number = cpu.regs[reg::T0];
    let (at, to) = (cpu.regs[reg::A0], cpu.regs[reg::A1]);
    let result = finish(machine, number, at, to);
    answer(cpu, result)
}

fn finish<M: Machine + ?Sized>(machine: &mut M, number: u32, at: u32, to: u32) -> Result<(), Trap> {
    let mut context = Context::zeroed();
    machine.read_guest(at, &mut context.0)?;
    let Some(mut fields) = context.fields() else {
        // Not reached.
        return Err(Trap::Syscall);
    };

    gs_if!((fields.acceptable()) {
        let Some(digest) = fields.finish() else {
            // Not reached.
            return refuse(machine, number);
        };
        machine.write_guest(to, digest)
    } else {
        refuse(machine, number)
    })
}
