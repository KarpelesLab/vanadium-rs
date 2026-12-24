// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The system calls of the guest: the hardened dispatch and the calls
//! themselves.
//!
//! A guest reaches the host with `ecall`: the number of the call in `t0`,
//! its arguments in `a0` to `a2`, its result in `a0`. This is the only
//! way from the guest into host code, and [`dispatch`] is its only door:
//! a number that is not in the table of the machine stops the guest, and
//! no host code runs for it.
//!
//! The machine brings the table: a slice of [`Syscall`], each a number and
//! the function that serves it. [`Syscall::UPSTREAM`] is the table of the
//! calls of this module; an embedder that has calls of its own writes
//! another table, with these and its own, and the dispatch is the same.
//! The calls reach the machine through the [`Machine`] trait.
//!
//! This is the port of upstream's `vm/src/ecall_dispatcher.c`,
//! `vm/src/ecall_debug.c`, `vm/src/ecall_keccak256.c` and
//! `vm/src/ecall_demo.c`, and [`Machine`] is the part of `vm/src/ecall.h`
//! that upstream's calls are linked with.
//!
//! # The calls
//!
//! | Number | Call | Arguments | Result in `a0` |
//! |---|---|---|---|
//! | [1](number::DEBUG) | [`debug()`] | `a0`: address, `a1`: size | unchanged |
//! | [2](number::EXIT) | [`exit`] | `a0`: code | none: the guest does not resume |
//! | [10](number::KECCAK256_INIT) | [`keccak256_init`] | `a0`: context | 1 |
//! | [11](number::KECCAK256_UPDATE) | [`keccak256_update`] | `a0`: context, `a1`: address, `a2`: size | 1 |
//! | [12](number::KECCAK256_FINAL) | [`keccak256_final`] | `a0`: context, `a1`: address of the digest | 1 |
//! | [20](number::SEND) | [`send`] | `a0`: address, `a1`: size | 1 |
//! | [21](number::RECV) | [`recv`] | `a0`: address, `a1`: size | number of bytes received |
//! | [30](number::HOST_ADD) | [`host_add`] | `a0`: a number | the number plus 100 |
//! | [31](number::REVERSE) | [`reverse`] | `a0`: address, `a1`: size | unchanged |
//!
//! The debug call hands the text of the guest to the machine in a build
//! with the `debug` feature of this crate. Without the feature, which is
//! the default, it is served and does nothing.
//!
//! # Results
//!
//! A result is the whole of `a0`: 0 or 1 for a call that answers yes or
//! no, the number of bytes for a call that answers a size. A call changes
//! no other register.
//!
//! Upstream stores a result through a union whose members have the width
//! of the C types of the host (`bool`, `size_t`, a pointer), so how many
//! bytes a result overwrites there follows the host. Here it is 32 bits,
//! whatever the host: a guest reads the same `a0` on every device.
//!
//! A call that answers yes or no and fails leaves 0, and stops the guest:
//! the 0 is for whoever looks at the registers afterwards.
//!
//! # The context of a hash
//!
//! Keccak-256 is computed by the machine, and the state of a hash is kept
//! by the guest between the calls: [`KECCAK256_CONTEXT_SIZE`] bytes of its
//! memory, which the three calls read, and which
//! [init](keccak256_init) and [update](keccak256_update) write. The
//! layout is that of upstream's `SHA3_CTX` (`vm/thirdparty/sha3/sha3.h`),
//! which a guest knows as `sha3_ctx_t`: 400 bytes without padding,
//! little-endian, for a 32-bit guest as for the hosts upstream is built
//! on.
//!
//! | Offset | Size | Field | What it holds |
//! |---|---|---|---|
//! | 0 | 200 | `hash` | the state of the sponge: 25 words of 64 bits |
//! | 200 | 192 | `message` | in its first 136 bytes, the bytes of the message that do not make a block yet |
//! | 392 | 4 | `rest` | how many bytes wait in `message` |
//! | 396 | 4 | `block_size` | 136: the rate of Keccak-256, in bytes |
//!
//! The format is part of the guest ABI: a guest may copy a context, and
//! end two hashes that started as one.
//!
//! The guest is not trusted with it. An update or a final takes a context
//! that these calls can have written, and no other:
//!
//! 1. `block_size` is 136;
//! 2. `rest` is below 136;
//! 3. the 56 bytes of `message` after its first 136 are zero.
//!
//! The first two are compared in the hardened domain, and the answer is
//! what opens the rest of the call: `rest` is then an offset in a buffer
//! of the host. The 200 bytes of `hash` and the first 136 of `message`
//! are data, which every value is acceptable for: whatever they hold, a
//! call reads and writes the context, the message and the digest, and
//! nothing else.
//!
//! A context that is refused stops the guest with [`Trap::Syscall`], in
//! the branch that refuses, and nothing is written to its memory.
//!
//! After an update, byte `i` of `message`, for `i` below 136, is the last
//! byte of the message that came at offset `i` of a block: the first
//! `rest` bytes are those that wait, and the others are left from blocks
//! that are absorbed, where no call reads them before it writes them.
//!
//! ## Differences from upstream
//!
//! * The port refuses a context whose block size is not the rate of
//!   Keccak-256, whose `rest` is not below it, or whose `message` has a
//!   byte that is not zero after its first 136. Upstream's library also
//!   computes the other hashes of its family, with other block sizes,
//!   and marks in `rest` a hash that has ended; the three calls never
//!   write either to guest memory.
//! * An update of no byte checks its context as any other update does.
//! * An update reads its message from the machine in pieces of at most a
//!   block, and each piece is decided by the machine on its own. On a
//!   machine that takes a buffer in one section, a message over two
//!   sections that touch is hashed if no piece is over both; upstream's
//!   harness asks for the whole message at once.
//! * A message whose last byte has no address is refused.
//! * Every byte of a message goes through `message`. Upstream's library
//!   absorbs a block where it lies, without the copy, when the machine
//!   hands it whole at a host address that is a multiple of 8: `message`
//!   then keeps, after its first `rest` bytes, bytes of an older block.
//!   Which blocks those are follows the machine and the host. The port
//!   leaves what upstream leaves when no block is absorbed where it
//!   lies, and the same digest in every case.
//! * With the `debug` feature, the machine is handed all the bytes of a
//!   debug call; upstream prints them up to the first zero byte.
//!
//! # Hardening
//!
//! The number is chosen by the guest, and what it selects is host code.
//! The dispatch is in three steps, as upstream's:
//!
//! 1. a plain scan of the table finds a candidate. A fault here gives
//!    another candidate or none;
//! 2. a hardened comparison authorizes it: the candidate is in the table
//!    and its number is the one asked for. This is the security decision,
//!    and its answer is a [`GsBool`], recorded in a [`FlowSig`] of the
//!    dispatch, which no caller sees;
//! 3. the handler is called at the index that comes out of
//!    [`FlowSig::unseal`]: reached without the authorization, the call
//!    site is reported to the glitch handler and computes another index.
//!
//! A refusal stops the guest where it is decided: the refusing branch
//! calls [`Machine::trap`] itself. The `Err` that travels back to the
//! processor is then no longer what keeps the guest from running on.
//!
//! The calls themselves are not hardened, except where they take a
//! decision that protects the host. What a call may read and write in
//! guest memory is decided by the machine, behind [`Machine`].
//!
//! Three decisions of the calls protect the host, and are taken in the
//! hardened domain, the access they open in the same block:
//!
//! * the size of a debug text, which bounds the bytes of the guest in a
//!   buffer of the host;
//! * the block size and the count of waiting bytes of a hash context,
//!   which the guest keeps: an update or a final uses that count as an
//!   offset in a buffer of the host;
//! * the end of each piece of a message in that buffer, and of each
//!   round of a reverse in its own.
//!
//! The hash itself is plain: the permutation, the padding, and the loop
//! that reads a message piece by piece. A fault there gives the guest
//! another digest of its own data, as a fault in its arithmetic would,
//! and nothing of the host depends on a digest of the guest.

use glitchshield::consts::ENUM_12;
use glitchshield::{FlowSig, GsBool, Sealed, SecU32, SecUsize, gs_if};

use crate::cpu::{Cpu, Trap, reg};

mod debug;
mod demo;
mod keccak;
#[cfg(test)]
mod on_flat;
#[cfg(test)]
mod tests;

/// A plain Keccak-256 on the context of the guest, for the models that
/// the tests of this crate compare a machine with.
#[cfg(test)]
pub(crate) use keccak::reference as keccak_reference;

pub use debug::{DEBUG_MAX_SIZE, debug};
pub use demo::{host_add, reverse};
pub use keccak::{
    KECCAK256_CONTEXT_SIZE, KECCAK256_DIGEST_SIZE, keccak256_final, keccak256_init,
    keccak256_update,
};

/// The numbers of the system calls: what the guest puts in `t0`. Upstream's
/// `mini-c-sdk/api/ecall-nr.h`.
pub mod number {
    /// Prints a text of the guest: [`debug`](super::debug()).
    pub const DEBUG: u32 = 1;
    /// Ends the guest: [`exit`](super::exit).
    pub const EXIT: u32 = 2;
    /// Starts a Keccak-256 hash: [`keccak256_init`](super::keccak256_init).
    pub const KECCAK256_INIT: u32 = 10;
    /// Adds a message to a Keccak-256 hash:
    /// [`keccak256_update`](super::keccak256_update).
    pub const KECCAK256_UPDATE: u32 = 11;
    /// Ends a Keccak-256 hash: [`keccak256_final`](super::keccak256_final).
    pub const KECCAK256_FINAL: u32 = 12;
    /// Sends a buffer to the host: [`send`](super::send).
    pub const SEND: u32 = 20;
    /// Receives a buffer from the host: [`recv`](super::recv).
    pub const RECV: u32 = 21;
    /// Demonstration: adds 100 to a number, [`host_add`](super::host_add).
    pub const HOST_ADD: u32 = 30;
    /// Demonstration: reverses a buffer of the guest in place,
    /// [`reverse`](super::reverse).
    pub const REVERSE: u32 = 31;
}

/// The largest buffer that a call moves between the guest and the host in
/// one piece, in bytes. Upstream's `ECALL_IO_MAX_SIZE`.
///
/// It bounds what a call does for one `ecall`. It is not what keeps the
/// guest inside its memory: that is the machine's check, on every access.
pub const MAX_IO_SIZE: u32 = 4096;

/// Identifier under which [`dispatch`] records in its flow signature that
/// the number of the call is in the table. That signature is made for one
/// call and no caller sees it: the identifier is not public.
const STEP_AUTHORIZED: u32 = ENUM_12;

/// What the index of the handler is combined with: zero on the path of an
/// authorized call, and on no other.
const SLOT: Sealed = FlowSig::seal(&[STEP_AUTHORIZED], 0);

/// What the system calls need from the machine they are called on: guest
/// memory, the host on the other side, and the end of the run.
///
/// The first five methods are the functions that upstream's calls are
/// linked with (`copy_guest_buffer`, `copy_host_buffer`, `send_impl`,
/// `recv_impl`, `exit_impl`). The sixth is how a refusal stops the guest.
/// The last one, [`debug`](Machine::debug), is where the text of a debug
/// call goes: a machine that has no use for it leaves it out.
///
/// # For implementers
///
/// * The machine decides what the guest may reach. Every address and
///   every size that these methods are given comes from the guest: check
///   them in the hardened domain, access in the block that checked, and
///   access nothing on a refusal.
/// * A refusal stops the guest. Latch it where it is decided, before the
///   `Err` is returned: an `Err` is a plain value, and the guest must not
///   run on because a fault turned it into an `Ok`.
/// * Nothing here may panic.
pub trait Machine {
    /// Copies `buf.len()` bytes of guest memory, from `addr` on, into
    /// `buf`. Upstream's `copy_guest_buffer`.
    ///
    /// On `Err` the guest is stopped ([`Trap::Buffer`] if the bytes are
    /// not all guest memory), and what `buf` holds is not to be used.
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap>;

    /// Copies `bytes` into guest memory, from `addr` on. Upstream's
    /// `copy_host_buffer`.
    ///
    /// On `Err` the guest is stopped ([`Trap::Buffer`] if the destination
    /// is not all writeable guest memory).
    fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap>;

    /// Sends `size` bytes of guest memory, from `addr` on, to the host.
    /// Upstream's `send_impl`.
    ///
    /// On `Err` nothing was sent and the guest stops: [`Trap::Buffer`] if
    /// the bytes are not all guest memory, [`Trap::Syscall`] if the host
    /// side cannot take them.
    fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap>;

    /// Receives at most `size` bytes from the host into guest memory, from
    /// `addr` on, and returns how many. Upstream's `recv_impl`.
    ///
    /// As upstream, zero is also the answer when nothing could be
    /// received, whatever the reason: the guest goes on, and sees that it
    /// got nothing. An `Err` is for a machine that has to stop the guest.
    fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap>;

    /// The guest exits with `code`: ends the run. Upstream's `exit_impl`.
    ///
    /// This is the one way a run ends as "exited". An implementation
    /// latches it in its halt state ([`Halt::exit`](crate::halt::Halt::exit)).
    fn exit(&mut self, code: u32);

    /// The guest is stopped because of `trap`: ends the run. `code` is a
    /// detail to keep with the cause.
    ///
    /// [`dispatch`] calls this in the branch that refuses a number. An
    /// implementation latches it in its halt state
    /// ([`Halt::trap`](crate::halt::Halt::trap)), where the first cause
    /// stays.
    fn trap(&mut self, trap: Trap, code: u32);

    /// The guest has a text for whoever debugs it: the bytes of one
    /// [debug call](debug()), as they are in guest memory, at most
    /// [`DEBUG_MAX_SIZE`] of them. Upstream's `printf` in `sys_debug`.
    ///
    /// The call is only made in a build with the `debug` feature of this
    /// crate. The default drops the text: a machine that prints it, or
    /// keeps it, has its own. The text is the guest's, and is not to be
    /// trusted: it is no string of any encoding, and it may be long.
    fn debug(&mut self, text: &[u8]) {
        let _ = text;
    }
}

/// What serves a system call on a machine `M`.
///
/// It reads its arguments in the registers `a0` to `a2` of the guest and
/// writes its result to `a0`; it reaches guest memory and the host
/// through `M`. With `Ok` the guest resumes after the `ecall`, with `Err`
/// it is stopped. A handler that ends the guest calls [`Machine::exit`]
/// and returns `Err(`[`Trap::Exit`]`)`.
///
/// A handler does not panic, and takes every size from the guest for
/// what it is: see [`reverse`] for one that keeps guest bytes on the host
/// side.
///
/// # The state of a handler
///
/// A handler is a plain function, not a closure: a table is a constant,
/// and the dispatch calls what it finds there at an index that it has
/// authorized. What a call needs besides the registers and guest memory
/// is in the machine `M` that it is called on, and nowhere else:
///
/// * on the streaming VM the machine is
///   [`Paged`](crate::vm::Paged), and the state of the embedder is in its
///   platform, which a handler reaches with
///   [`Paged::platform_mut`](crate::vm::Paged::platform_mut);
/// * the flat machine, [`Flat`](crate::flat::Flat), has no place for it:
///   it is the port of upstream's test harness;
/// * an embedder that wants the calls on a machine of its own implements
///   [`Machine`] for it, and its handlers have all of it.
///
/// This is the API that is meant to stay: a handler will not be given
/// another argument.
pub type Handler<M> = fn(&mut M, &mut Cpu) -> Result<(), Trap>;

/// A system call: its number and its handler. A machine has a table of
/// them, which [`dispatch`] looks the guest's number up in.
pub struct Syscall<M: ?Sized> {
    /// What the guest puts in `t0`.
    number: u32,
    /// What serves the call.
    handler: Handler<M>,
}

impl<M: ?Sized> Syscall<M> {
    /// The call `number`, served by `handler`.
    ///
    /// ```
    /// use vanadium_rs::cpu::{Cpu, Trap, reg};
    /// use vanadium_rs::ecall::{self, Machine, Syscall, number};
    ///
    /// /// A call of the embedder: `a0 = a0 * 2`.
    /// fn double<M: Machine>(_machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    ///     cpu.regs[reg::A0] = cpu.regs[reg::A0].wrapping_mul(2);
    ///     Ok(())
    /// }
    ///
    /// /// The table of a machine that ends, sends, and doubles.
    /// fn table<M: Machine>() -> [Syscall<M>; 3] {
    ///     [
    ///         Syscall::new(number::EXIT, ecall::exit),
    ///         Syscall::new(number::SEND, ecall::send),
    ///         Syscall::new(100, double),
    ///     ]
    /// }
    /// ```
    pub const fn new(number: u32, handler: Handler<M>) -> Self {
        Self { number, handler }
    }

    /// The number of the call.
    pub const fn number(&self) -> u32 {
        self.number
    }
}

impl<'t, M: Machine + ?Sized + 't> Syscall<M> {
    /// The calls of this module, under upstream's numbers and in the
    /// order of upstream's table: [`debug()`], [`exit`],
    /// [`keccak256_init`], [`keccak256_update`], [`keccak256_final`],
    /// [`send`], [`recv`], [`host_add`] and [`reverse`].
    ///
    /// A slice, which is what a run takes, and not an array: how many
    /// calls upstream has is not in the type, and a call that upstream
    /// adds is one more entry here. An embedder that wants some of these
    /// calls, or these and its own, lists them in a table of its own: see
    /// [`new`](Self::new).
    pub const UPSTREAM: &'t [Self] = &[
        Self::new(number::DEBUG, debug),
        Self::new(number::EXIT, exit),
        Self::new(number::KECCAK256_INIT, keccak256_init),
        Self::new(number::KECCAK256_UPDATE, keccak256_update),
        Self::new(number::KECCAK256_FINAL, keccak256_final),
        Self::new(number::SEND, send),
        Self::new(number::RECV, recv),
        Self::new(number::HOST_ADD, host_add),
        Self::new(number::REVERSE, reverse),
    ];
}

impl<M: ?Sized> Clone for Syscall<M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: ?Sized> Copy for Syscall<M> {}

impl<M: ?Sized> core::fmt::Debug for Syscall<M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Syscall")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

/// Serves the `ecall` of a guest: looks the number in `t0` up in `table`
/// and calls its handler on `machine`.
///
/// This is what a machine calls from
/// [`Bus::ecall`](crate::cpu::Bus::ecall), and what it returns from it.
///
/// If the number is not in the table, no handler runs: the guest is
/// stopped with [`Machine::trap`] ([`Trap::Syscall`], and the number as
/// its detail) and the answer is `Err(Trap::Syscall)`. If the same number
/// is in the table twice, the first entry serves it.
pub fn dispatch<M: Machine + ?Sized>(
    table: &[Syscall<M>],
    machine: &mut M,
    cpu: &mut Cpu,
) -> Result<(), Trap> {
    let number = cpu.regs[reg::T0];
    let candidate = scan(table, number);
    serve(table, candidate, number, machine, cpu)
}

/// The plain scan: the index of the first entry of `table` whose number is
/// `number`, or the length of the table if there is none.
///
/// Nothing is decided here: what the scan answers is checked by
/// [`authorize`] before it is used.
fn scan<M: ?Sized>(table: &[Syscall<M>], number: u32) -> usize {
    let mut index = 0usize;
    for call in table {
        if call.number == number {
            break;
        }
        index = index.wrapping_add(1);
    }
    index
}

/// Is `candidate` an entry of `table`, and is it the entry of `number`?
///
/// # What `TRUE` has established
///
/// `candidate` is below the length of the table, and the number of that
/// entry is `number`, both compared in the hardened domain: the handler
/// at `candidate` is one that the machine serves under the number the
/// guest asked for.
fn authorize<M: ?Sized>(table: &[Syscall<M>], candidate: usize, number: u32) -> GsBool {
    let listed = SecUsize::from(candidate).lt(table.len());
    let asked = match table.get(candidate) {
        Some(call) => SecU32::from(number).eq(call.number),
        // No entry to compare with: `listed` is FALSE as well.
        None => GsBool::FALSE,
    };
    listed & asked
}

/// The hardened part of [`dispatch`]: authorizes the candidate of the
/// scan, then calls its handler or stops the guest.
fn serve<M: Machine + ?Sized>(
    table: &[Syscall<M>],
    candidate: usize,
    number: u32,
    machine: &mut M,
    cpu: &mut Cpu,
) -> Result<(), Trap> {
    let mut flow = FlowSig::new();
    let authorized = authorize(table, candidate, number);
    flow.grant(STEP_AUTHORIZED, authorized);

    gs_if!((authorized) {
        call(table, candidate, &flow, machine, cpu)
    } else {
        // Not a call of this machine. The guest is stopped here, in the
        // branch that refuses: what the caller makes of the `Err` is not
        // what keeps it from running on.
        machine.trap(Trap::Syscall, number);
        Err(Trap::Syscall)
    })
}

/// Calls the handler of an authorized candidate.
///
/// This is the only place where host code is called for the guest. The
/// index of the handler is not the candidate as it is, but the candidate
/// combined with a word that the flow signature releases, and that is
/// zero if `flow` holds the authorization and nothing else. Reached any
/// other way, [`FlowSig::unseal`] calls the glitch handler, and the index
/// is another one.
fn call<M: Machine + ?Sized>(
    table: &[Syscall<M>],
    candidate: usize,
    flow: &FlowSig,
    machine: &mut M,
    cpu: &mut Cpu,
) -> Result<(), Trap> {
    let slot = candidate ^ flow.unseal(SLOT) as usize;
    match table.get(slot) {
        Some(call) => (call.handler)(machine, cpu),
        // Not reached: an authorized candidate is in the table.
        None => {
            machine.trap(Trap::Syscall, cpu.regs[reg::T0]);
            Err(Trap::Syscall)
        }
    }
}

/// The exit call: ends the guest with the code in `a0`.
///
/// The machine latches the exit ([`Machine::exit`]); the `Err` only tells
/// the processor not to resume.
pub fn exit<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    machine.exit(cpu.regs[reg::A0]);
    Err(Trap::Exit)
}

/// The send call: sends the `a1` bytes at `a0` to the host
/// ([`Machine::send`]).
///
/// The result is in the whole of `a0`: 1 if the bytes were sent, 0 if
/// not. A guest only ever reads the 1: a failure also stops it.
pub fn send<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    let result = machine.send(cpu.regs[reg::A0], cpu.regs[reg::A1]);
    cpu.regs[reg::A0] = u32::from(result.is_ok());
    result
}

/// The receive call: receives at most `a1` bytes from the host at `a0`
/// ([`Machine::recv`]), and returns in `a0` how many were received.
pub fn recv<M: Machine + ?Sized>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
    cpu.regs[reg::A0] = machine.recv(cpu.regs[reg::A0], cpu.regs[reg::A1])?;
    Ok(())
}
