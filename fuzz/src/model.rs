// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A plain model of the machine: what a guest must do on the streaming
//! VM, whatever the pager and the host do to run it.
//!
//! The model is a processor, the plain model of guest memory
//! ([`Memory`]), and the list of what the guest told the host. It has no
//! cache, no key, no host and no hardening. It is written from the
//! documentation of `vanadium_rs::vm` and `vanadium_rs::ecall`, not from
//! their code:
//!
//! * **memory** is that of [`Memory`]: an access of the processor is
//!   within one page, a buffer goes page after page;
//! * **the system calls** are written again here, the nine of upstream's
//!   table: what each reads and writes, its result in `a0` and in no
//!   other register, what it refuses and with which cause. Keccak-256 is
//!   computed here on the 400 bytes of the context, with a permutation
//!   that takes its constants from the usual tables;
//! * **the causes and the details** of a stop are those of the table of
//!   the documentation of the VM, and so is what
//!   [`Vm::refusal`](vanadium_rs::vm::Vm::refusal) says.
//!
//! One part is not written again: the interpreter. The model executes an
//! instruction with `Cpu::execute`, as both machines of the crate do. The
//! targets that use the model say nothing of the decoding and of the
//! arithmetic: the target `cpu` and the comparison with upstream do.
//!
//! # The host of the model
//!
//! A guest receives what a [`Feed`] gives for the rank of the receive and
//! the size that it asks for, and whatever it sends is taken. The host of
//! the targets answers the same way, so the model needs none.
//!
//! # Where the flat machine would do otherwise
//!
//! The targets also run the guest on `flat::Flat`, the other machine of
//! the crate, as far as the two are documented to agree. The model knows
//! where that ends: at each access it works out what a flat machine whose
//! four sections are those of the application would answer, and
//! [`Model::flat_until`] is the number of instructions before the first
//! one for which that is not what the streaming VM answers:
//!
//! * an access of the processor over two pages of one section, which the
//!   paged memory refuses and the flat one serves;
//! * an instruction outside the code, which the flat machine fetches from
//!   any section, at an odd address too;
//! * a buffer over two sections that touch, which the flat machine
//!   refuses as a whole and the paged memory serves page after page;
//! * a buffer of no byte at an address that is in no section, which the
//!   flat machine refuses for a send and for a debug text;
//! * a receive that the host does not answer with exactly the bytes
//!   asked for, or whose destination is not all writeable: the flat
//!   machine gives all or nothing, and keeps what it did not give.
//!
//! One more difference does not change what a guest computes: a buffer
//! that is refused at its second page or later is written up to that
//! page on the paged memory, and not at all on the flat one. The guest is
//! stopped on both; [`Model::flat_memory`] says that their memories are
//! not to be compared any more.

use std::collections::HashMap;

use vanadium_rs::PAGE_SIZE;
use vanadium_rs::cpu::{Bus, Cpu, Trap, Width, instruction_size, reg};
use vanadium_rs::halt::Outcome;
use vanadium_rs::pager::{PagerError, RECEIVE_MAX_SIZE};
use vanadium_rs::wire::{SEND_MAX_SIZE, SectionId};

use crate::guest::{Feed, Guest};
use crate::memory::{Layout, Memory, page_of};

/// The numbers of the system calls, written again: upstream's
/// `ecall-nr.h`.
mod call {
    pub const DEBUG: u32 = 1;
    pub const EXIT: u32 = 2;
    pub const KECCAK256_INIT: u32 = 10;
    pub const KECCAK256_UPDATE: u32 = 11;
    pub const KECCAK256_FINAL: u32 = 12;
    pub const SEND: u32 = 20;
    pub const RECV: u32 = 21;
    pub const HOST_ADD: u32 = 30;
    pub const REVERSE: u32 = 31;
}

/// Most bytes of a debug text.
const DEBUG_MAX: u32 = 1023;

/// Most bytes that a reverse takes.
const REVERSE_MAX: u32 = 4096;

/// How many bytes of each end a reverse swaps at a time.
const REVERSE_ROUND: u32 = 64;

/// Size of a hash context.
const CONTEXT: usize = 400;

/// The rate of Keccak-256: the size of a block of the message.
const RATE: usize = 136;

/// Where the fields of a hash context are: the state, the message, the
/// count of waiting bytes and the block size.
const MESSAGE_AT: usize = 200;
const REST_AT: usize = 392;
const BLOCK_SIZE_AT: usize = 396;

/// What a guest told the host, or asked of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A send of these bytes.
    Send(Vec<u8>),
    /// A receive of at most `max` bytes, which the host answered with
    /// `came`.
    Receive {
        /// The size asked.
        max: u16,
        /// What the host gave.
        came: Vec<u8>,
    },
    /// The exit, with its code.
    Exit(u32),
    /// The notice of a fatal stop: never the guest's, the embedder's.
    Fatal,
}

/// The four sections of the flat machine that mirrors an application:
/// the code, the data with its heap, the stack, and a heap of no byte.
#[derive(Clone, Copy, Debug)]
pub struct FlatView {
    /// The base and the length of the code, of the data and of the
    /// stack.
    pub sections: [(u32, u32); 3],
}

impl FlatView {
    /// Where the heap of no byte is: an address of no section.
    pub const HEAP: u32 = 0xffff_fff0;

    /// The sections of `layout`, each from its first page to its last.
    pub fn of(layout: &Layout) -> Self {
        let bounds = |id| {
            let pages = layout.pages(id, 1 << 12);
            let first = *pages.first().expect("a section has a page");
            let len = (pages.len() * PAGE_SIZE) as u32;
            let last = *pages.last().expect("a section has a page");
            assert_eq!(last - first, len - PAGE_SIZE as u32, "pages that follow");
            (first, len)
        };
        Self {
            sections: [
                bounds(SectionId::Code),
                bounds(SectionId::Data),
                bounds(SectionId::Stack),
            ],
        }
    }

    /// Does one section of the flat machine hold the `size` bytes at
    /// `addr`? The rule of the mapper: `addr >= base`, `size <= len` and
    /// `addr - base <= len - size`, the code left out for a write.
    pub fn holds(&self, addr: u32, size: usize, write: bool) -> bool {
        let heap = (Self::HEAP, 0);
        let sections = self.sections.iter().chain([&heap]);
        let size = size as u64;
        sections.skip(usize::from(write)).any(|&(base, len)| {
            let len = u64::from(len);
            addr >= base && size <= len && u64::from(addr - base) <= len - size
        })
    }
}

/// How an instruction reaches its machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    /// It does not: it computes on the registers.
    #[default]
    None,
    /// A load.
    Load,
    /// A store.
    Store,
    /// A system call, with this number.
    Call(u32),
}

/// What one step of the model executed: for a target that has to say
/// what a refusal of the host makes of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Address of the instruction.
    pub pc: u32,
    /// The instruction as fetched, if it could be.
    pub inst: Option<u32>,
    /// The address after the instruction.
    pub after: u32,
    /// How the instruction reached the machine.
    pub access: Access,
}

/// The machine of the model without its processor: what the processor
/// reaches through its bus.
struct Machine {
    memory: Memory,
    feed: Feed,
    outcome: Outcome,
    refusal: Option<PagerError>,
    events: Vec<Event>,
    debug: Vec<u8>,
    steps: u32,
    work: u32,
    receives: u32,
    /// The address after the instruction that is executed.
    after: u32,
    /// How the instruction that is executed reached the machine.
    access: Access,
    flat: FlatView,
    flat_until: Option<u32>,
    /// The memory of the flat machine is this one: no buffer was written
    /// in part before a page that is refused.
    flat_memory: bool,
    /// What each page that was written held, since the last call of
    /// [`Model::forget_versions`]: first what it held before.
    versions: HashMap<u32, Vec<[u8; PAGE_SIZE]>>,
}

impl Machine {
    /// Stops the guest: the first cause stays, with what the pager would
    /// say of it.
    fn stop(&mut self, trap: Trap, detail: u32, refusal: Option<PagerError>) -> Trap {
        if self.outcome == Outcome::Running {
            self.outcome = Outcome::Trap(trap, detail);
            self.refusal = refusal;
        }
        trap
    }

    /// Stops the guest on a refusal of its memory in a system call
    /// number `number`: a buffer that is not memory that it may use this
    /// way, or a call that asks for too much.
    fn fail(&mut self, number: u32, error: PagerError) -> Trap {
        match error {
            PagerError::OutOfSection | PagerError::ReadOnly => {
                self.stop(Trap::Buffer, self.after, Some(error))
            }
            _ => self.stop(Trap::Syscall, number, Some(error)),
        }
    }

    /// The flat machine answers as the streaming VM does, or it does not:
    /// from the instruction in progress on, the two are not compared.
    fn agree(&mut self, same: bool) {
        if !same {
            self.flat_until.get_or_insert(self.steps - 1);
        }
    }

    /// Keeps what the page at `page` holds, as a version of it: before
    /// and after each write.
    fn version(&mut self, page: u32) {
        let now = self.memory.page(page);
        let versions = self.versions.entry(page).or_default();
        if versions.last() != Some(&now) {
            versions.push(now);
        }
    }

    /// A byte of memory, whatever the sections say.
    fn peek(&self, addr: u32) -> u8 {
        self.memory.page(page_of(addr))[addr as usize % PAGE_SIZE]
    }

    /// Would the flat machine fetch an instruction at `pc`? Four bytes of
    /// one section, or the two of a 16-bit instruction.
    fn flat_fetches(&self, pc: u32) -> bool {
        let low = u16::from_le_bytes([self.peek(pc), self.peek(pc.wrapping_add(1))]);
        self.flat.holds(pc, 4, false)
            || (self.flat.holds(pc, 2, false) && instruction_size(low) == 2)
    }

    /// The `len` bytes of guest memory at `addr`, for the system call
    /// number `number`: page after page, and the guest is stopped at the
    /// first page that it may not read.
    fn read_guest(&mut self, number: u32, addr: u32, len: usize) -> Result<Vec<u8>, Trap> {
        let plan = self.memory.plan(addr, len, false);
        self.work += plan.spans.len() as u32;
        self.agree(self.flat.holds(addr, len, false) == plan.outcome.is_ok());
        match plan.outcome {
            Ok(()) => Ok(self.memory.read(&plan, plan.allowed)),
            Err(error) => Err(self.fail(number, error)),
        }
    }

    /// Writes `bytes` to guest memory at `addr`, page after page: the
    /// pages before the first one that the guest may not write are
    /// written. Returns why that one is refused, if one is.
    fn write_pages(&mut self, addr: u32, bytes: &[u8]) -> Result<(), PagerError> {
        let plan = self.memory.plan(addr, bytes.len(), true);
        self.work += plan.spans.len() as u32;
        if plan.outcome.is_err() && plan.allowed > 0 {
            // The flat machine refuses the buffer as a whole.
            self.flat_memory = false;
        }
        for span in plan.spans.iter().take(plan.allowed) {
            self.version(span.page);
        }
        self.memory.write(&plan, plan.allowed, bytes);
        for span in plan.spans.iter().take(plan.allowed) {
            self.version(span.page);
        }
        plan.outcome
    }

    /// Writes `bytes` to guest memory at `addr`, for the system call
    /// number `number`: the guest is stopped at the first page that it
    /// may not write, and the pages before it are written.
    fn write_guest(&mut self, number: u32, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
        let written = self.write_pages(addr, bytes);
        self.agree(self.flat.holds(addr, bytes.len(), true) == written.is_ok());
        written.map_err(|error| self.fail(number, error))
    }

    /// The system call of an `ecall`: the table of the documentation of
    /// `ecall`, each call with what it reads, writes and answers.
    fn call(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        let number = cpu.regs[reg::T0];
        let (a0, a1, a2) = (cpu.regs[reg::A0], cpu.regs[reg::A1], cpu.regs[reg::A2]);
        match number {
            // The registers are left as they are.
            call::DEBUG => {
                if a1 > DEBUG_MAX {
                    return Err(self.stop(Trap::Syscall, number, None));
                }
                let text = self.read_guest(number, a0, a1 as usize)?;
                self.debug.extend(text);
                Ok(())
            }
            call::EXIT => {
                if self.outcome == Outcome::Running {
                    self.outcome = Outcome::Exit(a0);
                    self.events.push(Event::Exit(a0));
                }
                Err(Trap::Exit)
            }
            call::KECCAK256_INIT => answer(cpu, self.keccak_init(number, a0)),
            call::KECCAK256_UPDATE => answer(cpu, self.keccak_update(number, a0, a1, a2)),
            call::KECCAK256_FINAL => answer(cpu, self.keccak_final(number, a0, a1)),
            call::SEND => answer(cpu, self.send(number, a0, a1)),
            call::RECV => {
                cpu.regs[reg::A0] = self.receive(a0, a1);
                Ok(())
            }
            call::HOST_ADD => {
                cpu.regs[reg::A0] = a0.wrapping_add(100);
                Ok(())
            }
            call::REVERSE => self.reverse(number, a0, a1),
            // Not a call of the machine.
            _ => Err(self.stop(Trap::Syscall, number, None)),
        }
    }

    /// One message of at most 512 bytes: a longer one is a failed call,
    /// and nothing is sent.
    fn send(&mut self, number: u32, addr: u32, size: u32) -> Result<(), Trap> {
        if size as usize > SEND_MAX_SIZE {
            return Err(self.stop(Trap::Syscall, number, Some(PagerError::TooLong)));
        }
        let bytes = self.read_guest(number, addr, size as usize)?;
        // A message costs the host and the device more than a step.
        self.work += size / 8;
        self.events.push(Event::Send(bytes));
        Ok(())
    }

    /// One request, for `size` bytes or the largest reply if that is
    /// less. What comes is copied page after page; a destination that is
    /// not writeable memory answers 0, the bytes before the page that is
    /// refused stay written, and the guest goes on.
    fn receive(&mut self, addr: u32, size: u32) -> u32 {
        let max = size.min(RECEIVE_MAX_SIZE as u32) as u16;
        let came = self.feed.deliver(self.receives, max);
        self.receives += 1;
        self.events.push(Event::Receive {
            max,
            came: came.clone(),
        });
        let written = self.write_pages(addr, &came);
        // The flat machine gives exactly what is asked, to a buffer of
        // one section, or nothing, and then keeps the bytes.
        let whole = came.len() == size as usize;
        self.agree(whole && (size == 0 || self.flat.holds(addr, came.len(), true)));
        match written {
            Ok(()) => came.len() as u32,
            Err(_) => 0,
        }
    }

    /// Reverses in place: the two ends are swapped 64 bytes at a time,
    /// towards the middle, and a round that reaches memory that the
    /// guest may not use stops it with the rounds before it done.
    fn reverse(&mut self, number: u32, addr: u32, size: u32) -> Result<(), Trap> {
        if size == 0 || size > REVERSE_MAX {
            return Err(self.stop(Trap::Syscall, number, None));
        }
        // The last byte has an address.
        if addr.checked_add(size - 1).is_none() {
            return Err(self.stop(Trap::Buffer, self.after, None));
        }
        let (mut low, mut left) = (addr, size);
        while left >= 2 {
            let count = (left / 2).min(REVERSE_ROUND);
            let high = low + (left - count);
            let mut front = self.read_guest(number, low, count as usize)?;
            let mut back = self.read_guest(number, high, count as usize)?;
            front.reverse();
            back.reverse();
            self.write_guest(number, low, &back)?;
            self.write_guest(number, high, &front)?;
            low += count;
            left -= 2 * count;
        }
        if left == 1 {
            // The middle byte is part of the buffer: read, and written
            // back.
            let middle = self.read_guest(number, low, 1)?;
            self.write_guest(number, low, &middle)?;
        }
        Ok(())
    }

    /// The context of a hash at `at`, if it is one that the calls write:
    /// a block size of 136, fewer than 136 bytes waiting, and zeros after
    /// the block. Any other stops the guest.
    fn context(&mut self, number: u32, at: u32) -> Result<Vec<u8>, Trap> {
        let context = self.read_guest(number, at, CONTEXT)?;
        let block_size = word(&context, BLOCK_SIZE_AT);
        let rest = word(&context, REST_AT);
        let unused = &context[MESSAGE_AT + RATE..REST_AT];
        if block_size != RATE as u32 || rest >= RATE as u32 || unused.iter().any(|byte| *byte != 0)
        {
            return Err(self.stop(Trap::Syscall, number, None));
        }
        Ok(context)
    }

    /// The context of an empty message: zeros, and the rate. What was
    /// there is read first, and dropped.
    fn keccak_init(&mut self, number: u32, at: u32) -> Result<(), Trap> {
        self.read_guest(number, at, CONTEXT)?;
        let mut context = vec![0; CONTEXT];
        context[BLOCK_SIZE_AT..].copy_from_slice(&(RATE as u32).to_le_bytes());
        self.write_guest(number, at, &context)
    }

    /// Adds the `size` bytes at `from` to the message of the context at
    /// `at`: read in pieces, what completes the block that waits and then
    /// a block at a time, and the context is written back at the end.
    fn keccak_update(&mut self, number: u32, at: u32, from: u32, size: u32) -> Result<(), Trap> {
        let mut context = self.context(number, at)?;
        // The last byte of the message has an address.
        if size != 0 && from.checked_add(size - 1).is_none() {
            return Err(self.stop(Trap::Buffer, self.after, None));
        }
        let mut rest = word(&context, REST_AT) as usize;
        let (mut from, mut left) = (from, size as usize);
        while left > 0 {
            let count = left.min(RATE - rest);
            let piece = self.read_guest(number, from, count)?;
            let waiting = MESSAGE_AT + rest;
            context[waiting..waiting + count].copy_from_slice(&piece);
            rest += count;
            if rest == RATE {
                absorb(&mut context);
                rest = 0;
            }
            from = from.wrapping_add(count as u32);
            left -= count;
        }
        context[REST_AT..BLOCK_SIZE_AT].copy_from_slice(&(rest as u32).to_le_bytes());
        self.write_guest(number, at, &context)
    }

    /// Writes at `to` the digest of the message of the context at `at`,
    /// which is not written.
    fn keccak_final(&mut self, number: u32, at: u32, to: u32) -> Result<(), Trap> {
        let mut context = self.context(number, at)?;
        let rest = word(&context, REST_AT) as usize;
        // The padding of Keccak: a 1 bit, zeros, a 1 bit.
        context[MESSAGE_AT + rest..MESSAGE_AT + RATE].fill(0);
        context[MESSAGE_AT + rest] = 0x01;
        context[MESSAGE_AT + RATE - 1] |= 0x80;
        absorb(&mut context);
        self.write_guest(number, to, &context[..32])
    }
}

/// The 32 bits at `at` of a context, little-endian.
fn word(context: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(context[at..at + 4].try_into().expect("four bytes"))
}

/// The answer of a call that says yes or no: 1 or 0, in the whole of
/// `a0`.
fn answer(cpu: &mut Cpu, result: Result<(), Trap>) -> Result<(), Trap> {
    cpu.regs[reg::A0] = u32::from(result.is_ok());
    result
}

/// The round constants of Keccak-f\[1600\].
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// The rotations of rho, in the order of the walk of pi.
const ROTATIONS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// The walk of pi: where each lane goes.
const WALK: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Keccak-f\[1600\], as it is usually written.
fn permute(lanes: &mut [u64; 25]) {
    for constant in ROUND_CONSTANTS {
        let mut parity = [0u64; 5];
        for (index, lane) in lanes.iter().enumerate() {
            parity[index % 5] ^= lane;
        }
        for x in 0..5 {
            let mix = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                lanes[x + 5 * y] ^= mix;
            }
        }
        let mut carried = lanes[1];
        for (to, by) in WALK.into_iter().zip(ROTATIONS) {
            carried = std::mem::replace(&mut lanes[to], carried.rotate_left(by));
        }
        for row in lanes.as_chunks_mut::<5>().0 {
            let before = *row;
            for x in 0..5 {
                row[x] = before[x] ^ (!before[(x + 1) % 5] & before[(x + 2) % 5]);
            }
        }
        lanes[0] ^= constant;
    }
}

/// Absorbs the block that is in the message field of `context`: adds it
/// to the state, which is the first 200 bytes, and permutes the state.
fn absorb(context: &mut [u8]) {
    let mut lanes = [0u64; 25];
    for (lane, bytes) in lanes.iter_mut().zip(context.as_chunks::<8>().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    let block = &context[MESSAGE_AT..MESSAGE_AT + RATE];
    for (lane, bytes) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    permute(&mut lanes);
    for (bytes, lane) in context.as_chunks_mut::<8>().0.iter_mut().zip(lanes) {
        *bytes = lane.to_le_bytes();
    }
}

/// The Keccak-256 digest of `message`, with the calls of the model: for
/// a check of the model itself.
pub fn keccak256(message: &[u8]) -> [u8; 32] {
    let mut context = vec![0; CONTEXT];
    for block in message.chunks(RATE) {
        context[MESSAGE_AT..MESSAGE_AT + block.len()].copy_from_slice(block);
        if block.len() == RATE {
            absorb(&mut context);
        }
    }
    let rest = message.len() % RATE;
    context[MESSAGE_AT + rest..MESSAGE_AT + RATE].fill(0);
    context[MESSAGE_AT + rest] = 0x01;
    context[MESSAGE_AT + RATE - 1] |= 0x80;
    absorb(&mut context);
    context[..32].try_into().expect("32 bytes")
}

impl Bus for Machine {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        self.access = Access::Load;
        self.work += 1;
        let loaded = self.memory.load(addr, width);
        self.agree(self.flat.holds(addr, width.bytes() as usize, false) == loaded.is_ok());
        loaded.map_err(|error| self.stop(Trap::Load, self.after, Some(error)))
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        self.access = Access::Store;
        self.work += 1;
        let storable = self.memory.storable(addr, width);
        self.agree(self.flat.holds(addr, width.bytes() as usize, true) == storable.is_ok());
        if let Err(error) = storable {
            return Err(self.stop(Trap::Store, self.after, Some(error)));
        }
        self.version(page_of(addr));
        let stored = self.memory.store(addr, width, value);
        stored.expect("a store that the model accepts");
        self.version(page_of(addr));
        Ok(())
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        self.access = Access::Call(cpu.regs[reg::T0]);
        self.call(cpu)
    }
}

/// The model of the machine that runs one guest: see the
/// [module documentation](self).
pub struct Model {
    /// The processor.
    pub cpu: Cpu,
    machine: Machine,
    /// What the last step executed.
    pub last: Step,
}

impl Model {
    /// The machine of `guest`, started: the processor at the entry point,
    /// with the stack pointer of the application.
    pub fn new(guest: &Guest) -> Self {
        let (pc, sp) = guest.start();
        let mut cpu = Cpu::new();
        cpu.pc = pc;
        cpu.regs[reg::SP] = sp;
        Self {
            cpu,
            machine: Machine {
                memory: guest.memory(),
                feed: guest.feed,
                outcome: Outcome::Running,
                refusal: None,
                events: Vec::new(),
                debug: Vec::new(),
                steps: 0,
                work: 0,
                receives: 0,
                after: 0,
                access: Access::None,
                flat: FlatView::of(&guest.layout),
                flat_until: None,
                flat_memory: true,
                versions: HashMap::new(),
            },
            last: Step::default(),
        }
    }

    /// Where the run is, or how it ended: what the verdict of the VM
    /// must read.
    pub fn outcome(&self) -> Outcome {
        self.machine.outcome
    }

    /// Why the pager refused the access that stopped the guest, if it
    /// was stopped by its memory: what `Vm::refusal` must say.
    pub fn refusal(&self) -> Option<PagerError> {
        self.machine.refusal
    }

    /// What the guest told the host and asked of it, in order.
    pub fn events(&self) -> &[Event] {
        &self.machine.events
    }

    /// The text of the debug calls, one after the other.
    pub fn debug(&self) -> &[u8] {
        &self.machine.debug
    }

    /// Number of instructions executed, the one that stopped the guest
    /// included.
    pub fn steps(&self) -> u32 {
        self.machine.steps
    }

    /// What the run cost so far: an instruction is one, an access to a
    /// page one more, a message one for 8 bytes. A target bounds it.
    pub fn work(&self) -> u32 {
        self.machine.work
    }

    /// Number of instructions after which the flat machine would no
    /// longer do what the streaming VM does: `None` if it does to the
    /// end.
    pub fn flat_until(&self) -> Option<u32> {
        self.machine.flat_until
    }

    /// Is guest memory what the flat machine has, as far as the two are
    /// compared? Not once a buffer was written up to a page that is
    /// refused: the flat machine writes nothing of it.
    pub fn flat_memory(&self) -> bool {
        self.machine.flat_memory
    }

    /// Guest memory.
    pub fn memory(&self) -> &Memory {
        &self.machine.memory
    }

    /// Forgets what the pages held: the next versions are those from now
    /// on.
    pub fn forget_versions(&mut self) {
        self.machine.versions.clear();
    }

    /// Did the page at `page` hold `data` at some time since the versions
    /// were last forgotten?
    pub fn held(&self, page: u32, data: &[u8; PAGE_SIZE]) -> bool {
        match self.machine.versions.get(&page) {
            Some(versions) => versions.contains(data),
            // Not written since: it holds what it held.
            None => self.machine.memory.page(page) == *data,
        }
    }

    /// Executes one instruction, if the guest runs, and returns whether
    /// it still does.
    ///
    /// The cause and the detail of a stop are those of the VM: the
    /// address of an instruction that cannot be fetched, the address
    /// after an instruction whose access or whose buffer is refused, the
    /// number of a call that fails, an unknown instruction as fetched,
    /// and the address 4 bytes after a breakpoint.
    pub fn step(&mut self) -> bool {
        let machine = &mut self.machine;
        if machine.outcome != Outcome::Running {
            return false;
        }
        machine.steps += 1;
        machine.work += 1;
        let pc = self.cpu.pc;
        let fetched = machine.memory.fetch(pc);
        machine.agree(machine.flat_fetches(pc) == fetched.is_ok());
        let inst = match fetched {
            Ok(inst) => inst,
            Err(error) => {
                machine.stop(Trap::Fetch, pc, Some(error));
                self.last = Step {
                    pc,
                    inst: None,
                    after: pc,
                    access: Access::None,
                };
                return false;
            }
        };
        machine.after = pc.wrapping_add(instruction_size(inst as u16));
        machine.access = Access::None;
        let executed = self.cpu.execute(inst, machine);
        self.last = Step {
            pc,
            inst: Some(inst),
            after: machine.after,
            access: machine.access,
        };
        if let Err(trap) = executed
            && machine.outcome == Outcome::Running
        {
            // What only the interpreter sees.
            let detail = match trap {
                Trap::IllegalInstruction => inst,
                Trap::Breakpoint => self.cpu.pc,
                trap => panic!("{trap:?} stopped the model and was not recorded"),
            };
            machine.stop(trap, detail, None);
        }
        machine.outcome == Outcome::Running
    }

    /// Executes instructions until the guest halts, `steps` of them are
    /// executed in all, or the run has cost `work`.
    pub fn run(&mut self, steps: u32, work: u32) {
        while self.machine.steps < steps && self.machine.work < work {
            if !self.step() {
                break;
            }
        }
    }
}
