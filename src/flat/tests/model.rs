// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! A plain machine, to compare the hardened one with.
//!
//! It is written after upstream's `vm/tests/hardening/mapper_plain.c` and
//! `ecall_dispatcher_plain.c`: one arena of host memory, bounds computed
//! as sums on 64 bits, a `match` on the number of the system call, a
//! cause that the mapper leaves pending and the run loop picks up. It
//! shares the interpreter with the machine under test, and nothing else.
//!
//! It does what the documentation of `flat` and of `ecall` says where
//! they say that they differ from upstream's harness: the fetch of a
//! 16-bit instruction, `c.ebreak`, and the result of a send. Its reverse
//! call is upstream's, on a buffer that one section has: the two agree
//! where no two sections are within 4096 bytes of each other.

use std::vec::Vec;

use super::*;

/// The plain machine.
pub struct Model<'m> {
    /// The memory of the guest, and the secrets of the host around it.
    pub arena: Arena,
    input: &'m [u8],
    received: usize,
    /// What the guest sent.
    pub output: Vec<u8>,
    capacity: usize,
    /// How the run ended, once it has.
    halted: Option<Outcome>,
    /// The cause that the mapper recorded during the instruction.
    pending: Option<Trap>,
    /// How many accesses the mapper accepted.
    pub accepted: usize,
    /// How many accesses the mapper refused.
    pub refused: usize,
}

impl<'m> Model<'m> {
    pub fn new(arena: Arena, input: &'m [u8], capacity: usize) -> Self {
        Self {
            arena,
            input,
            received: 0,
            output: Vec::new(),
            capacity,
            halted: None,
            pending: None,
            accepted: 0,
            refused: 0,
        }
    }

    /// Where in the arena the access of `size` bytes at `addr` is, if a
    /// section has all of it.
    fn find(&mut self, addr: u32, size: u64, write: bool) -> Option<usize> {
        let found = self.arena.layout.find(addr, size, write);
        match found {
            Some(_) => self.accepted += 1,
            None => self.refused += 1,
        }
        found.map(|(index, offset)| self.arena.range(index).start + offset)
    }

    /// Upstream's `get_buffer`: as [`Model::find`], and a refusal is
    /// recorded as the cause of the instruction.
    fn buffer(&mut self, addr: u32, size: u64, write: bool) -> Option<usize> {
        let found = self.find(addr, size, write);
        if found.is_none() {
            self.pending = Some(Trap::Buffer);
        }
        found
    }

    /// The instruction at `pc`: 32 bits, or the 16 bits of a 16-bit
    /// instruction if the section ends there.
    fn fetch(&mut self, pc: u32) -> Option<u32> {
        if let Some(at) = self.find(pc, 4, false) {
            let word = self.arena.bytes[at..at + 4].try_into().unwrap();
            return Some(u32::from_le_bytes(word));
        }
        let at = self.find(pc, 2, false)?;
        let low = u16::from_le_bytes(self.arena.bytes[at..at + 2].try_into().unwrap());
        (low & 3 != 3).then_some(u32::from(low))
    }

    /// Upstream's `vh_halt`.
    fn halt(&mut self, outcome: Outcome) {
        assert_eq!(self.halted, None, "upstream halts once");
        self.halted = Some(outcome);
    }

    /// Upstream's `vh_run`, without the reset of the processor.
    pub fn run(&mut self, cpu: &mut Cpu, fuel: u32) -> Outcome {
        for _ in 0..fuel {
            if self.halted.is_some() {
                break;
            }
            let Some(inst) = self.fetch(cpu.pc) else {
                self.halt(Outcome::Trap(Trap::Fetch, cpu.pc));
                break;
            };
            self.pending = None;
            if cpu.execute(inst, self).is_err() && self.halted.is_none() {
                // Classified by what the instruction is, as upstream's
                // harness does, not by what the interpreter answered.
                let outcome = if let Some(cause) = self.pending {
                    Outcome::Trap(cause, cpu.pc)
                } else if inst == 0x0000_0073 {
                    Outcome::Trap(Trap::Syscall, cpu.regs[T0])
                } else if inst == 0x0010_0073 || inst as u16 == 0x9002 {
                    Outcome::Trap(Trap::Breakpoint, cpu.pc)
                } else {
                    Outcome::Trap(Trap::IllegalInstruction, inst)
                };
                self.halt(outcome);
            }
        }
        self.halted.unwrap_or(Outcome::Running)
    }

    /// Upstream's `send_impl`.
    fn send(&mut self, addr: u32, size: u32) -> bool {
        let size = size as usize;
        if size > self.capacity - self.output.len() {
            return false;
        }
        let Some(at) = self.buffer(addr, size as u64, false) else {
            return false;
        };
        self.output
            .extend_from_slice(&self.arena.bytes[at..at + size]);
        true
    }

    /// Upstream's `recv_impl`.
    fn recv(&mut self, addr: u32, size: u32) -> u32 {
        let count = size as usize;
        if count > self.input.len() - self.received {
            return 0;
        }
        let Some(at) = self.buffer(addr, count as u64, true) else {
            return 0;
        };
        let input = &self.input[self.received..self.received + count];
        self.arena.bytes[at..at + count].copy_from_slice(input);
        self.received += count;
        size
    }

    /// Upstream's `sys_reverse`.
    fn reverse(&mut self, addr: u32, size: u32) -> bool {
        if size == 0 || size > 4096 {
            return false;
        }
        let Some(at) = self.buffer(addr, u64::from(size), true) else {
            return false;
        };
        self.arena.bytes[at..at + size as usize].reverse();
        true
    }
}

impl Bus for Model<'_> {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let size = width.bytes() as usize;
        let Some(at) = self.find(addr, size as u64, false) else {
            self.pending = Some(Trap::Load);
            return Err(Trap::Load);
        };
        let mut bytes = [0; 4];
        bytes[..size].copy_from_slice(&self.arena.bytes[at..at + size]);
        Ok(u32::from_le_bytes(bytes))
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let size = width.bytes() as usize;
        let Some(at) = self.find(addr, size as u64, true) else {
            self.pending = Some(Trap::Store);
            return Err(Trap::Store);
        };
        self.arena.bytes[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
        Ok(())
    }

    /// Upstream's plain `ecall`: a `match` on the number.
    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        let (a0, a1) = (cpu.regs[A0], cpu.regs[A1]);
        let success = match cpu.regs[T0] {
            2 => {
                self.halt(Outcome::Exit(a0));
                false
            }
            20 => {
                let sent = self.send(a0, a1);
                cpu.regs[A0] = u32::from(sent);
                sent
            }
            21 => {
                cpu.regs[A0] = self.recv(a0, a1);
                true
            }
            30 => {
                cpu.regs[A0] = a0.wrapping_add(100);
                true
            }
            31 => self.reverse(a0, a1),
            _ => false,
        };
        // Which error it is does not matter: the run loop of the model
        // does not read it.
        if success { Ok(()) } else { Err(Trap::Syscall) }
    }
}
