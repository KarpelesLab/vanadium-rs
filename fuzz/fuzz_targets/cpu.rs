// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Fuzz target for the interpreter: decode and execute.
//!
//! The input is a seed, then code. The seed gives the registers and the
//! answers of the bus. The code is fetched as a machine would fetch it, 16
//! bits and then 16 more if the instruction is that long, and each
//! instruction is executed on the state that the previous one left,
//! whether it completed or not.
//!
//! Nothing may panic, and what holds for every instruction is asserted.
//!
//! ```sh
//! cargo +nightly fuzz run cpu
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use vanadium_rs::cpu::{Bus, Cpu, Op, Trap, Width, decode, instruction_size};

/// A generator of pseudo-random numbers: xorshift64*.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    /// A value for a register: at a limit, small, or anything.
    fn operand(&mut self) -> u32 {
        const EDGES: [u32; 8] = [
            0,
            1,
            2,
            31,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_fffe,
            0xffff_ffff,
        ];
        match self.next() % 4 {
            0 => EDGES[self.next() as usize % EDGES.len()],
            1 => self.next() % 64,
            _ => self.next(),
        }
    }
}

/// A bus that answers anything, and counts what it is asked.
struct Machine {
    random: Random,
    asked: u32,
}

impl Bus for Machine {
    fn load(&mut self, _addr: u32, width: Width) -> Result<u32, Trap> {
        self.asked += 1;
        match self.random.next() % 8 {
            0 => Err(Trap::Load),
            // Not zero-extended: more than a bus may return.
            1 => Ok(self.random.next()),
            _ => Ok(self.random.operand() >> (32 - 8 * width.bytes())),
        }
    }

    fn store(&mut self, _addr: u32, _width: Width, _value: u32) -> Result<(), Trap> {
        self.asked += 1;
        match self.random.next() % 8 {
            0 => Err(Trap::Store),
            _ => Ok(()),
        }
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        self.asked += 1;
        cpu.pc = self.random.next();
        for _ in 0..3 {
            let index = self.random.next() as usize % 32;
            cpu.regs[index] = self.random.operand();
        }
        match self.random.next() % 8 {
            0 => Err(Trap::Syscall),
            1 => Err(Trap::Exit),
            _ => Ok(()),
        }
    }
}

/// Whether `op` can leave the program counter anywhere.
fn jumps(op: Op) -> bool {
    matches!(
        op,
        Op::Jal
            | Op::Jalr
            | Op::Beq
            | Op::Bne
            | Op::Blt
            | Op::Bge
            | Op::Bltu
            | Op::Bgeu
            | Op::CJ
            | Op::CJal
            | Op::CJr
            | Op::CJalr
            | Op::CBeqz
            | Op::CBnez
    )
}

/// Executes `inst` and checks what holds for every instruction.
fn step(cpu: &mut Cpu, machine: &mut Machine, inst: u32) {
    let before = cpu.clone();
    let size = instruction_size(inst as u16);
    let op = decode(inst);
    if size == 2 {
        // The high half is not part of a 16-bit instruction.
        assert_eq!(decode(inst & 0xffff), op);
    }

    machine.asked = 0;
    let result = cpu.execute(inst, machine);

    assert_eq!(cpu.regs[0], 0);
    assert!(machine.asked <= 1);
    let Some(op) = op else {
        // Unknown: refused, and nothing changed but the program counter.
        assert_eq!(result, Err(Trap::IllegalInstruction));
        assert_eq!(cpu.pc, before.pc.wrapping_add(4));
        assert_eq!(cpu.regs, before.regs);
        assert_eq!(machine.asked, 0);
        return;
    };
    assert_eq!(op.size(), size);
    match result {
        Ok(()) => {
            if !jumps(op) {
                assert_eq!(cpu.pc, before.pc.wrapping_add(size));
            }
        }
        // The bus was not asked: the instruction is one that the
        // processor refuses, and it changed no register.
        Err(trap) if machine.asked == 0 => {
            assert!(matches!(trap, Trap::IllegalInstruction | Trap::Breakpoint));
            assert_eq!(cpu.regs, before.regs);
        }
        // The bus refused: its trap comes back as it is.
        Err(trap) => assert!(matches!(
            trap,
            Trap::Load | Trap::Store | Trap::Syscall | Trap::Exit
        )),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((seed, code)) = data.split_first_chunk::<8>() else {
        return;
    };
    let mut random = Random(u64::from_le_bytes(*seed) | 1);
    let mut cpu = Cpu::new();
    cpu.pc = random.operand();
    for register in &mut cpu.regs[1..] {
        *register = random.operand();
    }
    let mut machine = Machine { random, asked: 0 };

    let (halves, _) = code.as_chunks::<2>();
    let mut halves = halves
        .iter()
        .map(|&half| u32::from(u16::from_le_bytes(half)));
    while let Some(low) = halves.next() {
        let inst = if instruction_size(low as u16) == 2 {
            // Whatever follows must not matter.
            low | (machine.random.next() << 16)
        } else {
            match halves.next() {
                Some(high) => low | (high << 16),
                None => break,
            }
        };
        step(&mut cpu, &mut machine, inst);
    }
});
