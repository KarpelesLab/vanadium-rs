// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Unit tests of the interpreter, on a flat memory.
//!
//! The instruction semantics are tested at length elsewhere: by the
//! official test suites (`tests/riscv_tests.rs`) and against upstream's
//! interpreter (`tests/cpu_oracle.rs`). Here are the properties that the
//! rest of the machine relies on, and the check that no input panics.

use std::vec;
use std::vec::Vec;

use super::reg::{A0, A1, A2, RA, S0, S1, SP, T0, T1};
use super::{Bus, Cpu, Op, Trap, Width, decode, instruction_size};

/// Where the memory of the tests is.
const BASE: u32 = 0x1000;

/// Guest memory in one piece, readable and writable, and three system
/// calls.
struct Flat {
    /// Address of the first byte.
    base: u32,
    /// The bytes.
    memory: Vec<u8>,
    /// The code the guest exited with.
    exit: Option<u32>,
}

impl Flat {
    /// `size` zero bytes at [`BASE`].
    fn new(size: usize) -> Self {
        Self {
            base: BASE,
            memory: vec![0; size],
            exit: None,
        }
    }

    /// The bytes of an access, if all of them are in the memory.
    fn range(&self, addr: u32, width: Width) -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(addr.checked_sub(self.base)?).ok()?;
        let end = start.checked_add(width.bytes() as usize)?;
        (end <= self.memory.len()).then_some(start..end)
    }
}

impl Bus for Flat {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let range = self.range(addr, width).ok_or(Trap::Load)?;
        let mut bytes = [0; 4];
        bytes[..range.len()].copy_from_slice(&self.memory[range]);
        Ok(u32::from_le_bytes(bytes))
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let range = self.range(addr, width).ok_or(Trap::Store)?;
        let len = range.len();
        self.memory[range].copy_from_slice(&value.to_le_bytes()[..len]);
        Ok(())
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        match cpu.regs[T0] {
            // exit
            2 => {
                self.exit = Some(cpu.regs[A0]);
                Err(Trap::Exit)
            }
            // a0 = a0 + a1 + a2
            100 => {
                cpu.regs[A0] = cpu.regs[A0]
                    .wrapping_add(cpu.regs[A1])
                    .wrapping_add(cpu.regs[A2]);
                Ok(())
            }
            // A call that tries to move the program counter and to write
            // x0, and succeeds or fails as a0 says.
            101 => {
                cpu.pc = 0xdead_beef;
                cpu.regs[0] = 0xdead_beef;
                cpu.regs[A1] = 0x1234;
                if cpu.regs[A0] == 0 {
                    Ok(())
                } else {
                    Err(Trap::Buffer)
                }
            }
            _ => Err(Trap::Syscall),
        }
    }
}

/// A processor at [`BASE`] with the given registers.
fn cpu_with(regs: &[(usize, u32)]) -> Cpu {
    let mut cpu = Cpu::new();
    cpu.pc = BASE;
    for &(index, value) in regs {
        cpu.regs[index] = value;
    }
    cpu
}

/// Executes `inst` on `cpu` with 256 bytes of zeroed memory.
fn execute(cpu: &mut Cpu, inst: u32) -> Result<(), Trap> {
    cpu.execute(inst, &mut Flat::new(256))
}

/// Executes `inst` with `a0 = a` and `a1 = b`, and returns `a2`: for the
/// instructions assembled as `op a2, a0, a1`.
fn a2_of(inst: u32, a: u32, b: u32) -> u32 {
    let mut cpu = cpu_with(&[(A0, a), (A1, b)]);
    assert_eq!(execute(&mut cpu, inst), Ok(()));
    assert_eq!(cpu.pc, BASE + 4);
    cpu.regs[A2]
}

#[test]
fn a_new_cpu_is_all_zero() {
    let cpu = Cpu::new();
    assert_eq!(cpu.pc, 0);
    assert_eq!(cpu.regs, [0; 32]);
    assert_eq!(cpu, Cpu::default());
}

#[test]
fn widths() {
    assert_eq!(Width::Byte.bytes(), 1);
    assert_eq!(Width::Half.bytes(), 2);
    assert_eq!(Width::Word.bytes(), 4);
}

#[test]
fn arithmetic() {
    const MIN: u32 = 0x8000_0000;
    assert_eq!(a2_of(0x00b5_0633, 7, 35), 42); // add
    assert_eq!(a2_of(0x00b5_0633, u32::MAX, 1), 0);
    assert_eq!(a2_of(0x40b5_0633, 0, 1), u32::MAX); // sub
    assert_eq!(a2_of(0x00b5_2633, u32::MAX, 0), 1); // slt: -1 < 0
    assert_eq!(a2_of(0x00b5_3633, u32::MAX, 0), 0); // sltu
    assert_eq!(a2_of(0x00b5_4633, 0b1100, 0b1010), 0b0110); // xor
    assert_eq!(a2_of(0x00b5_6633, 0b1100, 0b1010), 0b1110); // or
    assert_eq!(a2_of(0x00b5_7633, 0b1100, 0b1010), 0b1000); // and
    // Shifts take the low 5 bits of the amount.
    assert_eq!(a2_of(0x00b5_1633, 1, 31), MIN); // sll
    assert_eq!(a2_of(0x00b5_1633, 1, 32), 1);
    assert_eq!(a2_of(0x00b5_1633, 1, 0xffff_ffe1), 2);
    assert_eq!(a2_of(0x00b5_5633, MIN, 31), 1); // srl
    assert_eq!(a2_of(0x00b5_5633, MIN, 63), 1);
    assert_eq!(a2_of(0x40b5_5633, MIN, 31), u32::MAX); // sra
    assert_eq!(a2_of(0x40b5_5633, MIN, 32), MIN);
    assert_eq!(a2_of(0x40b5_5633, 0x4000_0000, 30), 1);
}

#[test]
fn multiplication() {
    const MIN: u32 = 0x8000_0000;
    assert_eq!(a2_of(0x02b5_0633, 0x1_0001, 0x1_0001), 0x2_0001); // mul
    assert_eq!(a2_of(0x02b5_1633, u32::MAX, u32::MAX), 0); // mulh: -1 * -1
    assert_eq!(a2_of(0x02b5_1633, MIN, MIN), 0x4000_0000);
    assert_eq!(a2_of(0x02b5_1633, MIN, 2), u32::MAX);
    assert_eq!(a2_of(0x02b5_2633, u32::MAX, u32::MAX), u32::MAX); // mulhsu
    assert_eq!(a2_of(0x02b5_2633, 2, MIN), 1);
    assert_eq!(a2_of(0x02b5_2633, MIN, u32::MAX), 0x8000_0000);
    assert_eq!(a2_of(0x02b5_3633, u32::MAX, u32::MAX), 0xffff_fffe); // mulhu
    assert_eq!(a2_of(0x02b5_3633, MIN, 2), 1);
}

#[test]
fn division_has_a_result_for_every_operand() {
    const MIN: u32 = 0x8000_0000;
    let minus = |n: i32| n.cast_unsigned();
    // div
    assert_eq!(a2_of(0x02b5_4633, 20, 6), 3);
    assert_eq!(a2_of(0x02b5_4633, minus(-20), 6), minus(-3));
    assert_eq!(a2_of(0x02b5_4633, 20, minus(-6)), minus(-3));
    assert_eq!(a2_of(0x02b5_4633, 20, 0), u32::MAX);
    assert_eq!(a2_of(0x02b5_4633, 0, 0), u32::MAX);
    assert_eq!(a2_of(0x02b5_4633, MIN, u32::MAX), MIN);
    assert_eq!(a2_of(0x02b5_4633, MIN, 1), MIN);
    // divu
    assert_eq!(a2_of(0x02b5_5633, minus(-20), 6), 715_827_879);
    assert_eq!(a2_of(0x02b5_5633, 20, 0), u32::MAX);
    assert_eq!(a2_of(0x02b5_5633, MIN, u32::MAX), 0);
    // rem
    assert_eq!(a2_of(0x02b5_6633, 20, 6), 2);
    assert_eq!(a2_of(0x02b5_6633, minus(-20), 6), minus(-2));
    assert_eq!(a2_of(0x02b5_6633, 20, minus(-6)), 2);
    assert_eq!(a2_of(0x02b5_6633, 20, 0), 20);
    assert_eq!(a2_of(0x02b5_6633, MIN, 0), MIN);
    assert_eq!(a2_of(0x02b5_6633, MIN, u32::MAX), 0);
    // remu
    assert_eq!(a2_of(0x02b5_7633, minus(-20), 6), 2);
    assert_eq!(a2_of(0x02b5_7633, 20, 0), 20);
    assert_eq!(a2_of(0x02b5_7633, MIN, u32::MAX), MIN);
}

#[test]
fn immediates_are_signed() {
    // addi a0, a0, -273
    let mut cpu = cpu_with(&[(A0, 0xdead_c000)]);
    assert_eq!(execute(&mut cpu, 0xeef5_0513), Ok(()));
    assert_eq!(cpu.regs[A0], 0xdead_beef);
    // sltiu a0, a0, -1: the immediate is sign-extended, then unsigned
    let mut cpu = cpu_with(&[(A0, 0xffff_fffe)]);
    assert_eq!(execute(&mut cpu, 0xfff5_3513), Ok(()));
    assert_eq!(cpu.regs[A0], 1);
    // lui a0, 0xdeadc and auipc a0, 1
    let mut cpu = cpu_with(&[]);
    assert_eq!(execute(&mut cpu, 0xdead_c537), Ok(()));
    assert_eq!(cpu.regs[A0], 0xdead_c000);
    assert_eq!(execute(&mut cpu, 0x0000_1517), Ok(()));
    assert_eq!(cpu.regs[A0], BASE + 4 + 0x1000);
}

#[test]
fn x0_stays_zero() {
    // addi x0, x0, 7; lui x0, 0xdeadc; jal x0, 0; c.li x0, 1; c.mv x0, a0
    for inst in [0x0070_0013, 0xdead_c037, 0x0000_006f, 0x4005, 0x802a] {
        let mut cpu = cpu_with(&[(A0, 5)]);
        assert_eq!(execute(&mut cpu, inst), Ok(()));
        assert_eq!(cpu.regs[0], 0, "{inst:#x}");
    }
    // ... and it is zero again after an instruction that fails.
    let mut cpu = cpu_with(&[]);
    cpu.regs[0] = 1;
    assert_eq!(
        execute(&mut cpu, 0xffff_ffff),
        Err(Trap::IllegalInstruction)
    );
    assert_eq!(cpu.regs[0], 0);
}

#[test]
fn jumps_link_and_clear_bit_0() {
    // jal ra, -8
    let mut cpu = cpu_with(&[]);
    assert_eq!(execute(&mut cpu, 0xff9f_f0ef), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (BASE - 8, BASE + 4));
    // jalr ra, 0(a0), to an odd address
    let mut cpu = cpu_with(&[(A0, 0x2001)]);
    assert_eq!(execute(&mut cpu, 0x0005_00e7), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (0x2000, BASE + 4));
    // jalr ra, 3(ra): the target is read before the link is written
    let mut cpu = cpu_with(&[(RA, 0x2000)]);
    assert_eq!(execute(&mut cpu, 0x0030_80e7), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (0x2002, BASE + 4));
    // c.jal +4 and c.j +4
    let mut cpu = cpu_with(&[]);
    assert_eq!(execute(&mut cpu, 0x2011), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (BASE + 4, BASE + 2));
    let mut cpu = cpu_with(&[]);
    assert_eq!(execute(&mut cpu, 0xa011), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (BASE + 4, 0));
}

/// `c.jr` and `c.jalr` stand for `jalr x0, 0(rs1)` and `jalr ra, 0(rs1)`:
/// bit 0 of the target is cleared. This is where the port does not follow
/// upstream, which keeps the bit.
#[test]
fn compressed_register_jumps_clear_bit_0() {
    // c.jr t0
    let mut cpu = cpu_with(&[(T0, 0x2001)]);
    assert_eq!(execute(&mut cpu, 0x8282), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (0x2000, 0));
    // c.jalr t0
    let mut cpu = cpu_with(&[(T0, 0x2003)]);
    assert_eq!(execute(&mut cpu, 0x9282), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (0x2002, BASE + 2));
    // c.jalr ra: the target is read before the link is written
    let mut cpu = cpu_with(&[(RA, 0x2000)]);
    assert_eq!(execute(&mut cpu, 0x9082), Ok(()));
    assert_eq!((cpu.pc, cpu.regs[RA]), (0x2000, BASE + 2));
}

#[test]
fn branches() {
    const MINUS_1: u32 = u32::MAX;
    // (instruction, a0, a1, taken), all with an offset of +8
    let cases = [
        (0x00b5_0463, 1, 1, true), // beq
        (0x00b5_0463, 1, 2, false),
        (0x00b5_1463, 1, 2, true), // bne
        (0x00b5_1463, 1, 1, false),
        (0x00b5_4463, MINUS_1, 0, true), // blt
        (0x00b5_4463, 0, MINUS_1, false),
        (0x00b5_4463, 1, 1, false),
        (0x00b5_5463, 0, MINUS_1, true), // bge
        (0x00b5_5463, 1, 1, true),
        (0x00b5_5463, MINUS_1, 0, false),
        (0x00b5_6463, 0, MINUS_1, true), // bltu
        (0x00b5_6463, MINUS_1, 0, false),
        (0x00b5_7463, MINUS_1, 0, true), // bgeu
        (0x00b5_7463, 1, 1, true),
        (0x00b5_7463, 0, MINUS_1, false),
    ];
    for (inst, a, b, taken) in cases {
        let mut cpu = cpu_with(&[(A0, a), (A1, b)]);
        assert_eq!(execute(&mut cpu, inst), Ok(()));
        let offset = if taken { 8 } else { 4 };
        assert_eq!(cpu.pc, BASE + offset, "{inst:#x} {a:#x} {b:#x}");
    }
    // bne a0, a1, -12
    let mut cpu = cpu_with(&[(A0, 1)]);
    assert_eq!(execute(&mut cpu, 0xfeb5_1ae3), Ok(()));
    assert_eq!(cpu.pc, BASE - 12);
    // c.beqz a0, +4 and c.bnez a0, -6
    for (inst, a0, pc) in [
        (0xc111, 0, BASE + 4),
        (0xc111, 1, BASE + 2),
        (0xfd6d, 1, BASE - 6),
        (0xfd6d, 0, BASE + 2),
    ] {
        let mut cpu = cpu_with(&[(A0, a0)]);
        assert_eq!(execute(&mut cpu, inst), Ok(()));
        assert_eq!(cpu.pc, pc, "{inst:#x} {a0}");
    }
}

#[test]
fn loads_extend_and_stores_truncate() {
    let mut bus = Flat::new(16);
    bus.memory[..4].copy_from_slice(&[0x80, 0x81, 0x82, 0x83]);
    // (instruction, value of a0), all of them `l* a0, 0(t1)`
    let loads = [
        (0x0003_0503, 0xffff_ff80u32), // lb
        (0x0003_4503, 0x0000_0080),    // lbu
        (0x0003_1503, 0xffff_8180),    // lh
        (0x0003_5503, 0x0000_8180),    // lhu
        (0x0003_2503, 0x8382_8180),    // lw
    ];
    for (inst, value) in loads {
        let mut cpu = cpu_with(&[(T1, BASE)]);
        assert_eq!(cpu.execute(inst, &mut bus), Ok(()));
        assert_eq!(cpu.regs[A0], value, "{inst:#x}");
        assert_eq!(cpu.pc, BASE + 4);
    }
    // lw a0, -4(t1)
    let mut cpu = cpu_with(&[(T1, BASE + 4)]);
    assert_eq!(cpu.execute(0xffc3_2503, &mut bus), Ok(()));
    assert_eq!(cpu.regs[A0], 0x8382_8180);

    // sb, sh, sw a0, 8(t1): only the low bytes are written
    for (inst, bytes) in [
        (0x00a3_0423, [0x44, 0xee, 0xee, 0xee]),
        (0x00a3_1423, [0x44, 0x33, 0xee, 0xee]),
        (0x00a3_2423, [0x44, 0x33, 0x22, 0x11]),
    ] {
        bus.memory[8..12].fill(0xee);
        let mut cpu = cpu_with(&[(T1, BASE), (A0, 0x1122_3344)]);
        assert_eq!(cpu.execute(inst, &mut bus), Ok(()));
        assert_eq!(bus.memory[8..12], bytes, "{inst:#x}");
        assert_eq!(bus.memory[12], 0);
    }
}

#[test]
fn compressed_loads_and_stores() {
    let mut bus = Flat::new(32);
    // c.sw a0, 4(a1); c.lw a0, 4(a1)
    let mut cpu = cpu_with(&[(A0, 0xfedc_ba98), (A1, BASE)]);
    assert_eq!(cpu.execute(0xc1c8, &mut bus), Ok(()));
    assert_eq!(bus.memory[4..8], [0x98, 0xba, 0xdc, 0xfe]);
    cpu.regs[A0] = 0;
    assert_eq!(cpu.execute(0x41c8, &mut bus), Ok(()));
    assert_eq!(cpu.regs[A0], 0xfedc_ba98);
    // c.swsp a0, 12(sp); c.lwsp a0, 12(sp)
    let mut cpu = cpu_with(&[(A0, 0x7654_3210), (SP, BASE + 8)]);
    assert_eq!(cpu.execute(0xc62a, &mut bus), Ok(()));
    assert_eq!(bus.memory[20..24], [0x10, 0x32, 0x54, 0x76]);
    cpu.regs[A0] = 0;
    assert_eq!(cpu.execute(0x4532, &mut bus), Ok(()));
    assert_eq!(cpu.regs[A0], 0x7654_3210);
    assert_eq!(cpu.pc, BASE + 4);
}

#[test]
fn compressed_arithmetic() {
    // (instruction, register, before, after), with a0 = 6 as the operand
    let cases = [
        (0x1541, A0, 6, 6u32.wrapping_sub(16)),   // c.addi a0, -16
        (0x57c1, super::reg::A5, 1, 0xffff_fff0), // c.li a5, -16
        (0x7405, S0, 0, 0xfffe_1000),             // c.lui s0, 0xfffe1
        (0x0412, S0, 0x1234, 0x12340),            // c.slli s0, 4
        (0x8031, S0, 0xfffe_1000, 0x000f_ffe1),   // c.srli s0, 12
        (0x8431, S0, 0xfffe_1000, 0xffff_ffe1),   // c.srai s0, 12
        (0x983d, S0, 0xffff_fffe, 0xffff_ffee),   // c.andi s0, -17
        (0x8c89, S1, 20, 14),                     // c.sub s1, a0
        (0x8ca9, S1, 20, 18),                     // c.xor s1, a0
        (0x8cc9, S1, 20, 22),                     // c.or s1, a0
        (0x8ce9, S1, 20, 4),                      // c.and s1, a0
        (0x92aa, T0, 20, 26),                     // c.add t0, a0
        (0x82aa, T0, 20, 6),                      // c.mv t0, a0
        (0x617d, SP, 0x1234, 0x1234 + 496),       // c.addi16sp sp, 496
        (0x7101, SP, 0x1234, 0x1234 - 512),       // c.addi16sp sp, -512
    ];
    for (inst, register, before, after) in cases {
        let mut cpu = cpu_with(&[(A0, 6)]);
        cpu.regs[register] = before;
        assert_eq!(execute(&mut cpu, inst), Ok(()), "{inst:#x}");
        assert_eq!(cpu.regs[register], after, "{inst:#x}");
        assert_eq!(cpu.pc, BASE + 2);
    }
    // c.addi4spn a0, sp, 1020
    let mut cpu = cpu_with(&[(SP, 0x1234)]);
    assert_eq!(execute(&mut cpu, 0x1fe8), Ok(()));
    assert_eq!(cpu.regs[A0], 0x1234 + 1020);
}

/// As upstream: the program counter moves on when an instruction fails,
/// and by 4 when the instruction is not executed at all.
#[test]
fn a_failed_instruction_moves_the_program_counter() {
    // (instruction, trap, bytes the program counter moves by)
    let cases = [
        (0xffff_ffff, Trap::IllegalInstruction, 4),
        (0x0000_2000, Trap::IllegalInstruction, 4), // c.fld: unknown, 16 bits
        (0x0000_0006, Trap::IllegalInstruction, 4), // c.slli x0, 1
        (0x0ff0_000f, Trap::IllegalInstruction, 4), // fence
        (0x8330_000f, Trap::IllegalInstruction, 4), // fence.tso
        (0x0100_000f, Trap::IllegalInstruction, 4), // pause
        (0x0010_0073, Trap::Breakpoint, 4),         // ebreak
        (0x0000_9002, Trap::Breakpoint, 4),         // c.ebreak
        (0x0000_0000, Trap::IllegalInstruction, 2), // c.addi4spn with 0
        (0x0000_6401, Trap::IllegalInstruction, 2), // c.lui s0, 0
        (0x0000_8002, Trap::IllegalInstruction, 2), // c.jr x0
        (0x0005_2503, Trap::Load, 4),               // lw a0, 0(a0)
        (0x00a5_2023, Trap::Store, 4),              // sw a0, 0(a0)
        (0x0000_4108, Trap::Load, 2),               // c.lw a0, 0(a0)
        (0x0000_c108, Trap::Store, 2),              // c.sw a0, 0(a0)
        (0x0000_4502, Trap::Load, 2),               // c.lwsp a0, 0(sp)
        (0x0000_c02a, Trap::Store, 2),              // c.swsp a0, 0(sp)
        (0x0000_0073, Trap::Syscall, 4),            // ecall, t0 = 0
    ];
    for (inst, trap, step) in cases {
        // a0 and sp are outside the memory.
        let before = cpu_with(&[(A0, 0x8000_0000), (SP, 0x8000_0000), (S0, 1)]);
        let mut cpu = before.clone();
        assert_eq!(execute(&mut cpu, inst), Err(trap), "{inst:#x}");
        assert_eq!(cpu.pc, BASE + step, "{inst:#x}");
        assert_eq!(cpu.regs, before.regs, "{inst:#x}");
    }
}

#[test]
fn an_access_is_refused_whole() {
    // lw a0, 0(t1), with the last byte outside the memory
    let mut bus = Flat::new(8);
    let mut cpu = cpu_with(&[(T1, BASE + 5), (A0, 7)]);
    assert_eq!(cpu.execute(0x0003_2503, &mut bus), Err(Trap::Load));
    assert_eq!(cpu.regs[A0], 7);
    // sw a0, 0(t1) at the same address: nothing is written
    let mut cpu = cpu_with(&[(T1, BASE + 5), (A0, u32::MAX)]);
    assert_eq!(cpu.execute(0x00a3_2023, &mut bus), Err(Trap::Store));
    assert_eq!(bus.memory, [0; 8]);
    // Below the memory, and across the end of the address space
    for addr in [BASE - 1, 0, u32::MAX] {
        let mut cpu = cpu_with(&[(T1, addr)]);
        assert_eq!(cpu.execute(0x0003_2503, &mut bus), Err(Trap::Load));
    }
}

#[test]
fn system_calls() {
    let mut bus = Flat::new(16);
    // ecall 100: a0 = a0 + a1 + a2
    let mut cpu = cpu_with(&[(T0, 100), (A0, 1), (A1, 20), (A2, 300)]);
    assert_eq!(cpu.execute(0x0000_0073, &mut bus), Ok(()));
    assert_eq!((cpu.regs[A0], cpu.pc), (321, BASE + 4));

    // The program counter and x0 are not the call's to change, whether it
    // succeeds or fails; the other registers are.
    for (a0, result) in [(0, Ok(())), (1, Err(Trap::Buffer))] {
        let mut cpu = cpu_with(&[(T0, 101), (A0, a0)]);
        assert_eq!(cpu.execute(0x0000_0073, &mut bus), result);
        assert_eq!((cpu.pc, cpu.regs[0], cpu.regs[A1]), (BASE + 4, 0, 0x1234));
    }

    // exit
    let mut cpu = cpu_with(&[(T0, 2), (A0, 142)]);
    assert_eq!(cpu.execute(0x0000_0073, &mut bus), Err(Trap::Exit));
    assert_eq!(bus.exit, Some(142));

    // Anything but the exact encoding of ecall is unknown.
    let mut cpu = cpu_with(&[(T0, 2)]);
    assert_eq!(
        cpu.execute(0x0000_00f3, &mut bus),
        Err(Trap::IllegalInstruction)
    );
}

/// Fetches at the program counter as a caller is expected to: 16 bits,
/// then 16 more if the instruction is that long.
fn fetch(cpu: &Cpu, bus: &mut Flat) -> Result<u32, Trap> {
    let low = bus.load(cpu.pc, Width::Half).map_err(|_| Trap::Fetch)?;
    if instruction_size(low as u16) == 2 {
        return Ok(low);
    }
    let high = bus
        .load(cpu.pc.wrapping_add(2), Width::Half)
        .map_err(|_| Trap::Fetch)?;
    Ok((high << 16) | low)
}

/// Runs until the guest stops, and returns why and after how many
/// instructions.
fn run(cpu: &mut Cpu, bus: &mut Flat) -> (Trap, u32) {
    for count in 1..10_000 {
        let step = fetch(cpu, bus).and_then(|inst| cpu.execute(inst, bus));
        if let Err(trap) = step {
            return (trap, count);
        }
    }
    panic!("the guest does not stop");
}

/// A program with instructions of both lengths, at addresses that are not
/// all multiples of 4.
///
/// ```text
/// 1000: 4501      c.li   a0, 0
/// 1002: 45a9      c.li   a1, 10
/// 1004: 02b58633  mul    a2, a1, a1
/// 1008: 9532      c.add  a0, a2
/// 100a: 15fd      c.addi a1, -1
/// 100c: fde5      c.bnez a1, 1004
/// 100e: 6305      c.lui  t1, 0x1
/// 1010: 08a32023  sw     a0, 128(t1)
/// 1014: 4501      c.li   a0, 0
/// 1016: 08032503  lw     a0, 128(t1)
/// 101a: 4289      c.li   t0, 2
/// 101c: 00000073  ecall
/// ```
const SUM_OF_SQUARES: [u8; 32] = [
    0x01, 0x45, 0xa9, 0x45, 0x33, 0x86, 0xb5, 0x02, 0x32, 0x95, 0xfd, 0x15, 0xe5, 0xfd, 0x05, 0x63,
    0x23, 0x20, 0xa3, 0x08, 0x01, 0x45, 0x03, 0x25, 0x03, 0x08, 0x89, 0x42, 0x73, 0x00, 0x00, 0x00,
];

#[test]
fn a_program_runs_to_its_exit() {
    let mut bus = Flat::new(256);
    bus.memory[..32].copy_from_slice(&SUM_OF_SQUARES);
    let mut cpu = cpu_with(&[]);
    let (trap, count) = run(&mut cpu, &mut bus);
    assert_eq!(trap, Trap::Exit);
    assert_eq!(bus.exit, Some(385));
    assert_eq!(bus.memory[0x80..0x84], 385u32.to_le_bytes());
    // 2 to set up, 10 turns of 4, 6 to finish
    assert_eq!(count, 48);
    assert_eq!(cpu.pc, BASE + 32);
}

#[test]
fn nothing_has_to_follow_a_16_bit_instruction() {
    // c.li a0, 5; c.li a1, 7: the second one is the last two bytes of the
    // memory.
    let mut bus = Flat::new(8);
    bus.memory[4..8].copy_from_slice(&[0x15, 0x45, 0x9d, 0x45]);
    let mut cpu = cpu_with(&[]);
    cpu.pc = BASE + 4;
    assert_eq!(run(&mut cpu, &mut bus), (Trap::Fetch, 3));
    assert_eq!((cpu.regs[A0], cpu.regs[A1], cpu.pc), (5, 7, BASE + 8));
}

/// A generator of pseudo-random numbers: xorshift64*.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    /// A value for a register: small, large, or anything.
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

    fn cpu(&mut self) -> Cpu {
        let mut cpu = Cpu::new();
        cpu.pc = self.operand();
        for register in &mut cpu.regs[1..] {
            *register = self.operand();
        }
        cpu
    }
}

/// A bus that answers anything: a load returns a pseudo-random value or
/// is refused, a store is accepted or refused, a system call scribbles on
/// the registers.
struct Chaos(Random);

impl Bus for Chaos {
    fn load(&mut self, _addr: u32, width: Width) -> Result<u32, Trap> {
        match self.0.next() % 4 {
            0 => Err(Trap::Load),
            // Not zero-extended: more than the bus may return.
            1 => Ok(self.0.next()),
            _ => Ok(self.0.next() >> (32 - 8 * width.bytes())),
        }
    }

    fn store(&mut self, _addr: u32, _width: Width, _value: u32) -> Result<(), Trap> {
        match self.0.next() % 4 {
            0 => Err(Trap::Store),
            _ => Ok(()),
        }
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        cpu.pc = self.0.next();
        for _ in 0..4 {
            let index = self.0.next() as usize % 32;
            cpu.regs[index] = self.0.next();
        }
        match self.0.next() % 4 {
            0 => Err(Trap::Syscall),
            1 => Err(Trap::Exit),
            _ => Ok(()),
        }
    }
}

/// Decodes and executes `inst` on a pseudo-random state, and checks what
/// holds for any instruction.
fn decode_and_execute(inst: u32, random: &mut Random, bus: &mut Chaos) {
    let mut cpu = random.cpu();
    let pc = cpu.pc;
    let op = decode(inst);
    let result = cpu.execute(inst, bus);
    assert_eq!(cpu.regs[0], 0, "{inst:#010x}");
    match op {
        None => {
            assert_eq!(result, Err(Trap::IllegalInstruction), "{inst:#010x}");
            assert_eq!(cpu.pc, pc.wrapping_add(4), "{inst:#010x}");
        }
        Some(op) => {
            assert_eq!(op.size(), instruction_size(inst as u16), "{inst:#010x}");
            // What does not jump goes on after itself.
            let jumps = matches!(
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
            );
            if result.is_ok() && !jumps {
                assert_eq!(cpu.pc, pc.wrapping_add(op.size()), "{inst:#010x}");
            }
        }
    }
}

/// No input makes the decoder or the interpreter panic: every 16-bit
/// encoding, and a sample of 32-bit words, on pseudo-random registers and
/// with a bus that answers anything.
#[test]
fn no_input_panics() {
    /// The opcodes of the 32-bit instructions of the machine.
    const OPCODES: [u32; 11] = [
        0x37, 0x17, 0x6f, 0x67, 0x63, 0x03, 0x23, 0x13, 0x33, 0x0f, 0x73,
    ];
    let mut random = Random(0x0123_4567_89ab_cdef);
    let mut bus = Chaos(Random(0xfedc_ba98_7654_3210));

    for low in 0..=u16::MAX {
        for _ in 0..8 {
            let inst = (random.next() << 16) | u32::from(low);
            decode_and_execute(inst, &mut random, &mut bus);
        }
    }
    for _ in 0..1_000_000 {
        // Any word: most are unknown instructions.
        decode_and_execute(random.next(), &mut random, &mut bus);
        // A word with a known opcode: about half are instructions.
        let opcode = OPCODES[random.next() as usize % OPCODES.len()];
        decode_and_execute((random.next() & !0x7f) | opcode, &mut random, &mut bus);
    }
    // The system instructions are two words among 2^32.
    for inst in [0x0000_0073, 0x0010_0073] {
        for _ in 0..10_000 {
            decode_and_execute(inst, &mut random, &mut bus);
        }
    }
}

/// A trap is an error: it says what it is, and each in its own words.
#[test]
fn every_trap_has_a_message_of_its_own() {
    let traps = [
        Trap::Fetch,
        Trap::Load,
        Trap::Store,
        Trap::IllegalInstruction,
        Trap::Breakpoint,
        Trap::Syscall,
        Trap::Buffer,
        Trap::Exit,
    ];
    let messages: Vec<_> = traps.iter().map(|trap| std::format!("{trap}")).collect();
    for (index, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[..index].contains(message), "{message}");
    }
    let error: &dyn core::error::Error = &Trap::Load;
    assert!(error.source().is_none());
}
