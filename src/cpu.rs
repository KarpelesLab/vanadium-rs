// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The RV32IMC interpreter: decode and execute.
//!
//! A [`Cpu`] is a program counter and 32 registers. [`Cpu::execute`] runs
//! one instruction that the caller fetched, and reaches the rest of the
//! machine through a [`Bus`]: guest memory and system calls.
//!
//! The instruction set is RV32I, M, and the integer part of C: no A, F or
//! D, no CSR. `ebreak`, `fence`, `fence.tso`, `pause` and any unknown
//! encoding stop the guest: see [`Trap`].
//!
//! Nothing here is hardened against faults. The interpreter computes what
//! an untrusted guest asked for; what the guest may reach is decided
//! behind the bus, and that is where the countermeasures are.
//!
//! # Fetching
//!
//! The caller fetches. An instruction is 16 or 32 bits long, which its
//! first 16 bits tell: see [`instruction_size`].
//!
//! # Fidelity
//!
//! This is the port of upstream's `vm/src/cpu.c` and `vm/src/rv_cpu.h`.
//! After each instruction, completed or not, the program counter and the
//! registers are those upstream computes, with one exception: `c.jr` and
//! `c.jalr` clear bit 0 of their target, as the `jalr` they stand for
//! does.
//!
//! In particular, as upstream, an instruction that does not complete
//! still moves the program counter: see [`Cpu::execute`].

mod decode;
mod fields;

pub use decode::{Op, decode, instruction_size};

use fields::Reg;

/// Indices of the registers in [`Cpu::regs`], by their name in the
/// standard calling convention.
pub mod reg {
    /// `x0`: always zero.
    pub const ZERO: usize = 0;
    /// `x1`: return address.
    pub const RA: usize = 1;
    /// `x2`: stack pointer.
    pub const SP: usize = 2;
    /// `x3`: global pointer.
    pub const GP: usize = 3;
    /// `x4`: thread pointer.
    pub const TP: usize = 4;
    /// `x5`: temporary. Holds the number of a system call.
    pub const T0: usize = 5;
    /// `x6`: temporary.
    pub const T1: usize = 6;
    /// `x7`: temporary.
    pub const T2: usize = 7;
    /// `x8`: saved register, or frame pointer.
    pub const S0: usize = 8;
    /// `x9`: saved register.
    pub const S1: usize = 9;
    /// `x10`: first argument and return value, of a function and of a
    /// system call.
    pub const A0: usize = 10;
    /// `x11`: second argument.
    pub const A1: usize = 11;
    /// `x12`: third argument.
    pub const A2: usize = 12;
    /// `x13`: fourth argument.
    pub const A3: usize = 13;
    /// `x14`: fifth argument.
    pub const A4: usize = 14;
    /// `x15`: sixth argument.
    pub const A5: usize = 15;
    /// `x16`: seventh argument.
    pub const A6: usize = 16;
    /// `x17`: eighth argument.
    pub const A7: usize = 17;
    /// `x18`: saved register.
    pub const S2: usize = 18;
    /// `x19`: saved register.
    pub const S3: usize = 19;
    /// `x20`: saved register.
    pub const S4: usize = 20;
    /// `x21`: saved register.
    pub const S5: usize = 21;
    /// `x22`: saved register.
    pub const S6: usize = 22;
    /// `x23`: saved register.
    pub const S7: usize = 23;
    /// `x24`: saved register.
    pub const S8: usize = 24;
    /// `x25`: saved register.
    pub const S9: usize = 25;
    /// `x26`: saved register.
    pub const S10: usize = 26;
    /// `x27`: saved register.
    pub const S11: usize = 27;
    /// `x28`: temporary.
    pub const T3: usize = 28;
    /// `x29`: temporary.
    pub const T4: usize = 29;
    /// `x30`: temporary.
    pub const T5: usize = 30;
    /// `x31`: temporary.
    pub const T6: usize = 31;
}

/// Size of a load or of a store. RV32 has these three and no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    /// 1 byte.
    Byte,
    /// 2 bytes.
    Half,
    /// 4 bytes.
    Word,
}

impl Width {
    /// Number of bytes: 1, 2 or 4.
    pub const fn bytes(self) -> u32 {
        match self {
            Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
        }
    }
}

/// Why an instruction did not complete.
///
/// A trap stops the guest: there is no handler to deliver it to.
/// [`Cpu::execute`] produces [`IllegalInstruction`](Trap::IllegalInstruction)
/// and [`Breakpoint`](Trap::Breakpoint) itself, and passes on what the
/// [`Bus`] returns. The other values are for the machine around the CPU,
/// which decides what a refused access or a system call is.
///
/// This is a plain value, for control flow and for diagnostics. The
/// verdict of a run is the machine's to keep, in a form a fault cannot
/// rewrite.
///
/// The list can grow: a `match` on a trap outside of this crate has an
/// arm for the causes that it does not know. They all stop the guest,
/// and what an embedder acts on is not the cause: it is whether the guest
/// exited, which the verdict says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trap {
    /// The instruction could not be fetched. For the caller's fetch:
    /// [`Cpu::execute`] is given an instruction, it never fetches one.
    Fetch,
    /// A load was refused.
    Load,
    /// A store was refused.
    Store,
    /// Not an instruction that this machine executes: an unknown or a
    /// reserved encoding, or one of `fence`, `fence.tso` and `pause`.
    IllegalInstruction,
    /// `ebreak` or `c.ebreak`.
    Breakpoint,
    /// A system call was refused: its number is unknown, or it failed.
    Syscall,
    /// A system call was given a buffer outside guest memory.
    Buffer,
    /// The guest asked to stop, with the exit system call.
    Exit,
}

impl core::fmt::Display for Trap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Fetch => "the instruction could not be fetched",
            Self::Load => "a load was refused",
            Self::Store => "a store was refused",
            Self::IllegalInstruction => "not an instruction that this machine executes",
            Self::Breakpoint => "a breakpoint",
            Self::Syscall => "a system call was refused",
            Self::Buffer => "a system call was given a buffer outside guest memory",
            Self::Exit => "the guest asked to stop",
        })
    }
}

/// A trap is the `Err` of [`Cpu::execute`], of the methods of [`Bus`] and
/// of the system calls: it can be returned where an error is expected.
impl core::error::Error for Trap {}

/// What the CPU needs from the machine around it: guest memory and system
/// calls.
///
/// An `Err` from any of these methods stops the guest:
/// [`Cpu::execute`] returns it as it is.
pub trait Bus {
    /// Reads `width` bytes of guest memory at `addr`, little-endian, and
    /// returns them zero-extended.
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap>;

    /// Writes the low `width` bytes of `value` to guest memory at `addr`,
    /// little-endian. The other bytes of `value` are those of the source
    /// register, and are to be ignored.
    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap>;

    /// Serves the system call of an `ecall`: the number is in
    /// [`t0`](reg::T0), the arguments are in [`a0`](reg::A0) to
    /// [`a2`](reg::A2), and the result goes to `a0`.
    ///
    /// A guest that exits does not resume: its exit is an `Err` too.
    ///
    /// The call may change any register. The program counter is not the
    /// call's to change: on return it is set past the `ecall`, and `x0` is
    /// set to zero, whatever the call wrote there.
    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap>;
}

/// The state of the processor: a program counter and 32 registers.
///
/// It is made by [`new`](Cpu::new), and its fields are then read and
/// written as they are. It is not built field by field: the processor
/// can be given more state without a change for the code that uses it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Cpu {
    /// Address of the next instruction.
    pub pc: u32,
    /// The registers `x0` to `x31`: see [`reg`] for their names.
    ///
    /// `x0` is wired to zero: [`execute`](Cpu::execute) sets it back to
    /// zero after every instruction. Code that writes the registers
    /// directly must leave it at zero.
    pub regs: [u32; 32],
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Cpu {
    /// A processor with the program counter and every register at zero.
    pub const fn new() -> Self {
        Self {
            pc: 0,
            regs: [0; 32],
        }
    }

    /// Value of a register.
    fn x(&self, r: Reg) -> u32 {
        // In range: `index` is masked to 5 bits. Read with `get`, so that
        // there is no bounds check, and no panic behind it, for the
        // compiler to remove.
        self.regs.get(r.index()).copied().unwrap_or(0)
    }

    /// Writes a register. A write to `x0` is undone when the instruction
    /// ends.
    fn set_x(&mut self, r: Reg, value: u32) {
        // In range: `index` is masked to 5 bits. See `x`.
        if let Some(reg) = self.regs.get_mut(r.index()) {
            *reg = value;
        }
    }

    /// `r = f(r, operand)`.
    fn update(&mut self, r: Reg, operand: u32, f: impl FnOnce(u32, u32) -> u32) {
        self.set_x(r, f(self.x(r), operand));
    }

    /// `rd = f(rs1, rs2)`.
    fn op(&mut self, inst: u32, f: impl FnOnce(u32, u32) -> u32) {
        let value = f(self.x(fields::rs1(inst)), self.x(fields::rs2(inst)));
        self.set_x(fields::rd(inst), value);
    }

    /// `rd = f(rs1, imm)`, with the I-type immediate.
    fn op_imm(&mut self, inst: u32, f: impl FnOnce(u32, u32) -> u32) {
        let value = f(self.x(fields::rs1(inst)), fields::imm_i(inst));
        self.set_x(fields::rd(inst), value);
    }

    /// Where a conditional branch at `pc` goes.
    fn branch(&self, pc: u32, inst: u32, taken: impl FnOnce(u32, u32) -> bool) -> u32 {
        let offset = if taken(self.x(fields::rs1(inst)), self.x(fields::rs2(inst))) {
            fields::imm_b(inst)
        } else {
            4
        };
        pc.wrapping_add(offset)
    }

    /// `rd = extend(memory[addr])`. A refused load leaves `rd` as it was.
    fn load<B: Bus + ?Sized>(
        &mut self,
        bus: &mut B,
        rd: Reg,
        addr: u32,
        width: Width,
        extend: impl FnOnce(u32) -> u32,
    ) -> Result<(), Trap> {
        let value = bus.load(addr, width)?;
        self.set_x(rd, extend(value));
        Ok(())
    }

    /// Address of a load: `rs1 + imm`, with the I-type immediate.
    fn load_addr(&self, inst: u32) -> u32 {
        self.x(fields::rs1(inst)).wrapping_add(fields::imm_i(inst))
    }

    /// `memory[rs1 + imm] = rs2`, with the S-type immediate.
    fn store<B: Bus + ?Sized>(&self, bus: &mut B, inst: u32, width: Width) -> Result<(), Trap> {
        let addr = self.x(fields::rs1(inst)).wrapping_add(fields::imm_s(inst));
        bus.store(addr, width, self.x(fields::rs2(inst)))
    }

    /// Executes the instruction `inst`, which the caller fetched at
    /// [`pc`](Cpu::pc). For a 16-bit instruction, only the low 16 bits of
    /// `inst` are read.
    ///
    /// On `Err` the guest is stopped and is not to be resumed. As
    /// upstream, the program counter has moved on all the same: by the
    /// length of the instruction if the bus refused it or if its operands
    /// are reserved, and by 4, whatever its length, if it is unknown or
    /// always stops the guest. No register has changed, except those a
    /// system call changed before it failed. The address of the
    /// instruction itself is the value of `pc` before the call.
    pub fn execute<B: Bus + ?Sized>(&mut self, inst: u32, bus: &mut B) -> Result<(), Trap> {
        let pc = self.pc;
        let (next, result) = match decode(inst) {
            Some(op) => self.run(op, pc, inst, bus),
            None => (pc.wrapping_add(4), Err(Trap::IllegalInstruction)),
        };
        self.regs[0] = 0;
        self.pc = next;
        result
    }

    /// Runs `inst`, which decodes to `op`, and returns the address of the
    /// next instruction and how this one ended. Leaves `pc` and `x0` for
    /// the caller to settle.
    fn run<B: Bus + ?Sized>(
        &mut self,
        op: Op,
        pc: u32,
        inst: u32,
        bus: &mut B,
    ) -> (u32, Result<(), Trap>) {
        use fields::{
            c_addi4spn_imm, c_addi16sp_imm, c_b_offset, c_imm, c_j_offset, c_lui_imm, c_lw_offset,
            c_lwsp_offset, c_rd, c_rs1p, c_rs2, c_rs2p, c_shamt, c_swsp_offset, imm_i, imm_j,
            imm_u, rd, rs1,
        };

        // The address after this instruction, which is where a jump links
        // to, and where execution goes on unless the instruction says
        // otherwise.
        let after = pc.wrapping_add(op.size());
        let mut next = after;
        let mut result = Ok(());

        match op {
            Op::Lui => self.set_x(rd(inst), imm_u(inst)),
            Op::Auipc => self.set_x(rd(inst), pc.wrapping_add(imm_u(inst))),

            Op::Jal => {
                next = pc.wrapping_add(imm_j(inst));
                self.set_x(rd(inst), after);
            }
            Op::Jalr => {
                // The target first: `rd` can be `rs1`.
                next = self.x(rs1(inst)).wrapping_add(imm_i(inst)) & !1;
                self.set_x(rd(inst), after);
            }

            Op::Beq => next = self.branch(pc, inst, |a, b| a == b),
            Op::Bne => next = self.branch(pc, inst, |a, b| a != b),
            Op::Blt => next = self.branch(pc, inst, |a, b| a.cast_signed() < b.cast_signed()),
            Op::Bge => next = self.branch(pc, inst, |a, b| a.cast_signed() >= b.cast_signed()),
            Op::Bltu => next = self.branch(pc, inst, |a, b| a < b),
            Op::Bgeu => next = self.branch(pc, inst, |a, b| a >= b),

            Op::Lb => {
                result = self.load(bus, rd(inst), self.load_addr(inst), Width::Byte, sext8);
            }
            Op::Lh => {
                result = self.load(bus, rd(inst), self.load_addr(inst), Width::Half, sext16);
            }
            Op::Lw => result = self.load(bus, rd(inst), self.load_addr(inst), Width::Word, same),
            Op::Lbu => result = self.load(bus, rd(inst), self.load_addr(inst), Width::Byte, same),
            Op::Lhu => result = self.load(bus, rd(inst), self.load_addr(inst), Width::Half, same),

            Op::Sb => result = self.store(bus, inst, Width::Byte),
            Op::Sh => result = self.store(bus, inst, Width::Half),
            Op::Sw => result = self.store(bus, inst, Width::Word),

            Op::Addi => self.op_imm(inst, u32::wrapping_add),
            Op::Slti => self.op_imm(inst, slt),
            Op::Sltiu => self.op_imm(inst, sltu),
            Op::Xori => self.op_imm(inst, xor),
            Op::Ori => self.op_imm(inst, or),
            Op::Andi => self.op_imm(inst, and),
            // The shift amount is the low 5 bits of the immediate.
            Op::Slli => self.op_imm(inst, sll),
            Op::Srli => self.op_imm(inst, srl),
            Op::Srai => self.op_imm(inst, sra),

            Op::Add => self.op(inst, u32::wrapping_add),
            Op::Sub => self.op(inst, u32::wrapping_sub),
            Op::Sll => self.op(inst, sll),
            Op::Slt => self.op(inst, slt),
            Op::Sltu => self.op(inst, sltu),
            Op::Xor => self.op(inst, xor),
            Op::Srl => self.op(inst, srl),
            Op::Sra => self.op(inst, sra),
            Op::Or => self.op(inst, or),
            Op::And => self.op(inst, and),

            Op::Mul => self.op(inst, u32::wrapping_mul),
            Op::Mulh => self.op(inst, mulh),
            Op::Mulhsu => self.op(inst, mulhsu),
            Op::Mulhu => self.op(inst, mulhu),
            Op::Div => self.op(inst, div),
            Op::Divu => self.op(inst, divu),
            Op::Rem => self.op(inst, rem),
            Op::Remu => self.op(inst, remu),

            Op::Ecall => result = bus.ecall(self),

            Op::Fence | Op::FenceTso | Op::Pause => result = Err(Trap::IllegalInstruction),
            Op::Ebreak => result = Err(Trap::Breakpoint),
            Op::CEbreak => {
                // As upstream: stepped over as if it were 4 bytes long,
                // like the other instructions that are never executed.
                next = pc.wrapping_add(4);
                result = Err(Trap::Breakpoint);
            }

            Op::CAddi4spn => match c_addi4spn_imm(inst) {
                // Reserved. The all-zero word is this instruction.
                0 => result = Err(Trap::IllegalInstruction),
                imm => self.set_x(c_rs2p(inst), self.x(Reg::SP).wrapping_add(imm)),
            },
            Op::CAddi16sp => self.update(Reg::SP, c_addi16sp_imm(inst), u32::wrapping_add),

            Op::CLw => {
                let addr = self.x(c_rs1p(inst)).wrapping_add(c_lw_offset(inst));
                result = self.load(bus, c_rs2p(inst), addr, Width::Word, same);
            }
            Op::CSw => {
                let addr = self.x(c_rs1p(inst)).wrapping_add(c_lw_offset(inst));
                result = bus.store(addr, Width::Word, self.x(c_rs2p(inst)));
            }
            Op::CLwsp => {
                let addr = self.x(Reg::SP).wrapping_add(c_lwsp_offset(inst));
                result = self.load(bus, c_rd(inst), addr, Width::Word, same);
            }
            Op::CSwsp => {
                let addr = self.x(Reg::SP).wrapping_add(c_swsp_offset(inst));
                result = bus.store(addr, Width::Word, self.x(c_rs2(inst)));
            }

            Op::CAddi => self.update(c_rd(inst), c_imm(inst), u32::wrapping_add),
            Op::CLi => self.set_x(c_rd(inst), c_imm(inst)),
            Op::CLui => match c_lui_imm(inst) {
                // Reserved.
                0 => result = Err(Trap::IllegalInstruction),
                imm => self.set_x(c_rd(inst), imm),
            },
            Op::CSlli => self.update(c_rd(inst), c_shamt(inst), sll),
            Op::CSrli => self.update(c_rs1p(inst), c_shamt(inst), srl),
            Op::CSrai => self.update(c_rs1p(inst), c_shamt(inst), sra),
            Op::CAndi => self.update(c_rs1p(inst), c_imm(inst), and),

            Op::CMv => self.set_x(c_rd(inst), self.x(c_rs2(inst))),
            Op::CAdd => self.update(c_rd(inst), self.x(c_rs2(inst)), u32::wrapping_add),
            Op::CSub => self.update(c_rs1p(inst), self.x(c_rs2p(inst)), u32::wrapping_sub),
            Op::CXor => self.update(c_rs1p(inst), self.x(c_rs2p(inst)), xor),
            Op::COr => self.update(c_rs1p(inst), self.x(c_rs2p(inst)), or),
            Op::CAnd => self.update(c_rs1p(inst), self.x(c_rs2p(inst)), and),

            Op::CJ => next = pc.wrapping_add(c_j_offset(inst)),
            Op::CJal => {
                next = pc.wrapping_add(c_j_offset(inst));
                self.set_x(Reg::RA, after);
            }
            Op::CJr => {
                if c_rd(inst).is_zero() {
                    // Reserved.
                    result = Err(Trap::IllegalInstruction);
                } else {
                    next = self.x(c_rd(inst)) & !1;
                }
            }
            Op::CJalr => {
                // The target first: `rs1` can be `ra`.
                next = self.x(c_rd(inst)) & !1;
                self.set_x(Reg::RA, after);
            }
            Op::CBeqz => {
                if self.x(c_rs1p(inst)) == 0 {
                    next = pc.wrapping_add(c_b_offset(inst));
                }
            }
            Op::CBnez => {
                if self.x(c_rs1p(inst)) != 0 {
                    next = pc.wrapping_add(c_b_offset(inst));
                }
            }
        }

        (next, result)
    }
}

/// A loaded value that needs no extension.
fn same(value: u32) -> u32 {
    value
}

/// Sign-extends the low 8 bits of `value`.
fn sext8(value: u32) -> u32 {
    ((value << 24).cast_signed() >> 24).cast_unsigned()
}

/// Sign-extends the low 16 bits of `value`.
fn sext16(value: u32) -> u32 {
    ((value << 16).cast_signed() >> 16).cast_unsigned()
}

fn xor(a: u32, b: u32) -> u32 {
    a ^ b
}

fn or(a: u32, b: u32) -> u32 {
    a | b
}

fn and(a: u32, b: u32) -> u32 {
    a & b
}

/// Shifts take their amount from the low 5 bits of `b`: what a wrapping
/// shift of 32 bits does, with no check of the amount.
fn sll(a: u32, b: u32) -> u32 {
    a.wrapping_shl(b)
}

fn srl(a: u32, b: u32) -> u32 {
    a.wrapping_shr(b)
}

fn sra(a: u32, b: u32) -> u32 {
    a.cast_signed().wrapping_shr(b).cast_unsigned()
}

fn slt(a: u32, b: u32) -> u32 {
    u32::from(a.cast_signed() < b.cast_signed())
}

fn sltu(a: u32, b: u32) -> u32 {
    u32::from(a < b)
}

/// High half of a 64-bit product.
fn high(product: u64) -> u32 {
    (product >> 32) as u32
}

fn mulh(a: u32, b: u32) -> u32 {
    let product = i64::from(a.cast_signed()).wrapping_mul(i64::from(b.cast_signed()));
    high(product.cast_unsigned())
}

fn mulhsu(a: u32, b: u32) -> u32 {
    let product = i64::from(a.cast_signed()).wrapping_mul(i64::from(b));
    high(product.cast_unsigned())
}

fn mulhu(a: u32, b: u32) -> u32 {
    high(u64::from(a).wrapping_mul(u64::from(b)))
}

/// Signed division. The specification gives a result to the two cases
/// that have none: -1 for a division by zero, and the dividend, which is
/// then the most negative number, for the overflow of `i32::MIN / -1`.
fn div(a: u32, b: u32) -> u32 {
    let (a, b) = (a.cast_signed(), b.cast_signed());
    let quotient = match a.checked_div(b) {
        Some(quotient) => quotient,
        None if b == 0 => -1,
        None => a,
    };
    quotient.cast_unsigned()
}

/// Unsigned division: all ones for a division by zero.
fn divu(a: u32, b: u32) -> u32 {
    a.checked_div(b).unwrap_or(u32::MAX)
}

/// Signed remainder: the dividend for a division by zero, and zero for
/// the overflow of `i32::MIN / -1`.
fn rem(a: u32, b: u32) -> u32 {
    let (a, b) = (a.cast_signed(), b.cast_signed());
    let remainder = match a.checked_rem(b) {
        Some(remainder) => remainder,
        None if b == 0 => a,
        None => 0,
    };
    remainder.cast_unsigned()
}

/// Unsigned remainder: the dividend for a division by zero.
fn remu(a: u32, b: u32) -> u32 {
    a.checked_rem(b).unwrap_or(a)
}

#[cfg(test)]
mod tests;
