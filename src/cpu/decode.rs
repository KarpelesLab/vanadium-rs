// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Decoding: which instruction a word is.
//!
//! The opcode maps are those of the RISC-V unprivileged specification
//! (chapters "RV32/64G Instruction Set Listings" and "RVC Instruction Set
//! Listings"), restricted to what the machine executes. Operands are not
//! decoded here: see `fields.rs`.

/// An instruction of the machine: what [`decode`] makes of a word.
///
/// RV32I, M, and the integer part of C. An `Op` names the instruction
/// only, its operands stay in the word. The names are the mnemonics of the
/// RISC-V specification, with a `C` prefix for the 16-bit instructions.
///
/// Some words decode to an `Op` that
/// [`Cpu::execute`](super::Cpu::execute) then refuses, as upstream:
/// [`Fence`](Op::Fence), [`FenceTso`](Op::FenceTso), [`Pause`](Op::Pause),
/// [`Ebreak`](Op::Ebreak) and [`CEbreak`](Op::CEbreak) always stop the
/// guest, and so do [`CAddi4spn`](Op::CAddi4spn) and [`CLui`](Op::CLui)
/// with a zero immediate and [`CJr`](Op::CJr) with `x0`, which the
/// specification reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Op {
    /// `lui`: `rd = imm`.
    Lui,
    /// `auipc`: `rd = pc + imm`.
    Auipc,
    /// `jal`: `rd = pc + 4`, then jump to `pc + offset`.
    Jal,
    /// `jalr`: `rd = pc + 4`, then jump to `rs1 + imm` with bit 0 cleared.
    Jalr,
    /// `beq`: branch if `rs1 == rs2`.
    Beq,
    /// `bne`: branch if `rs1 != rs2`.
    Bne,
    /// `blt`: branch if `rs1 < rs2`, signed.
    Blt,
    /// `bge`: branch if `rs1 >= rs2`, signed.
    Bge,
    /// `bltu`: branch if `rs1 < rs2`, unsigned.
    Bltu,
    /// `bgeu`: branch if `rs1 >= rs2`, unsigned.
    Bgeu,
    /// `lb`: loads a byte, sign-extended.
    Lb,
    /// `lh`: loads 2 bytes, sign-extended.
    Lh,
    /// `lw`: loads 4 bytes.
    Lw,
    /// `lbu`: loads a byte, zero-extended.
    Lbu,
    /// `lhu`: loads 2 bytes, zero-extended.
    Lhu,
    /// `sb`: stores a byte.
    Sb,
    /// `sh`: stores 2 bytes.
    Sh,
    /// `sw`: stores 4 bytes.
    Sw,
    /// `addi`: `rd = rs1 + imm`.
    Addi,
    /// `slti`: `rd = rs1 < imm`, signed.
    Slti,
    /// `sltiu`: `rd = rs1 < imm`, unsigned.
    Sltiu,
    /// `xori`: `rd = rs1 ^ imm`.
    Xori,
    /// `ori`: `rd = rs1 | imm`.
    Ori,
    /// `andi`: `rd = rs1 & imm`.
    Andi,
    /// `slli`: `rd = rs1 << shamt`.
    Slli,
    /// `srli`: `rd = rs1 >> shamt`, logical.
    Srli,
    /// `srai`: `rd = rs1 >> shamt`, arithmetic.
    Srai,
    /// `add`: `rd = rs1 + rs2`.
    Add,
    /// `sub`: `rd = rs1 - rs2`.
    Sub,
    /// `sll`: `rd = rs1 << rs2`.
    Sll,
    /// `slt`: `rd = rs1 < rs2`, signed.
    Slt,
    /// `sltu`: `rd = rs1 < rs2`, unsigned.
    Sltu,
    /// `xor`: `rd = rs1 ^ rs2`.
    Xor,
    /// `srl`: `rd = rs1 >> rs2`, logical.
    Srl,
    /// `sra`: `rd = rs1 >> rs2`, arithmetic.
    Sra,
    /// `or`: `rd = rs1 | rs2`.
    Or,
    /// `and`: `rd = rs1 & rs2`.
    And,
    /// `fence`, whatever its operands. Stops the guest.
    Fence,
    /// `fence.tso`. Stops the guest.
    FenceTso,
    /// `pause`. Stops the guest.
    Pause,
    /// `ecall`: a system call, served by [`Bus::ecall`](super::Bus::ecall).
    Ecall,
    /// `ebreak`. Stops the guest.
    Ebreak,
    /// `mul`: low 32 bits of `rs1 * rs2`.
    Mul,
    /// `mulh`: high 32 bits of `rs1 * rs2`, both signed.
    Mulh,
    /// `mulhsu`: high 32 bits of `rs1 * rs2`, `rs1` signed and `rs2`
    /// unsigned.
    Mulhsu,
    /// `mulhu`: high 32 bits of `rs1 * rs2`, both unsigned.
    Mulhu,
    /// `div`: `rd = rs1 / rs2`, signed.
    Div,
    /// `divu`: `rd = rs1 / rs2`, unsigned.
    Divu,
    /// `rem`: `rd = rs1 % rs2`, signed.
    Rem,
    /// `remu`: `rd = rs1 % rs2`, unsigned.
    Remu,
    /// `c.addi4spn`: `rd' = sp + imm`.
    CAddi4spn,
    /// `c.lw`: loads 4 bytes at `rs1' + offset`.
    CLw,
    /// `c.sw`: stores 4 bytes at `rs1' + offset`.
    CSw,
    /// `c.addi`: `rd = rd + imm`. `c.nop` is this instruction.
    CAddi,
    /// `c.j`: jump to `pc + offset`.
    CJ,
    /// `c.jal`: `ra = pc + 2`, then jump to `pc + offset`.
    CJal,
    /// `c.li`: `rd = imm`.
    CLi,
    /// `c.addi16sp`: `sp = sp + imm`.
    CAddi16sp,
    /// `c.lui`: `rd = imm`.
    CLui,
    /// `c.slli`: `rd = rd << shamt`.
    CSlli,
    /// `c.srli`: `rd' = rd' >> shamt`, logical.
    CSrli,
    /// `c.srai`: `rd' = rd' >> shamt`, arithmetic.
    CSrai,
    /// `c.andi`: `rd' = rd' & imm`.
    CAndi,
    /// `c.add`: `rd = rd + rs2`.
    CAdd,
    /// `c.sub`: `rd' = rd' - rs2'`.
    CSub,
    /// `c.xor`: `rd' = rd' ^ rs2'`.
    CXor,
    /// `c.or`: `rd' = rd' | rs2'`.
    COr,
    /// `c.and`: `rd' = rd' & rs2'`.
    CAnd,
    /// `c.jr`: jump to `rs1` with bit 0 cleared.
    CJr,
    /// `c.beqz`: branch if `rs1' == 0`.
    CBeqz,
    /// `c.bnez`: branch if `rs1' != 0`.
    CBnez,
    /// `c.lwsp`: loads 4 bytes at `sp + offset`.
    CLwsp,
    /// `c.mv`: `rd = rs2`.
    CMv,
    /// `c.ebreak`. Stops the guest.
    CEbreak,
    /// `c.jalr`: `ra = pc + 2`, then jump to `rs1` with bit 0 cleared.
    CJalr,
    /// `c.swsp`: stores 4 bytes at `sp + offset`.
    CSwsp,
}

impl Op {
    /// Size of the instruction in bytes: 2 for the compressed ones, 4
    /// for the others.
    pub const fn size(self) -> u32 {
        match self {
            Self::CAddi4spn
            | Self::CLw
            | Self::CSw
            | Self::CAddi
            | Self::CJ
            | Self::CJal
            | Self::CLi
            | Self::CAddi16sp
            | Self::CLui
            | Self::CSlli
            | Self::CSrli
            | Self::CSrai
            | Self::CAndi
            | Self::CAdd
            | Self::CSub
            | Self::CXor
            | Self::COr
            | Self::CAnd
            | Self::CJr
            | Self::CBeqz
            | Self::CBnez
            | Self::CLwsp
            | Self::CMv
            | Self::CEbreak
            | Self::CJalr
            | Self::CSwsp => 2,
            _ => 4,
        }
    }
}

/// Size in bytes of the instruction whose first 16 bits are `low`: 2 or
/// 4.
///
/// Fetching is the caller's work. It reads 16 bits at the program counter,
/// and 16 more only if this function returns 4: the second half of a
/// 32-bit instruction can be in another page, and nothing has to follow a
/// 16-bit instruction. The longer encodings that the specification
/// reserves are taken for 32-bit ones, and are unknown to [`decode`].
pub const fn instruction_size(low: u16) -> u32 {
    if low & 0b11 == 0b11 { 4 } else { 2 }
}

/// Decodes the instruction `inst`, or returns `None` if it is not one of
/// the machine: an unknown instruction stops the guest.
///
/// If the two low bits of `inst` are not both set, the instruction is 16
/// bits long and the high 16 bits of `inst` are ignored.
///
/// The decoder accepts what upstream's accepts, which is not always what
/// the specification defines for RV32:
///
/// * `c.srli`, `c.srai` and `c.slli` are decoded whatever bit 12, the
///   sixth bit of the shift amount, which RV32 leaves to custom
///   extensions;
/// * `c.sub`, `c.xor`, `c.or` and `c.and` are decoded whatever bit 12,
///   which is clear in all four;
/// * `c.addi16sp` is decoded with a zero immediate, which is reserved;
/// * `c.slli` with `x0` is refused, although it is a hint.
pub const fn decode(inst: u32) -> Option<Op> {
    match inst & 0b11 {
        0b00 => decode_quadrant_0(inst),
        0b01 => Some(decode_quadrant_1(inst)),
        0b10 => decode_quadrant_2(inst),
        _ => decode_32_bit(inst),
    }
}

/// `inst[15:13]`: the major opcode of a 16-bit instruction.
const fn c_funct3(inst: u32) -> u32 {
    (inst >> 13) & 0b111
}

/// `inst[11:7]`: `rd` or `rs1` of a 16-bit instruction, where its value
/// selects the instruction.
const fn c_rd(inst: u32) -> u32 {
    (inst >> 7) & 0b1_1111
}

/// `inst[6:2]`: `rs2` of a 16-bit instruction, where its value selects the
/// instruction.
const fn c_rs2(inst: u32) -> u32 {
    (inst >> 2) & 0b1_1111
}

/// Quadrant 0. The other major opcodes are the floating-point loads and
/// stores, and a reserved one.
const fn decode_quadrant_0(inst: u32) -> Option<Op> {
    match c_funct3(inst) {
        0b000 => Some(Op::CAddi4spn),
        0b010 => Some(Op::CLw),
        0b110 => Some(Op::CSw),
        _ => None,
    }
}

/// Quadrant 1: every word is an instruction.
const fn decode_quadrant_1(inst: u32) -> Op {
    match c_funct3(inst) {
        0b000 => Op::CAddi,
        0b001 => Op::CJal,
        0b010 => Op::CLi,
        0b011 => {
            if c_rd(inst) == 2 {
                Op::CAddi16sp
            } else {
                Op::CLui
            }
        }
        0b100 => match ((inst >> 10) & 0b11, (inst >> 5) & 0b11) {
            (0b00, _) => Op::CSrli,
            (0b01, _) => Op::CSrai,
            (0b10, _) => Op::CAndi,
            (_, 0b00) => Op::CSub,
            (_, 0b01) => Op::CXor,
            (_, 0b10) => Op::COr,
            _ => Op::CAnd,
        },
        0b101 => Op::CJ,
        0b110 => Op::CBeqz,
        _ => Op::CBnez,
    }
}

/// Quadrant 2. The other major opcodes are the floating-point loads and
/// stores.
const fn decode_quadrant_2(inst: u32) -> Option<Op> {
    let rd_is_zero = c_rd(inst) == 0;
    let rs2_is_zero = c_rs2(inst) == 0;
    match c_funct3(inst) {
        0b000 if !rd_is_zero => Some(Op::CSlli),
        0b010 if !rd_is_zero => Some(Op::CLwsp),
        0b100 => Some(match ((inst >> 12) & 1, rs2_is_zero, rd_is_zero) {
            (0, true, _) => Op::CJr,
            (0, false, _) => Op::CMv,
            (_, true, true) => Op::CEbreak,
            (_, true, false) => Op::CJalr,
            (_, false, _) => Op::CAdd,
        }),
        0b110 => Some(Op::CSwsp),
        _ => None,
    }
}

/// The 32-bit instructions: `inst[6:0]` is the opcode, `inst[14:12]` is
/// `funct3` and `inst[31:25]` is `funct7`.
const fn decode_32_bit(inst: u32) -> Option<Op> {
    let funct3 = (inst >> 12) & 0b111;
    let funct7 = inst >> 25;
    let op = match (inst & 0x7f, funct3) {
        (0x37, _) => Op::Lui,
        (0x17, _) => Op::Auipc,
        (0x6f, _) => Op::Jal,
        (0x67, 0b000) => Op::Jalr,
        (0x63, 0b000) => Op::Beq,
        (0x63, 0b001) => Op::Bne,
        (0x63, 0b100) => Op::Blt,
        (0x63, 0b101) => Op::Bge,
        (0x63, 0b110) => Op::Bltu,
        (0x63, 0b111) => Op::Bgeu,
        (0x03, 0b000) => Op::Lb,
        (0x03, 0b001) => Op::Lh,
        (0x03, 0b010) => Op::Lw,
        (0x03, 0b100) => Op::Lbu,
        (0x03, 0b101) => Op::Lhu,
        (0x23, 0b000) => Op::Sb,
        (0x23, 0b001) => Op::Sh,
        (0x23, 0b010) => Op::Sw,
        (0x13, 0b000) => Op::Addi,
        (0x13, 0b010) => Op::Slti,
        (0x13, 0b011) => Op::Sltiu,
        (0x13, 0b100) => Op::Xori,
        (0x13, 0b110) => Op::Ori,
        (0x13, 0b111) => Op::Andi,
        // The shift amount is 5 bits on RV32: `funct7` is an opcode field.
        (0x13, 0b001) => match funct7 {
            0x00 => Op::Slli,
            _ => return None,
        },
        (0x13, 0b101) => match funct7 {
            0x00 => Op::Srli,
            0x20 => Op::Srai,
            _ => return None,
        },
        (0x33, _) => match (funct7, funct3) {
            (0x00, 0b000) => Op::Add,
            (0x20, 0b000) => Op::Sub,
            (0x00, 0b001) => Op::Sll,
            (0x00, 0b010) => Op::Slt,
            (0x00, 0b011) => Op::Sltu,
            (0x00, 0b100) => Op::Xor,
            (0x00, 0b101) => Op::Srl,
            (0x20, 0b101) => Op::Sra,
            (0x00, 0b110) => Op::Or,
            (0x00, 0b111) => Op::And,
            (0x01, 0b000) => Op::Mul,
            (0x01, 0b001) => Op::Mulh,
            (0x01, 0b010) => Op::Mulhsu,
            (0x01, 0b011) => Op::Mulhu,
            (0x01, 0b100) => Op::Div,
            (0x01, 0b101) => Op::Divu,
            (0x01, 0b110) => Op::Rem,
            (0x01, 0b111) => Op::Remu,
            _ => return None,
        },
        // `fence` with any predecessor, successor, mode, `rs1` and `rd`.
        // Two of these words have a name of their own.
        (0x0f, 0b000) => match inst {
            0x8330_000f => Op::FenceTso,
            0x0100_000f => Op::Pause,
            _ => Op::Fence,
        },
        // No other system instruction: no CSR, no privileged mode.
        (0x73, 0b000) => match inst {
            0x0000_0073 => Op::Ecall,
            0x0010_0073 => Op::Ebreak,
            _ => return None,
        },
        _ => return None,
    };
    Some(op)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One word for each instruction, as an assembler encodes it.
    const ENCODINGS: &[(u32, Op)] = &[
        (0xdead_c537, Op::Lui),      // lui a0, 0xdeadc
        (0x0000_1517, Op::Auipc),    // auipc a0, 1
        (0xff9f_f0ef, Op::Jal),      // jal ra, -8
        (0x0005_00e7, Op::Jalr),     // jalr ra, 0(a0)
        (0x00b5_0463, Op::Beq),      // beq a0, a1, +8
        (0xfeb5_1ae3, Op::Bne),      // bne a0, a1, -12
        (0x00b5_4463, Op::Blt),      // blt a0, a1, +8
        (0x00b5_5463, Op::Bge),      // bge a0, a1, +8
        (0x00b5_6463, Op::Bltu),     // bltu a0, a1, +8
        (0x00b5_7463, Op::Bgeu),     // bgeu a0, a1, +8
        (0x0003_0503, Op::Lb),       // lb a0, 0(t1)
        (0x0003_1503, Op::Lh),       // lh a0, 0(t1)
        (0x0003_2503, Op::Lw),       // lw a0, 0(t1)
        (0x0003_4503, Op::Lbu),      // lbu a0, 0(t1)
        (0x0003_5503, Op::Lhu),      // lhu a0, 0(t1)
        (0x00a3_01a3, Op::Sb),       // sb a0, 3(t1)
        (0x00a3_1023, Op::Sh),       // sh a0, 0(t1)
        (0x00c3_2023, Op::Sw),       // sw a2, 0(t1)
        (0x0070_0513, Op::Addi),     // addi a0, zero, 7
        (0x0075_2513, Op::Slti),     // slti a0, a0, 7
        (0x0075_3513, Op::Sltiu),    // sltiu a0, a0, 7
        (0x0075_4513, Op::Xori),     // xori a0, a0, 7
        (0x0075_6513, Op::Ori),      // ori a0, a0, 7
        (0x0075_7513, Op::Andi),     // andi a0, a0, 7
        (0x01f5_1513, Op::Slli),     // slli a0, a0, 31
        (0x01f5_5513, Op::Srli),     // srli a0, a0, 31
        (0x41f5_5513, Op::Srai),     // srai a0, a0, 31
        (0x00b5_0633, Op::Add),      // add a2, a0, a1
        (0x40b5_0633, Op::Sub),      // sub a2, a0, a1
        (0x00b5_1633, Op::Sll),      // sll a2, a0, a1
        (0x00b5_2633, Op::Slt),      // slt a2, a0, a1
        (0x00b5_3633, Op::Sltu),     // sltu a2, a0, a1
        (0x00b5_4633, Op::Xor),      // xor a2, a0, a1
        (0x00b5_5633, Op::Srl),      // srl a2, a0, a1
        (0x40b5_5633, Op::Sra),      // sra a2, a0, a1
        (0x00b5_6633, Op::Or),       // or a2, a0, a1
        (0x00b5_7633, Op::And),      // and a2, a0, a1
        (0x0ff0_000f, Op::Fence),    // fence iorw, iorw
        (0x8330_000f, Op::FenceTso), // fence.tso
        (0x0100_000f, Op::Pause),    // pause
        (0x0000_0073, Op::Ecall),    // ecall
        (0x0010_0073, Op::Ebreak),   // ebreak
        (0x02b5_0633, Op::Mul),      // mul a2, a0, a1
        (0x02b5_1633, Op::Mulh),     // mulh a2, a0, a1
        (0x02b5_2633, Op::Mulhsu),   // mulhsu a2, a0, a1
        (0x02b5_3633, Op::Mulhu),    // mulhu a2, a0, a1
        (0x02b5_4633, Op::Div),      // div a2, a0, a1
        (0x02b5_5633, Op::Divu),     // divu a2, a0, a1
        (0x02b5_6633, Op::Rem),      // rem a2, a0, a1
        (0x02b5_7633, Op::Remu),     // remu a2, a0, a1
        (0x1fe8, Op::CAddi4spn),     // c.addi4spn a0, sp, 1020
        (0x41c8, Op::CLw),           // c.lw a0, 4(a1)
        (0xc1c8, Op::CSw),           // c.sw a0, 4(a1)
        (0x1541, Op::CAddi),         // c.addi a0, -16
        (0x0001, Op::CAddi),         // c.nop
        (0xa011, Op::CJ),            // c.j +4
        (0x2011, Op::CJal),          // c.jal +4
        (0x57c1, Op::CLi),           // c.li a5, -16
        (0x617d, Op::CAddi16sp),     // c.addi16sp sp, 496
        (0x7405, Op::CLui),          // c.lui s0, 0xfffe1
        (0x0412, Op::CSlli),         // c.slli s0, 4
        (0x8031, Op::CSrli),         // c.srli s0, 12
        (0x8431, Op::CSrai),         // c.srai s0, 12
        (0x983d, Op::CAndi),         // c.andi s0, -17
        (0x92aa, Op::CAdd),          // c.add t0, a0
        (0x8c89, Op::CSub),          // c.sub s1, a0
        (0x8ca9, Op::CXor),          // c.xor s1, a0
        (0x8cc9, Op::COr),           // c.or s1, a0
        (0x8ce9, Op::CAnd),          // c.and s1, a0
        (0x8282, Op::CJr),           // c.jr t0
        (0xc111, Op::CBeqz),         // c.beqz a0, +4
        (0xfd6d, Op::CBnez),         // c.bnez a0, -6
        (0x4532, Op::CLwsp),         // c.lwsp a0, 12(sp)
        (0x82aa, Op::CMv),           // c.mv t0, a0
        (0x9002, Op::CEbreak),       // c.ebreak
        (0x9282, Op::CJalr),         // c.jalr t0
        (0xc62a, Op::CSwsp),         // c.swsp a0, 12(sp)
    ];

    #[test]
    fn every_instruction_decodes() {
        for &(inst, op) in ENCODINGS {
            assert_eq!(decode(inst), Some(op), "{inst:#010x}");
        }
    }

    #[test]
    fn the_table_names_every_instruction() {
        let mut ops: std::vec::Vec<u8> = ENCODINGS.iter().map(|&(_, op)| op as u8).collect();
        ops.sort_unstable();
        ops.dedup();
        // The discriminants are 0 to 75, in the order of the declaration.
        assert_eq!(ops.len(), 76);
        assert_eq!(ops.last(), Some(&(Op::CSwsp as u8)));
    }

    #[test]
    fn length_follows_the_two_low_bits() {
        for &(inst, op) in ENCODINGS {
            assert_eq!(op.size(), instruction_size(inst as u16), "{inst:#010x}");
        }
        for low in 0..=u16::MAX {
            let len = if low & 3 == 3 { 4 } else { 2 };
            assert_eq!(instruction_size(low), len);
            if let Some(op) = decode(u32::from(low)) {
                assert_eq!(op.size(), len, "{low:#06x}");
            }
        }
    }

    #[test]
    fn a_16_bit_instruction_ignores_the_high_half() {
        for low in 0..=u16::MAX {
            if instruction_size(low) == 2 {
                let low = u32::from(low);
                let op = decode(low);
                assert_eq!(decode(low | 0xffff_0000), op);
                assert_eq!(decode(low | 0x5a5a_0000), op);
            }
        }
    }

    #[test]
    fn unknown_words_are_refused() {
        let unknown = [
            0x0000_0000u32, // defined as illegal... and c.addi4spn with 0
            0xffff_ffff,
            0x0000_2000, // c.fld
            0x0000_6000, // c.flw
            0x0000_8000, // reserved
            0x0000_a000, // c.fsd
            0x0000_e000, // c.fsw
            0x0000_2002, // c.fldsp
            0x0000_6002, // c.flwsp
            0x0000_a002, // c.fsdsp
            0x0000_e002, // c.fswsp
            0x0000_0002, // c.slli x0, 0
            0x0000_007e, // c.slli x0, 31
            0x0000_4002, // c.lwsp x0, 0(sp)
            0x0000_1067, // jalr with funct3 = 1
            0x0000_2063, // branch with funct3 = 2
            0x0000_3063, // branch with funct3 = 3
            0x0000_3003, // ld
            0x0000_6003, // lwu
            0x0000_3023, // sd
            0x0200_1013, // slli with shamt[5]
            0x0200_5013, // srli with shamt[5]
            0x4200_5013, // srai with shamt[5]
            0x4000_1013, // slli with the funct7 of srai
            0x4000_1033, // sll with the funct7 of sub
            0x0400_0033, // add with funct7 = 2
            0x0000_100f, // fence.i
            0x0020_0073, // uret
            0x3020_0073, // mret
            0x1050_0073, // wfi
            0xc000_1073, // csrrw x0, cycle, x0 (unimp)
            0x0000_00f3, // ecall with rd = 1
            0x0000_8073, // ecall with rs1 = 1
            0x0000_002f, // lr.w / amo
            0x0000_0007, // flw
            0x0000_0053, // fadd.s
            0x0000_001b, // addiw
            0x0000_003b, // addw
            0x0000_007f, // longer than 32 bits
        ];
        for inst in unknown {
            // The first one decodes to an instruction that execution
            // refuses: see `Op`.
            if inst == 0 {
                assert_eq!(decode(inst), Some(Op::CAddi4spn));
            } else {
                assert_eq!(decode(inst), None, "{inst:#010x}");
            }
        }
    }

    /// What the decoder accepts beyond the specification, and what it
    /// refuses within it: see `decode`.
    #[test]
    fn encodings_decoded_as_upstream() {
        // c.srli, c.srai, c.slli with shamt[5] set
        assert_eq!(decode(0x9031), Some(Op::CSrli));
        assert_eq!(decode(0x9431), Some(Op::CSrai));
        assert_eq!(decode(0x1412), Some(Op::CSlli));
        // c.sub, c.xor, c.or, c.and with bit 12 set
        assert_eq!(decode(0x9c89), Some(Op::CSub));
        assert_eq!(decode(0x9ca9), Some(Op::CXor));
        assert_eq!(decode(0x9cc9), Some(Op::COr));
        assert_eq!(decode(0x9ce9), Some(Op::CAnd));
        // c.addi16sp sp, 0
        assert_eq!(decode(0x6101), Some(Op::CAddi16sp));
        // The reserved operands that execution refuses
        assert_eq!(decode(0x0000), Some(Op::CAddi4spn));
        assert_eq!(decode(0x6401), Some(Op::CLui));
        assert_eq!(decode(0x8002), Some(Op::CJr));
        // Hints that are instructions like the others
        assert_eq!(decode(0x0005), Some(Op::CAddi)); // c.nop with an immediate
        assert_eq!(decode(0x4005), Some(Op::CLi)); // c.li x0, 1
        assert_eq!(decode(0x6005), Some(Op::CLui)); // c.lui x0, 1
        assert_eq!(decode(0x802a), Some(Op::CMv)); // c.mv x0, a0
        assert_eq!(decode(0x902a), Some(Op::CAdd)); // c.add x0, a0
        // ... and the one that is not
        assert_eq!(decode(0x0006), None); // c.slli x0, 1
    }
}
