// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Operand fields of an instruction: registers and immediates.
//!
//! One function per field and per immediate format, written from the
//! encoding tables of the RISC-V unprivileged specification: chapter
//! "RV32I Base Integer Instruction Set" for the 32-bit formats, chapter
//! "C Standard Extension for Compressed Instructions" for the 16-bit ones.
//! In the comments, `inst[h:l]` is a bit range of the instruction and
//! `imm[h:l]` the bits of the immediate that it holds.
//!
//! A signed immediate is returned sign-extended in a `u32`: adding it with
//! `wrapping_add` is the two's complement addition of the specification.
//! The functions for 16-bit instructions read the low 16 bits only.

/// A register number.
///
/// Only built from a 5-bit or a 3-bit field, so it is always below 32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reg(u8);

impl Reg {
    /// `x1`, the link register of `c.jal` and `c.jalr`.
    pub(super) const RA: Self = Self(1);

    /// `x2`, the stack pointer of the stack-relative compressed
    /// instructions.
    pub(super) const SP: Self = Self(2);

    /// The register that the low 5 bits of `field` name.
    const fn full(field: u32) -> Self {
        Self((field & 0x1f) as u8)
    }

    /// The register that the low 3 bits of `field` name in a compressed
    /// instruction: `x8` to `x15`.
    const fn short(field: u32) -> Self {
        Self((8 | (field & 0x7)) as u8)
    }

    /// Whether this is `x0`.
    pub(super) const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Index in the register file.
    ///
    /// Masked again where it is used, so that indexing 32 registers with
    /// it cannot fail whatever the caller did.
    pub(super) const fn index(self) -> usize {
        (self.0 & 0x1f) as usize
    }
}

/// All ones if `inst[31]` is set, zero otherwise: the sign of every signed
/// immediate of a 32-bit instruction.
const fn sign31(inst: u32) -> u32 {
    (inst.cast_signed() >> 31).cast_unsigned()
}

/// All ones if `inst[12]` is set, zero otherwise: the sign of every signed
/// immediate of a 16-bit instruction.
const fn sign12(inst: u32) -> u32 {
    0u32.wrapping_sub((inst >> 12) & 1)
}

/// `rd = inst[11:7]`.
pub(super) const fn rd(inst: u32) -> Reg {
    Reg::full(inst >> 7)
}

/// `rs1 = inst[19:15]`.
pub(super) const fn rs1(inst: u32) -> Reg {
    Reg::full(inst >> 15)
}

/// `rs2 = inst[24:20]`.
pub(super) const fn rs2(inst: u32) -> Reg {
    Reg::full(inst >> 20)
}

/// I-type: `imm[11:0] = inst[31:20]`, signed.
///
/// Its low 5 bits are the shift amount of `slli`, `srli` and `srai`.
pub(super) const fn imm_i(inst: u32) -> u32 {
    (inst.cast_signed() >> 20).cast_unsigned()
}

/// S-type: `imm[11:5] = inst[31:25]`, `imm[4:0] = inst[11:7]`, signed.
pub(super) const fn imm_s(inst: u32) -> u32 {
    (sign31(inst) << 11) | ((inst >> 20) & 0x7e0) | ((inst >> 7) & 0x1f)
}

/// B-type: `imm[12|10:5] = inst[31|30:25]`, `imm[4:1|11] = inst[11:8|7]`,
/// signed, a multiple of 2.
pub(super) const fn imm_b(inst: u32) -> u32 {
    (sign31(inst) << 12) | ((inst << 4) & 0x800) | ((inst >> 20) & 0x7e0) | ((inst >> 7) & 0x1e)
}

/// U-type: `imm[31:12] = inst[31:12]`, the low 12 bits are zero.
pub(super) const fn imm_u(inst: u32) -> u32 {
    inst & 0xffff_f000
}

/// J-type: `imm[20|10:1|11|19:12] = inst[31|30:21|20|19:12]`, signed, a
/// multiple of 2.
pub(super) const fn imm_j(inst: u32) -> u32 {
    (sign31(inst) << 20) | (inst & 0xf_f000) | ((inst >> 9) & 0x800) | ((inst >> 20) & 0x7fe)
}

/// `rd` or `rs1` of the CR and CI formats: `inst[11:7]`.
pub(super) const fn c_rd(inst: u32) -> Reg {
    Reg::full(inst >> 7)
}

/// `rs2` of the CR and CSS formats: `inst[6:2]`.
pub(super) const fn c_rs2(inst: u32) -> Reg {
    Reg::full(inst >> 2)
}

/// `rs1'` of the CL, CS, CA and CB formats, also the destination in CA
/// and CB: `inst[9:7]`, one of `x8` to `x15`.
pub(super) const fn c_rs1p(inst: u32) -> Reg {
    Reg::short(inst >> 7)
}

/// `rs2'` of the CS and CA formats, `rd'` of the CIW and CL formats:
/// `inst[4:2]`, one of `x8` to `x15`.
pub(super) const fn c_rs2p(inst: u32) -> Reg {
    Reg::short(inst >> 2)
}

/// CI-type, `c.addi`, `c.li` and `c.andi`: `imm[5] = inst[12]`,
/// `imm[4:0] = inst[6:2]`, signed.
pub(super) const fn c_imm(inst: u32) -> u32 {
    (sign12(inst) << 5) | ((inst >> 2) & 0x1f)
}

/// Shift amount of `c.slli`, `c.srli` and `c.srai`:
/// `shamt[4:0] = inst[6:2]`.
///
/// `inst[12]` would be `shamt[5]`, which RV32 has no use for: it is not
/// part of the amount.
pub(super) const fn c_shamt(inst: u32) -> u32 {
    (inst >> 2) & 0x1f
}

/// `c.lui`: `imm[17] = inst[12]`, `imm[16:12] = inst[6:2]`, signed, the
/// low 12 bits are zero.
pub(super) const fn c_lui_imm(inst: u32) -> u32 {
    (sign12(inst) << 17) | ((inst << 10) & 0x1_f000)
}

/// `c.addi16sp`: `imm[9] = inst[12]`, `imm[4|6|8:7|5] = inst[6|5|4:3|2]`,
/// signed, a multiple of 16.
pub(super) const fn c_addi16sp_imm(inst: u32) -> u32 {
    (sign12(inst) << 9)
        | ((inst >> 2) & 0x10)
        | ((inst << 1) & 0x40)
        | ((inst << 4) & 0x180)
        | ((inst << 3) & 0x20)
}

/// CIW-type, `c.addi4spn`: `imm[5:4|9:6|2|3] = inst[12:11|10:7|6|5]`,
/// unsigned, a multiple of 4.
pub(super) const fn c_addi4spn_imm(inst: u32) -> u32 {
    ((inst >> 7) & 0x30) | ((inst >> 1) & 0x3c0) | ((inst >> 4) & 0x4) | ((inst >> 2) & 0x8)
}

/// CL-type and CS-type, `c.lw` and `c.sw`:
/// `offset[5:3] = inst[12:10]`, `offset[2|6] = inst[6|5]`, unsigned, a
/// multiple of 4.
pub(super) const fn c_lw_offset(inst: u32) -> u32 {
    ((inst >> 7) & 0x38) | ((inst >> 4) & 0x4) | ((inst << 1) & 0x40)
}

/// `c.lwsp`: `offset[5] = inst[12]`, `offset[4:2|7:6] = inst[6:4|3:2]`,
/// unsigned, a multiple of 4.
pub(super) const fn c_lwsp_offset(inst: u32) -> u32 {
    ((inst >> 7) & 0x20) | ((inst >> 2) & 0x1c) | ((inst << 4) & 0xc0)
}

/// CSS-type, `c.swsp`: `offset[5:2|7:6] = inst[12:9|8:7]`, unsigned, a
/// multiple of 4.
pub(super) const fn c_swsp_offset(inst: u32) -> u32 {
    ((inst >> 7) & 0x3c) | ((inst >> 1) & 0xc0)
}

/// CJ-type, `c.j` and `c.jal`:
/// `offset[11|4|9:8|10|6|7|3:1|5] = inst[12|11|10:9|8|7|6|5:3|2]`, signed,
/// a multiple of 2.
pub(super) const fn c_j_offset(inst: u32) -> u32 {
    (sign12(inst) << 11)
        | ((inst >> 7) & 0x10)
        | ((inst >> 1) & 0x300)
        | ((inst << 2) & 0x400)
        | ((inst >> 1) & 0x40)
        | ((inst << 1) & 0x80)
        | ((inst >> 2) & 0xe)
        | ((inst << 3) & 0x20)
}

/// CB-type, `c.beqz` and `c.bnez`:
/// `offset[8|4:3] = inst[12|11:10]`, `offset[7:6|2:1|5] = inst[6:5|4:3|2]`,
/// signed, a multiple of 2.
pub(super) const fn c_b_offset(inst: u32) -> u32 {
    (sign12(inst) << 8)
        | ((inst >> 7) & 0x18)
        | ((inst << 1) & 0xc0)
        | ((inst >> 2) & 0x6)
        | ((inst << 3) & 0x20)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the bits of an immediate are in the instruction: for each
    /// pair, `imm[first] = inst[second]`. A second, independent reading of
    /// the encoding tables, to check the shifts and masks against.
    type Layout = &'static [(u32, u32)];

    /// The immediate that `layout` describes, sign-extended from its
    /// highest bit if `signed`.
    fn reference(inst: u32, layout: Layout, signed: bool) -> u32 {
        let mut imm = 0u32;
        let mut top = 0;
        for &(to, from) in layout {
            imm |= ((inst >> from) & 1) << to;
            top = top.max(to);
        }
        if signed && (imm >> top) & 1 == 1 {
            imm |= u32::MAX << top;
        }
        imm
    }

    /// Checks `f` against `layout` on every word with one or two bits set,
    /// on their complements, and on a pseudo-random sample.
    fn check(name: &str, f: fn(u32) -> u32, layout: Layout, signed: bool) {
        let mut words = std::vec![0, u32::MAX];
        for i in 0..32 {
            for j in 0..32 {
                let word = (1u32 << i) | (1u32 << j);
                words.push(word);
                words.push(!word);
            }
        }
        let mut state = 0x9e37_79b9u32;
        for _ in 0..10_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            words.push(state);
        }
        for word in words {
            assert_eq!(
                f(word),
                reference(word, layout, signed),
                "{name} of {word:#010x}"
            );
        }
    }

    #[test]
    fn immediates_of_32_bit_formats() {
        let i: Layout = &[
            (11, 31),
            (10, 30),
            (9, 29),
            (8, 28),
            (7, 27),
            (6, 26),
            (5, 25),
            (4, 24),
            (3, 23),
            (2, 22),
            (1, 21),
            (0, 20),
        ];
        check("imm_i", imm_i, i, true);
        let s: Layout = &[
            (11, 31),
            (10, 30),
            (9, 29),
            (8, 28),
            (7, 27),
            (6, 26),
            (5, 25),
            (4, 11),
            (3, 10),
            (2, 9),
            (1, 8),
            (0, 7),
        ];
        check("imm_s", imm_s, s, true);
        let b: Layout = &[
            (12, 31),
            (10, 30),
            (9, 29),
            (8, 28),
            (7, 27),
            (6, 26),
            (5, 25),
            (4, 11),
            (3, 10),
            (2, 9),
            (1, 8),
            (11, 7),
        ];
        check("imm_b", imm_b, b, true);
        let j: Layout = &[
            (20, 31),
            (10, 30),
            (9, 29),
            (8, 28),
            (7, 27),
            (6, 26),
            (5, 25),
            (4, 24),
            (3, 23),
            (2, 22),
            (1, 21),
            (11, 20),
            (19, 19),
            (18, 18),
            (17, 17),
            (16, 16),
            (15, 15),
            (14, 14),
            (13, 13),
            (12, 12),
        ];
        check("imm_j", imm_j, j, true);
        let u: Layout = &[
            (31, 31),
            (30, 30),
            (29, 29),
            (28, 28),
            (27, 27),
            (26, 26),
            (25, 25),
            (24, 24),
            (23, 23),
            (22, 22),
            (21, 21),
            (20, 20),
            (19, 19),
            (18, 18),
            (17, 17),
            (16, 16),
            (15, 15),
            (14, 14),
            (13, 13),
            (12, 12),
        ];
        check("imm_u", imm_u, u, false);
    }

    #[test]
    fn immediates_of_16_bit_formats() {
        let ci: Layout = &[(5, 12), (4, 6), (3, 5), (2, 4), (1, 3), (0, 2)];
        check("c_imm", c_imm, ci, true);
        check("c_shamt", c_shamt, &ci[1..], false);
        let lui: Layout = &[(17, 12), (16, 6), (15, 5), (14, 4), (13, 3), (12, 2)];
        check("c_lui_imm", c_lui_imm, lui, true);
        let addi16sp: Layout = &[(9, 12), (4, 6), (6, 5), (8, 4), (7, 3), (5, 2)];
        check("c_addi16sp_imm", c_addi16sp_imm, addi16sp, true);
        let addi4spn: Layout = &[
            (5, 12),
            (4, 11),
            (9, 10),
            (8, 9),
            (7, 8),
            (6, 7),
            (2, 6),
            (3, 5),
        ];
        check("c_addi4spn_imm", c_addi4spn_imm, addi4spn, false);
        let lw: Layout = &[(5, 12), (4, 11), (3, 10), (2, 6), (6, 5)];
        check("c_lw_offset", c_lw_offset, lw, false);
        let lwsp: Layout = &[(5, 12), (4, 6), (3, 5), (2, 4), (7, 3), (6, 2)];
        check("c_lwsp_offset", c_lwsp_offset, lwsp, false);
        let swsp: Layout = &[(5, 12), (4, 11), (3, 10), (2, 9), (7, 8), (6, 7)];
        check("c_swsp_offset", c_swsp_offset, swsp, false);
        let j: Layout = &[
            (11, 12),
            (4, 11),
            (9, 10),
            (8, 9),
            (10, 8),
            (6, 7),
            (7, 6),
            (3, 5),
            (2, 4),
            (1, 3),
            (5, 2),
        ];
        check("c_j_offset", c_j_offset, j, true);
        let b: Layout = &[
            (8, 12),
            (4, 11),
            (3, 10),
            (7, 6),
            (6, 5),
            (2, 4),
            (1, 3),
            (5, 2),
        ];
        check("c_b_offset", c_b_offset, b, true);
    }

    #[test]
    fn registers() {
        // add x31, x1, x2: funct7 | rs2 | rs1 | funct3 | rd | opcode
        let inst = (2 << 20) | (1 << 15) | (31 << 7) | 0x33;
        assert_eq!((rd(inst), rs1(inst), rs2(inst)), (Reg(31), Reg(1), Reg(2)));
        // Every bit outside a field is ignored, every bit inside counts.
        for n in 0..32u32 {
            assert_eq!(rd(!0x0000_0f80 | (n << 7)).index(), n as usize);
            assert_eq!(rs1(!0x000f_8000 | (n << 15)).index(), n as usize);
            assert_eq!(rs2(!0x01f0_0000 | (n << 20)).index(), n as usize);
            assert_eq!(c_rd(!0x0f80 | (n << 7)).index(), n as usize);
            assert_eq!(c_rs2(!0x007c | (n << 2)).index(), n as usize);
        }
        for n in 0..8u32 {
            assert_eq!(c_rs1p(!0x0380 | (n << 7)).index(), 8 + n as usize);
            assert_eq!(c_rs2p(!0x001c | (n << 2)).index(), 8 + n as usize);
        }
        assert!(rd(0).is_zero());
        assert!(!rd(1 << 7).is_zero());
        assert_eq!((Reg::RA.index(), Reg::SP.index()), (1, 2));
    }

    /// Encodings produced by an assembler, with the operands it was given.
    #[test]
    fn known_encodings() {
        // addi a0, zero, 7
        assert_eq!(imm_i(0x0070_0513), 7);
        // addi a0, a0, -273
        assert_eq!(imm_i(0xeef5_0513), (-273i32) as u32);
        // lui a0, 0xdeadc
        assert_eq!(imm_u(0xdead_c537), 0xdead_c000);
        // sw a2, 0(t1) and sb a0, 3(t1)
        assert_eq!(imm_s(0x00c3_2023), 0);
        assert_eq!(imm_s(0x00a3_01a3), 3);
        // sw a0, -4(sp)
        assert_eq!(imm_s(0xfea1_2e23), (-4i32) as u32);
        // beq a0, a1, +8 and bne a0, a1, -12
        assert_eq!(imm_b(0x00b5_0463), 8);
        assert_eq!(imm_b(0xfeb5_1ae3), (-12i32) as u32);
        // jal zero, 0 and jal ra, -8
        assert_eq!(imm_j(0x0000_006f), 0);
        assert_eq!(imm_j(0xff9f_f0ef), (-8i32) as u32);
        // c.addi4spn a0, sp, 1020
        assert_eq!(c_addi4spn_imm(0x1fe8), 1020);
        // c.addi16sp sp, 496 and c.addi16sp sp, -512
        assert_eq!(c_addi16sp_imm(0x617d), 496);
        assert_eq!(c_addi16sp_imm(0x7101), (-512i32) as u32);
        // c.lw a0, 4(a1) and c.sw a0, 4(a1)
        assert_eq!(c_lw_offset(0x41c8), 4);
        assert_eq!(c_lw_offset(0xc1c8), 4);
        // c.addi a0, -16 and c.li a5, -16
        assert_eq!(c_imm(0x1541), (-16i32) as u32);
        assert_eq!(c_imm(0x57c1), (-16i32) as u32);
        // c.lui s0, 0xfffe1
        assert_eq!(c_lui_imm(0x7405), 0xfffe_1000);
        // c.srai s0, 12 and c.slli s0, 4
        assert_eq!(c_shamt(0x8431), 12);
        assert_eq!(c_shamt(0x0412), 4);
        // c.lwsp a0, 12(sp) and c.swsp a0, 12(sp)
        assert_eq!(c_lwsp_offset(0x4532), 12);
        assert_eq!(c_swsp_offset(0xc62a), 12);
        // c.j +4 and c.j -2
        assert_eq!(c_j_offset(0xa011), 4);
        assert_eq!(c_j_offset(0xbffd), (-2i32) as u32);
        // c.beqz a0, +4 and c.bnez a0, -6
        assert_eq!(c_b_offset(0xc111), 4);
        assert_eq!(c_b_offset(0xfd6d), (-6i32) as u32);
    }
}
