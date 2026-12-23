// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/thumb.rs: unchanged
//! ARMv6-M (Cortex-M0) Thumb interpreter with fault hooks.
//!
//! The whole instruction set of the architecture (ARM DDI 0419): the
//! 16-bit Thumb instructions and the six 32-bit ones (`bl`, `msr`, `mrs`,
//! `dsb`, `dmb`, `isb`). The device around the core is the one of `cpu.rs`.
//!
//! What the model does where the architecture leaves a choice:
//!
//! * No exception is ever taken. Whatever would raise a HardFault on the
//!   core (undefined instruction, bus error, unaligned access, a branch
//!   that clears the Thumb bit, `bkpt` without a debugger) ends the run
//!   as a crash; `svc` is the normal end of the run, like `ecall` on RV32.
//! * UNPREDICTABLE encodings (a non-zero should-be-zero field in `bx`,
//!   `blx`, `cps`, `msr`, `mrs` or a barrier; an empty register list;
//!   `mrs`/`msr` with `sp` or `pc`) are treated as undefined. QEMU does
//!   the same for all of them but `cps` and `mrs`/`msr` with `sp` or
//!   `pc`. `cmp` with two low registers in the high-register encoding,
//!   `add pc, pc` and `bx pc` execute as their pseudocode reads. An `stm`
//!   whose base register is in the list stores the original value of the
//!   base.
//! * The reserved hints (`hint #5` and above) execute as `nop`; `wfi` and
//!   `wfe` wait for an interrupt that never comes (the run times out).
//! * `msr`/`mrs` on a special register that ARMv6-M does not have reads as
//!   zero and ignores writes. `CONTROL.nPRIV` does not exist (Cortex-M0).

use crate::abi::INPUT_LEN;
use crate::cpu::{Arch, Crash, Fault, Flash, Machine, Stop};

/// Index of `sp` in [`Machine::x`].
pub const SP: usize = 13;
/// Index of `lr`.
pub const LR: usize = 14;
/// Index of the APSR: N, Z, C, V in bits 31..28, the other bits are zero.
pub const APSR: usize = 16;
/// Index of the stack pointer that is not in use (PSP, or MSP while
/// `CONTROL.SPSEL` is set).
pub const SP_OTHER: usize = 17;
/// Index of PRIMASK (bit 0).
pub const PRIMASK: usize = 18;
/// Index of CONTROL (bit 1, SPSEL, is the only one implemented).
pub const CONTROL: usize = 19;

pub const FLAG_N: u32 = 1 << 31;
pub const FLAG_Z: u32 = 1 << 30;
pub const FLAG_C: u32 = 1 << 29;
pub const FLAG_V: u32 = 1 << 28;

/// Decoded operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum TOp {
    // shift by immediate, add/subtract, move/compare immediate
    LslI, LsrI, AsrI, AddR, SubR, AddI3, SubI3, MovI, CmpI, AddI8, SubI8,
    // data processing on low registers
    And, Eor, Lsl, Lsr, Asr, Adc, Sbc, Ror, Tst, Rsb, Cmp, Cmn, Orr, Mul, Bic, Mvn,
    // high registers, interworking branches
    AddHi, CmpHi, MovHi, Bx, Blx,
    // loads and stores
    LdrLit,
    StrR, StrhR, StrbR, LdrsbR, LdrR, LdrhR, LdrbR, LdrshR,
    StrI, LdrI, StrbI, LdrbI, StrhI, LdrhI, StrSp, LdrSp,
    // address generation, stack pointer
    Adr, AddRdSp, AddSp, SubSp,
    // miscellaneous
    Sxth, Sxtb, Uxth, Uxtb, Push, Pop, Cps, Rev, Rev16, Revsh, Bkpt,
    Nop, Yield, Wfe, Wfi, Sev, Hint,
    Stm, Ldm,
    // branches, supervisor call
    BCond, Udf, Svc, B, Bl,
    // 32-bit system instructions
    Msr, Mrs, Dsb, Dmb, Isb,
    Undefined,
}

/// A decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TInsn {
    pub op: TOp,
    /// Destination (or transferred) register; the condition of `BCond`.
    pub rd: u8,
    /// First operand or base register.
    pub rn: u8,
    /// Second operand or index register.
    pub rm: u8,
    /// Immediate; branch offset from the address of the instruction;
    /// register list (bit `n` for `rn`, 14 for `lr`, 15 for `pc`).
    pub imm: u32,
    /// Encoded length in bytes: 2 or 4.
    pub len: u8,
}

impl TInsn {
    const fn new(op: TOp, rd: u32, rn: u32, rm: u32, imm: u32) -> Self {
        Self {
            op,
            rd: rd as u8,
            rn: rn as u8,
            rm: rm as u8,
            imm,
            len: 2,
        }
    }

    const fn undefined(len: u8) -> Self {
        Self {
            op: TOp::Undefined,
            rd: 0,
            rn: 0,
            rm: 0,
            imm: 0,
            len,
        }
    }
}

/// Sign-extend the low `bits` bits of `value`.
const fn sext(value: u32, bits: u32) -> u32 {
    (((value << (32 - bits)) as i32) >> (32 - bits)) as u32
}

/// Length in bytes of the instruction whose first halfword is `low`.
#[inline(always)]
pub const fn insn_len(low: u32) -> u8 {
    if (low & 0xFFFF) >> 11 >= 0x1D { 4 } else { 2 }
}

/// Decode one instruction: the first halfword in the low 16 bits and, for
/// a 32-bit instruction, the second one in the high 16 bits.
pub fn decode(w: u32) -> TInsn {
    use TOp::*;
    let h = w & 0xFFFF;
    if insn_len(h) == 4 {
        return decode32(h, w >> 16);
    }
    let r0 = h & 7;
    let r3 = (h >> 3) & 7;
    let r6 = (h >> 6) & 7;
    let r8 = (h >> 8) & 7;
    let imm5 = (h >> 6) & 31;
    let imm8 = h & 0xFF;
    let bad = TInsn::undefined(2);
    match h >> 12 {
        0 | 1 => match (h >> 11) & 3 {
            0 => TInsn::new(LslI, r0, 0, r3, imm5),
            1 => TInsn::new(LsrI, r0, 0, r3, imm5),
            2 => TInsn::new(AsrI, r0, 0, r3, imm5),
            _ => match (h >> 9) & 3 {
                0 => TInsn::new(AddR, r0, r3, r6, 0),
                1 => TInsn::new(SubR, r0, r3, r6, 0),
                2 => TInsn::new(AddI3, r0, r3, 0, r6),
                _ => TInsn::new(SubI3, r0, r3, 0, r6),
            },
        },
        2 | 3 => {
            let op = [MovI, CmpI, AddI8, SubI8][((h >> 11) & 3) as usize];
            TInsn::new(op, r8, r8, 0, imm8)
        }
        4 if h & 0x0C00 == 0 => {
            const DP: [TOp; 16] = [
                And, Eor, Lsl, Lsr, Asr, Adc, Sbc, Ror, Tst, Rsb, Cmp, Cmn, Orr, Mul, Bic, Mvn,
            ];
            TInsn::new(DP[((h >> 6) & 15) as usize], r0, r0, r3, 0)
        }
        4 if h & 0x0800 == 0 => {
            let rdn = ((h >> 4) & 8) | r0;
            let rm = (h >> 3) & 15;
            match (h >> 8) & 3 {
                0 => TInsn::new(AddHi, rdn, rdn, rm, 0),
                1 => TInsn::new(CmpHi, rdn, rdn, rm, 0),
                2 => TInsn::new(MovHi, rdn, 0, rm, 0),
                // the three low bits should be zero
                _ if h & 7 != 0 => bad,
                _ if h & 0x80 == 0 => TInsn::new(Bx, 0, 0, rm, 0),
                _ => TInsn::new(Blx, 0, 0, rm, 0),
            }
        }
        4 => TInsn::new(LdrLit, r8, 15, 0, imm8 * 4),
        5 => {
            const MEM: [TOp; 8] = [StrR, StrhR, StrbR, LdrsbR, LdrR, LdrhR, LdrbR, LdrshR];
            TInsn::new(MEM[((h >> 9) & 7) as usize], r0, r3, r6, 0)
        }
        6 if h & 0x0800 == 0 => TInsn::new(StrI, r0, r3, 0, imm5 * 4),
        6 => TInsn::new(LdrI, r0, r3, 0, imm5 * 4),
        7 if h & 0x0800 == 0 => TInsn::new(StrbI, r0, r3, 0, imm5),
        7 => TInsn::new(LdrbI, r0, r3, 0, imm5),
        8 if h & 0x0800 == 0 => TInsn::new(StrhI, r0, r3, 0, imm5 * 2),
        8 => TInsn::new(LdrhI, r0, r3, 0, imm5 * 2),
        9 if h & 0x0800 == 0 => TInsn::new(StrSp, r8, 13, 0, imm8 * 4),
        9 => TInsn::new(LdrSp, r8, 13, 0, imm8 * 4),
        10 if h & 0x0800 == 0 => TInsn::new(Adr, r8, 15, 0, imm8 * 4),
        10 => TInsn::new(AddRdSp, r8, 13, 0, imm8 * 4),
        11 => match (h >> 8) & 15 {
            0 if h & 0x80 == 0 => TInsn::new(AddSp, 13, 13, 0, (h & 0x7F) * 4),
            0 => TInsn::new(SubSp, 13, 13, 0, (h & 0x7F) * 4),
            2 => TInsn::new([Sxth, Sxtb, Uxth, Uxtb][r6 as usize & 3], r0, 0, r3, 0),
            4 | 5 if h & 0x1FF != 0 => TInsn::new(Push, 0, 13, 0, imm8 | ((h & 0x100) << 6)),
            6 if h == 0xB662 => TInsn::new(Cps, 0, 0, 0, 0),
            6 if h == 0xB672 => TInsn::new(Cps, 0, 0, 0, 1),
            10 => match r6 & 3 {
                0 => TInsn::new(Rev, r0, 0, r3, 0),
                1 => TInsn::new(Rev16, r0, 0, r3, 0),
                3 => TInsn::new(Revsh, r0, 0, r3, 0),
                _ => bad,
            },
            12 | 13 if h & 0x1FF != 0 => TInsn::new(Pop, 0, 13, 0, imm8 | ((h & 0x100) << 7)),
            14 => TInsn::new(Bkpt, 0, 0, 0, imm8),
            // a non-zero low nibble is `it`, which ARMv6-M does not have
            15 if h & 0xF == 0 => {
                let hint = (h >> 4) & 15;
                let op = [Nop, Yield, Wfe, Wfi, Sev]
                    .get(hint as usize)
                    .copied()
                    .unwrap_or(Hint);
                TInsn::new(op, 0, 0, 0, hint)
            }
            // cbz / cbnz, setend and the rest do not exist on ARMv6-M
            _ => bad,
        },
        12 if imm8 == 0 => bad,
        12 if h & 0x0800 == 0 => TInsn::new(Stm, 0, r8, 0, imm8),
        12 => TInsn::new(Ldm, 0, r8, 0, imm8),
        13 => match (h >> 8) & 15 {
            14 => TInsn::new(Udf, 0, 0, 0, imm8),
            15 => TInsn::new(Svc, 0, 0, 0, imm8),
            cond => TInsn::new(BCond, cond, 0, 0, (sext(imm8, 8) << 1).wrapping_add(4)),
        },
        _ => TInsn::new(B, 0, 0, 0, (sext(h & 0x7FF, 11) << 1).wrapping_add(4)),
    }
}

/// The 32-bit instructions of ARMv6-M.
fn decode32(h1: u32, h2: u32) -> TInsn {
    use TOp::*;
    let insn = |op, rd, rn, imm| TInsn {
        len: 4,
        ..TInsn::new(op, rd, rn, 0, imm)
    };
    let bad = TInsn::undefined(4);
    if h1 & 0xF800 == 0xF000 && h2 & 0xD000 == 0xD000 {
        let s = (h1 >> 10) & 1;
        let i1 = !((h2 >> 13) ^ s) & 1;
        let i2 = !((h2 >> 11) ^ s) & 1;
        let offset =
            (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1);
        return insn(Bl, 0, 0, sext(offset, 25).wrapping_add(4));
    }
    let special = |reg: u32| reg == 13 || reg == 15;
    if h1 & 0xFFF0 == 0xF380 && h2 & 0xFF00 == 0x8800 {
        let rn = h1 & 15;
        return if special(rn) {
            bad
        } else {
            insn(Msr, 0, rn, h2 & 0xFF)
        };
    }
    if h1 == 0xF3EF && h2 & 0xF000 == 0x8000 {
        let rd = (h2 >> 8) & 15;
        return if special(rd) {
            bad
        } else {
            insn(Mrs, rd, 0, h2 & 0xFF)
        };
    }
    if h1 == 0xF3BF && h2 & 0xFF00 == 0x8F00 {
        return match (h2 >> 4) & 15 {
            4 => insn(Dsb, 0, 0, h2 & 15),
            5 => insn(Dmb, 0, 0, h2 & 15),
            6 => insn(Isb, 0, 0, h2 & 15),
            _ => bad,
        };
    }
    // everything else, including the permanently undefined `udf.w`
    bad
}

const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];

/// Name of core register `index`; 16 is the APSR (flags).
pub fn reg_name(index: u8) -> &'static str {
    match index {
        0..=15 => REG_NAMES[index as usize],
        16 => "apsr",
        _ => "?",
    }
}

/// Register bit-flips (model d) at one step: every bit of `r0`..`r12` and
/// `lr`, the thirty bits of `sp` that exist, the four flags.
pub const REG_FAULTS: u64 = 13 * 32 + 30 + 32 + 4;

/// The `index`-th register bit-flip, `index < REG_FAULTS`.
pub fn reg_fault(index: u64) -> Fault {
    let index = index as u32;
    let (reg, bit) = match index {
        0..416 => (index / 32, index % 32),
        416..446 => (13, index - 416 + 2),
        446..478 => (14, index - 446),
        _ => (16, 28 + (index - 478) % 4),
    };
    Fault::FlipReg {
        reg: reg as u8,
        bit: bit as u8,
    }
}

const COND_NAMES: [&str; 14] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

fn reg_list(mask: u32) -> String {
    let names: Vec<&str> = (0..16)
        .filter(|bit| mask & (1 << bit) != 0)
        .map(|bit| REG_NAMES[bit])
        .collect();
    format!("{{{}}}", names.join(", "))
}

/// Name of the special register `sysm` of `msr` / `mrs`.
fn sysm_name(sysm: u32) -> String {
    let name = match sysm {
        0 => "apsr",
        1 => "iapsr",
        2 => "eapsr",
        3 => "xpsr",
        5 => "ipsr",
        6 => "epsr",
        7 => "iepsr",
        8 => "msp",
        9 => "psp",
        16 => "primask",
        20 => "control",
        _ => return format!("sysm{sysm}"),
    };
    name.to_string()
}

/// Human-readable form of the instruction at `pc`, in the unified syntax
/// and with the operand formatting of `llvm-objdump`.
pub fn disasm(raw: u32, pc: u32) -> String {
    use TOp::*;
    let i = decode(raw);
    let (rd, rn, rm) = (reg_name(i.rd), reg_name(i.rn), reg_name(i.rm));
    let imm = i.imm;
    let target = pc.wrapping_add(imm);
    let name = format!("{:?}", i.op).to_lowercase();
    let mem = |base: &str, offset: u32| {
        if offset == 0 && base != "pc" {
            format!("[{base}]")
        } else {
            format!("[{base}, #{offset:#x}]")
        }
    };
    // shift by immediate: 0 encodes 32 for lsr and asr
    let shift = if imm == 0 { 32 } else { imm };
    match i.op {
        LslI if imm == 0 => format!("movs {rd}, {rm}"),
        LslI => format!("lsls {rd}, {rm}, #{imm:#x}"),
        LsrI => format!("lsrs {rd}, {rm}, #{shift:#x}"),
        AsrI => format!("asrs {rd}, {rm}, #{shift:#x}"),
        AddR => format!("adds {rd}, {rn}, {rm}"),
        SubR => format!("subs {rd}, {rn}, {rm}"),
        AddI3 => format!("adds {rd}, {rn}, #{imm:#x}"),
        SubI3 => format!("subs {rd}, {rn}, #{imm:#x}"),
        MovI => format!("movs {rd}, #{imm:#x}"),
        CmpI => format!("cmp {rn}, #{imm:#x}"),
        AddI8 => format!("adds {rd}, #{imm:#x}"),
        SubI8 => format!("subs {rd}, #{imm:#x}"),
        And | Eor | Lsl | Lsr | Asr | Adc | Sbc | Ror | Orr | Bic | Mvn => {
            format!("{name}s {rd}, {rm}")
        }
        Tst | Cmp | Cmn => format!("{name} {rn}, {rm}"),
        Rsb => format!("rsbs {rd}, {rm}, #0"),
        Mul => format!("muls {rd}, {rm}, {rd}"),
        AddHi if i.rm == 13 => format!("add {rd}, sp, {rd}"),
        AddHi => format!("add {rd}, {rm}"),
        CmpHi => format!("cmp {rn}, {rm}"),
        MovHi => format!("mov {rd}, {rm}"),
        Bx | Blx => format!("{name} {rm}"),
        LdrLit => format!("ldr {rd}, {}", mem("pc", imm)),
        StrR | StrhR | StrbR | LdrsbR | LdrR | LdrhR | LdrbR | LdrshR => {
            format!("{} {rd}, [{rn}, {rm}]", &name[..name.len() - 1])
        }
        StrI | LdrI | StrbI | LdrbI | StrhI | LdrhI => {
            format!("{} {rd}, {}", &name[..name.len() - 1], mem(rn, imm))
        }
        StrSp | LdrSp => format!("{} {rd}, {}", &name[..3], mem("sp", imm)),
        Adr => format!("adr {rd}, #{imm}"),
        AddRdSp => format!("add {rd}, sp, #{imm:#x}"),
        AddSp => format!("add sp, #{imm:#x}"),
        SubSp => format!("sub sp, #{imm:#x}"),
        Sxth | Sxtb | Uxth | Uxtb | Rev | Rev16 | Revsh => format!("{name} {rd}, {rm}"),
        Push | Pop => format!("{name} {}", reg_list(imm)),
        Cps if imm == 0 => "cpsie i".to_string(),
        Cps => "cpsid i".to_string(),
        Bkpt | Svc | Udf | Hint => format!("{name} #{imm:#x}"),
        Nop | Yield | Wfe | Wfi | Sev => name,
        Stm => format!("stm {rn}!, {}", reg_list(imm)),
        Ldm if imm & (1 << i.rn) != 0 => format!("ldm {rn}, {}", reg_list(imm)),
        Ldm => format!("ldm {rn}!, {}", reg_list(imm)),
        BCond => format!("b{} {target:#x}", COND_NAMES[i.rd as usize]),
        B => format!("b {target:#x}"),
        Bl => format!("bl {target:#x}"),
        Msr => format!("msr {}, {rn}", sysm_name(imm)),
        Mrs => format!("mrs {rd}, {}", sysm_name(imm)),
        Dsb | Dmb | Isb if imm == 15 => format!("{name} sy"),
        Dsb | Dmb | Isb => format!("{name} #{imm:#x}"),
        Undefined => "<undefined>".to_string(),
    }
}

/// Clock cycles of one instruction on a Cortex-M0, from the "Cortex-M0
/// instruction summary" of the Cortex-M0 Technical Reference Manual (ARM
/// DDI 0432C, table 3-1), zero wait states. `taken` is whether a
/// conditional branch is taken.
///
/// * move, add, subtract, compare, logical, shift, rotate, extend,
///   reverse, `adr`, `cps`, `nop`, `yield`, `sev`: 1;
/// * `add pc, rm` and `mov pc, rm`: 3;
/// * `muls`: 1 (the fast multiplier; the small one takes 32, and the
///   cost report counts the multiplications so that it can be added);
/// * every load and store of one register: 2;
/// * `push`, `stm`, `ldm`, `pop` without `pc`: 1 + N registers;
/// * `pop` with `pc`: 4 + N, where N counts `pc` too (footnote c of the
///   table: "the number of elements in the stack-pop list including PC");
/// * `b<cond>`: 3 taken, 1 not taken; `b`, `bx`, `blx`: 3; `bl`: 4;
/// * `mrs`, `msr`, `dsb`, `dmb`, `isb`: 4; `wfe`, `wfi`: 2 (plus the wait);
/// * `svc`, `bkpt`, `udf`: 0 here. The manual gives no figure for the
///   first two ("depends on core and debug configuration") and does not
///   list the third; they end the simulated run.
///
/// Checked line by line against the table of the manual.
pub fn cycles_m0(i: &TInsn, taken: bool) -> u32 {
    use TOp::*;
    let registers = i.imm.count_ones();
    match i.op {
        AddHi | MovHi if i.rd == 15 => 3,
        LdrLit | StrR | StrhR | StrbR | LdrsbR | LdrR | LdrhR | LdrbR | LdrshR | StrI | LdrI
        | StrbI | LdrbI | StrhI | LdrhI | StrSp | LdrSp => 2,
        Pop if i.imm & (1 << 15) != 0 => 4 + registers,
        Push | Pop | Stm | Ldm => 1 + registers,
        BCond if taken => 3,
        B | Bx | Blx => 3,
        Bl => 4,
        Mrs | Msr | Dsb | Dmb | Isb => 4,
        Wfe | Wfi => 2,
        Svc | Bkpt | Udf | Undefined => 0,
        _ => 1,
    }
}

/// Barrel shifter of the register-controlled shifts: the result and the
/// carry out, for a shift amount of 0..=255.
#[inline(always)]
fn shift_reg(op: TOp, value: u32, amount: u32, carry: bool) -> (u32, bool) {
    let bit = |n: u32| (value >> n) & 1 != 0;
    match (op, amount) {
        (_, 0) => (value, carry),
        (TOp::Lsl, 1..=31) => (value << amount, bit(32 - amount)),
        (TOp::Lsl, 32) => (0, bit(0)),
        (TOp::Lsl, _) => (0, false),
        (TOp::Lsr, 1..=31) => (value >> amount, bit(amount - 1)),
        (TOp::Lsr, 32) => (0, bit(31)),
        (TOp::Lsr, _) => (0, false),
        (TOp::Asr, 1..=31) => (((value as i32) >> amount) as u32, bit(amount - 1)),
        (TOp::Asr, _) => (((value as i32) >> 31) as u32, bit(31)),
        // ror
        (_, _) => {
            let result = value.rotate_right(amount & 31);
            (result, result >> 31 != 0)
        }
    }
}

impl Machine {
    /// An ARMv6-M machine in reset state: the core has loaded `sp` and
    /// `pc` from the first two words of the vector table.
    pub fn new_thumb(sp: u32, pc: u32, ram: &[u8], input: [u8; INPUT_LEN]) -> Self {
        let mut machine = Machine::new(pc & !1, ram, input);
        machine.arch = Arch::Thumbv6m;
        machine.x[SP] = sp & !3;
        machine.x[LR] = 0xFFFF_FFFF;
        machine
    }

    /// [`Fault::FlipReg`] on the Thumb core. `sp` has no bits 0 and 1 and
    /// the APSR only has its four flags.
    pub(crate) fn flip_thumb_reg(&mut self, reg: u8, bit: u8) {
        let mask = match reg {
            0..=12 | 14 => u32::MAX,
            13 => !3,
            16 => 0xF000_0000,
            _ => 0,
        };
        self.x[(reg & 31) as usize] ^= (1 << (bit & 31)) & mask;
    }

    #[inline(always)]
    fn flag(&self, flag: u32) -> bool {
        self.x[APSR] & flag != 0
    }

    #[inline(always)]
    fn set_flag(&mut self, flag: u32, value: bool) {
        if value {
            self.x[APSR] |= flag;
        } else {
            self.x[APSR] &= !flag;
        }
    }

    /// N and Z from `result`; returns it.
    #[inline(always)]
    fn set_nz(&mut self, result: u32) -> u32 {
        let z = if result == 0 { FLAG_Z } else { 0 };
        self.x[APSR] = (self.x[APSR] & !(FLAG_N | FLAG_Z)) | (result & FLAG_N) | z;
        result
    }

    /// `AddWithCarry` of the architecture: the sum, and all four flags.
    #[inline(always)]
    fn add_with_carry(&mut self, a: u32, b: u32, carry: bool) -> u32 {
        let wide = a as u64 + b as u64 + carry as u64;
        let result = wide as u32;
        self.set_nz(result);
        self.set_flag(FLAG_C, wide >> 32 != 0);
        self.set_flag(FLAG_V, (a ^ result) & (b ^ result) & FLAG_N != 0);
        result
    }

    /// `ConditionPassed`.
    #[inline(always)]
    pub(crate) fn condition(&self, cond: u8) -> bool {
        let (n, z) = (self.flag(FLAG_N), self.flag(FLAG_Z));
        let (c, v) = (self.flag(FLAG_C), self.flag(FLAG_V));
        let base = match cond >> 1 {
            0 => z,
            1 => c,
            2 => n,
            3 => v,
            4 => c && !z,
            5 => n == v,
            6 => n == v && !z,
            _ => true,
        };
        base != (cond & 1 != 0 && cond != 15)
    }

    /// Load with the alignment check of ARMv6-M: an unaligned word or
    /// halfword access always faults.
    #[inline(always)]
    fn load_aligned(&self, flash: &Flash, addr: u32, len: u32) -> Result<u32, Stop> {
        if addr & (len - 1) != 0 {
            return Err(Stop::Crash(Crash::Load));
        }
        self.load(flash, addr, len)
    }

    #[inline(always)]
    fn store_aligned(&mut self, addr: u32, len: u32, value: u32) -> Result<(), Stop> {
        if addr & (len - 1) != 0 {
            return Err(Stop::Crash(Crash::Store));
        }
        self.store(addr, len, value)
    }

    /// Value of a special register (`mrs`). Thread mode, privileged.
    fn special_read(&self, sysm: u32) -> u32 {
        let spsel = self.x[CONTROL] & 2 != 0;
        match sysm {
            // IPSR is zero in thread mode, EPSR reads as zero
            0..=3 => self.x[APSR],
            8 if spsel => self.x[SP_OTHER],
            8 => self.x[SP],
            9 if spsel => self.x[SP],
            9 => self.x[SP_OTHER],
            16 => self.x[PRIMASK] & 1,
            20 => self.x[CONTROL] & 2,
            _ => 0,
        }
    }

    /// Write of a special register (`msr`). Thread mode, privileged.
    fn special_write(&mut self, sysm: u32, value: u32) {
        let spsel = self.x[CONTROL] & 2 != 0;
        match sysm {
            0..=3 => self.x[APSR] = value & 0xF000_0000,
            8 if spsel => self.x[SP_OTHER] = value & !3,
            8 => self.x[SP] = value & !3,
            9 if spsel => self.x[SP] = value & !3,
            9 => self.x[SP_OTHER] = value & !3,
            16 => self.x[PRIMASK] = value & 1,
            20 => {
                // SPSEL selects which of the two stack pointers is `sp`
                if (value & 2 != 0) != spsel {
                    self.x.swap(SP, SP_OTHER);
                }
                self.x[CONTROL] = value & 2;
            }
            _ => {}
        }
    }

    #[inline(always)]
    pub(crate) fn exec_thumb(&mut self, flash: &Flash, i: TInsn) -> Result<(), Stop> {
        use TOp::*;
        let pc = self.pc;
        let mut next = pc.wrapping_add(i.len as u32);
        // a read of the PC gives the address of the instruction plus 4
        let read = |m: &Machine, reg: u8| {
            if reg == 15 {
                pc.wrapping_add(4)
            } else {
                m.x[(reg & 15) as usize]
            }
        };
        let rn = read(self, i.rn);
        let rm = read(self, i.rm);
        let imm = i.imm;
        let carry = self.flag(FLAG_C);
        // an interworking branch to an address without the Thumb bit
        // faults (INVSTATE) before anything is executed there
        let interwork = |target: u32| {
            if target & 1 == 0 {
                Err(Stop::Crash(Crash::Illegal))
            } else {
                Ok(target & !1)
            }
        };
        let result: Option<u32> = match i.op {
            LslI => {
                if imm != 0 {
                    self.set_flag(FLAG_C, (rm >> (32 - imm)) & 1 != 0);
                }
                Some(self.set_nz(rm << imm))
            }
            LsrI => {
                // an immediate of 0 is a shift by 32
                let (value, out) = shift_reg(Lsr, rm, if imm == 0 { 32 } else { imm }, carry);
                self.set_flag(FLAG_C, out);
                Some(self.set_nz(value))
            }
            AsrI => {
                let (value, out) = shift_reg(Asr, rm, if imm == 0 { 32 } else { imm }, carry);
                self.set_flag(FLAG_C, out);
                Some(self.set_nz(value))
            }
            AddR => Some(self.add_with_carry(rn, rm, false)),
            SubR => Some(self.add_with_carry(rn, !rm, true)),
            AddI3 | AddI8 => Some(self.add_with_carry(rn, imm, false)),
            SubI3 | SubI8 => Some(self.add_with_carry(rn, !imm, true)),
            MovI => Some(self.set_nz(imm)),
            CmpI => {
                self.add_with_carry(rn, !imm, true);
                None
            }
            And => Some(self.set_nz(rn & rm)),
            Eor => Some(self.set_nz(rn ^ rm)),
            Orr => Some(self.set_nz(rn | rm)),
            Bic => Some(self.set_nz(rn & !rm)),
            Mvn => Some(self.set_nz(!rm)),
            Tst => {
                self.set_nz(rn & rm);
                None
            }
            Lsl | Lsr | Asr | Ror => {
                let (value, out) = shift_reg(i.op, rn, rm & 0xFF, carry);
                self.set_flag(FLAG_C, out);
                Some(self.set_nz(value))
            }
            Adc => Some(self.add_with_carry(rn, rm, carry)),
            Sbc => Some(self.add_with_carry(rn, !rm, carry)),
            Rsb => Some(self.add_with_carry(!rm, 0, true)),
            Cmp | CmpHi => {
                self.add_with_carry(rn, !rm, true);
                None
            }
            Cmn => {
                self.add_with_carry(rn, rm, false);
                None
            }
            Mul => Some(self.set_nz(rn.wrapping_mul(rm))),
            AddHi => Some(rn.wrapping_add(rm)),
            MovHi => Some(rm),
            Bx => {
                next = interwork(rm)?;
                None
            }
            Blx => {
                let target = interwork(rm)?;
                self.x[LR] = next | 1;
                next = target;
                None
            }
            LdrLit | Adr => {
                let address = (pc.wrapping_add(4) & !3).wrapping_add(imm);
                if i.op == Adr {
                    Some(address)
                } else {
                    Some(self.load_aligned(flash, address, 4)?)
                }
            }
            StrR | StrI | StrSp => {
                let offset = if i.op == StrR { rm } else { imm };
                self.store_aligned(rn.wrapping_add(offset), 4, self.x[i.rd as usize])?;
                None
            }
            StrhR | StrhI => {
                let offset = if i.op == StrhR { rm } else { imm };
                self.store_aligned(rn.wrapping_add(offset), 2, self.x[i.rd as usize])?;
                None
            }
            StrbR | StrbI => {
                let offset = if i.op == StrbR { rm } else { imm };
                self.store(rn.wrapping_add(offset), 1, self.x[i.rd as usize])?;
                None
            }
            LdrR | LdrI | LdrSp => {
                let offset = if i.op == LdrR { rm } else { imm };
                Some(self.load_aligned(flash, rn.wrapping_add(offset), 4)?)
            }
            LdrhR | LdrhI => {
                let offset = if i.op == LdrhR { rm } else { imm };
                Some(self.load_aligned(flash, rn.wrapping_add(offset), 2)?)
            }
            LdrbR | LdrbI => {
                let offset = if i.op == LdrbR { rm } else { imm };
                Some(self.load(flash, rn.wrapping_add(offset), 1)?)
            }
            LdrsbR => Some(self.load(flash, rn.wrapping_add(rm), 1)? as i8 as u32),
            LdrshR => Some(self.load_aligned(flash, rn.wrapping_add(rm), 2)? as i16 as u32),
            AddRdSp | AddSp => Some(rn.wrapping_add(imm)),
            SubSp => Some(rn.wrapping_sub(imm)),
            Sxth => Some(rm as i16 as u32),
            Sxtb => Some(rm as i8 as u32),
            Uxth => Some(rm & 0xFFFF),
            Uxtb => Some(rm & 0xFF),
            Rev => Some(rm.swap_bytes()),
            Rev16 => Some(((rm & 0x00FF_00FF) << 8) | ((rm >> 8) & 0x00FF_00FF)),
            Revsh => Some((rm as u16).swap_bytes() as i16 as u32),
            Push => {
                // lowest register at the lowest address; `sp` is written
                // once everything is stored
                let base = rn.wrapping_sub(4 * imm.count_ones());
                let mut address = base;
                for reg in (0..15).filter(|reg| imm & (1 << reg) != 0) {
                    self.store_aligned(address, 4, self.x[reg])?;
                    address = address.wrapping_add(4);
                }
                self.x[SP] = base & !3;
                None
            }
            Pop | Ldm => {
                let mut address = rn;
                let mut branch = None;
                for reg in (0..16).filter(|reg| imm & (1 << reg) != 0) {
                    let value = self.load_aligned(flash, address, 4)?;
                    address = address.wrapping_add(4);
                    if reg == 15 {
                        branch = Some(interwork(value)?);
                    } else {
                        self.x[reg] = value;
                    }
                }
                // `ldm` does not write the base back when it was loaded
                if i.op == Pop {
                    self.x[SP] = address & !3;
                } else if imm & (1 << i.rn) == 0 {
                    self.x[i.rn as usize] = address;
                }
                if let Some(target) = branch {
                    next = target;
                }
                None
            }
            Stm => {
                let mut address = rn;
                for reg in (0..8).filter(|reg| imm & (1 << reg) != 0) {
                    let value = if reg == i.rn as usize {
                        rn
                    } else {
                        self.x[reg]
                    };
                    self.store_aligned(address, 4, value)?;
                    address = address.wrapping_add(4);
                }
                self.x[i.rn as usize] = address;
                None
            }
            Cps => {
                self.x[PRIMASK] = imm;
                None
            }
            BCond => {
                if self.condition(i.rd) {
                    next = pc.wrapping_add(imm);
                }
                None
            }
            B => {
                next = pc.wrapping_add(imm);
                None
            }
            Bl => {
                self.x[LR] = next | 1;
                next = pc.wrapping_add(imm);
                None
            }
            Msr => {
                self.special_write(imm, rn);
                None
            }
            Mrs => Some(self.special_read(imm)),
            Nop | Yield | Sev | Hint | Dsb | Dmb | Isb => None,
            // no interrupt and no event ever comes: the core sleeps
            Wfi | Wfe => return Ok(()),
            Svc => return Err(Stop::Exit),
            Bkpt => return Err(Stop::Crash(Crash::Break)),
            Udf | Undefined => return Err(Stop::Crash(Crash::Illegal)),
        };
        if let Some(value) = result {
            match i.rd {
                // a plain write of the PC (`mov pc, rm`, `add pc, rm`) is
                // a branch that does not look at the Thumb bit
                15 => next = value & !1,
                13 => self.x[SP] = value & !3,
                rd => self.x[(rd & 15) as usize] = value,
            }
        }
        self.pc = next;
        Ok(())
    }
}
