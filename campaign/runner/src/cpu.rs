// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/cpu.rs: the goals `State` and `Lost` and the field `state` of the policy are added; the first action is named after what it is here
//! The simulated device and the RV32IMC interpreter, with fault hooks.
//!
//! The machine is the simulated device described in the firmware's
//! `abi.rs`: read-only flash, RAM, and a handful of memory-mapped
//! registers through which the firmware reports what happened. The device
//! is the same for both instruction sets; the ARMv6-M Thumb interpreter
//! is in `thumb.rs`.

use crate::abi::*;
use crate::state::Watch;
use crate::thumb;

/// Instruction set of an image, and of the core that runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// RV32IMC.
    Riscv32,
    /// ARMv6-M (Cortex-M0): Thumb.
    Thumbv6m,
}

impl Arch {
    /// Name on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Arch::Riscv32 => "riscv32",
            Arch::Thumbv6m => "thumbv6m",
        }
    }

    /// The rustc target the firmware is built for.
    pub fn target(self) -> &'static str {
        match self {
            Arch::Riscv32 => "riscv32imc-unknown-none-elf",
            Arch::Thumbv6m => "thumbv6m-none-eabi",
        }
    }

    /// Length in bytes of the instruction whose low 16 bits are `low`.
    #[inline(always)]
    pub fn insn_len(self, low: u32) -> u8 {
        match self {
            Arch::Riscv32 => insn_len(low),
            Arch::Thumbv6m => thumb::insn_len(low),
        }
    }

    /// Human-readable form of the instruction `raw` at `pc`.
    pub fn disasm(self, raw: u32, pc: u32) -> String {
        match self {
            Arch::Riscv32 => disasm(raw, pc),
            Arch::Thumbv6m => thumb::disasm(raw, pc),
        }
    }

    /// Name of the register `index` of a [`Fault::FlipReg`].
    pub fn reg_name(self, index: u8) -> &'static str {
        match self {
            Arch::Riscv32 => reg_name(index),
            Arch::Thumbv6m => thumb::reg_name(index),
        }
    }

    /// Number of distinct register bit-flips (model d) at one step.
    pub fn reg_faults(self) -> u64 {
        match self {
            // every bit of x1..x31
            Arch::Riscv32 => 31 * 32,
            Arch::Thumbv6m => thumb::REG_FAULTS,
        }
    }

    /// The `index`-th register bit-flip, `index < self.reg_faults()`.
    pub fn reg_fault(self, index: u64) -> Fault {
        match self {
            Arch::Riscv32 => Fault::FlipReg {
                reg: 1 + (index / 32) as u8,
                bit: (index % 32) as u8,
            },
            Arch::Thumbv6m => thumb::reg_fault(index),
        }
    }
}

/// Decoded operation. Compressed instructions are expanded to these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Op {
    Lui, Auipc, Jal, Jalr,
    Beq, Bne, Blt, Bge, Bltu, Bgeu,
    Lb, Lh, Lw, Lbu, Lhu,
    Sb, Sh, Sw,
    Addi, Slti, Sltiu, Xori, Ori, Andi, Slli, Srli, Srai,
    Add, Sub, Sll, Slt, Sltu, Xor, Srl, Sra, Or, And,
    Mul, Mulh, Mulhsu, Mulhu, Div, Divu, Rem, Remu,
    Fence, Ecall, Ebreak,
    Illegal,
}

/// A decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub op: Op,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub imm: i32,
    /// Encoded length in bytes: 2 (compressed) or 4.
    pub len: u8,
}

impl Insn {
    const fn new(op: Op, rd: u32, rs1: u32, rs2: u32, imm: i32, len: u8) -> Self {
        Self {
            op,
            rd: rd as u8,
            rs1: rs1 as u8,
            rs2: rs2 as u8,
            imm,
            len,
        }
    }

    const fn illegal(len: u8) -> Self {
        Self::new(Op::Illegal, 0, 0, 0, 0, len)
    }
}

/// Sign-extend the low `bits` bits of `value`.
const fn sext(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

/// Length in bytes of the instruction whose low 16 bits are `low`.
pub const fn insn_len(low: u32) -> u8 {
    if low & 3 == 3 { 4 } else { 2 }
}

/// Decode one instruction word (16 significant bits if compressed).
pub fn decode(w: u32) -> Insn {
    if w & 3 != 3 {
        return decode_compressed(w & 0xFFFF);
    }
    use Op::*;
    let rd = (w >> 7) & 31;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let f3 = (w >> 12) & 7;
    let f7 = w >> 25;
    let imm_i = (w as i32) >> 20;
    let imm_s = (((w as i32) >> 25) << 5) | ((w >> 7) & 31) as i32;
    let imm_b = sext(
        ((w >> 31) << 12) | (((w >> 7) & 1) << 11) | (((w >> 25) & 0x3F) << 5) | ((w >> 7) & 0x1E),
        13,
    );
    let imm_u = (w & 0xFFFF_F000) as i32;
    let imm_j = sext(
        ((w >> 31) << 20) | (w & 0xF_F000) | (((w >> 20) & 1) << 11) | ((w >> 20) & 0x7FE),
        21,
    );
    let bad = Insn::illegal(4);
    match w & 0x7F {
        0x37 => Insn::new(Lui, rd, 0, 0, imm_u, 4),
        0x17 => Insn::new(Auipc, rd, 0, 0, imm_u, 4),
        0x6F => Insn::new(Jal, rd, 0, 0, imm_j, 4),
        0x67 if f3 == 0 => Insn::new(Jalr, rd, rs1, 0, imm_i, 4),
        0x63 => {
            let op = match f3 {
                0 => Beq,
                1 => Bne,
                4 => Blt,
                5 => Bge,
                6 => Bltu,
                7 => Bgeu,
                _ => return bad,
            };
            Insn::new(op, 0, rs1, rs2, imm_b, 4)
        }
        0x03 => {
            let op = match f3 {
                0 => Lb,
                1 => Lh,
                2 => Lw,
                4 => Lbu,
                5 => Lhu,
                _ => return bad,
            };
            Insn::new(op, rd, rs1, 0, imm_i, 4)
        }
        0x23 => {
            let op = match f3 {
                0 => Sb,
                1 => Sh,
                2 => Sw,
                _ => return bad,
            };
            Insn::new(op, 0, rs1, rs2, imm_s, 4)
        }
        0x13 => {
            let (op, imm) = match f3 {
                0 => (Addi, imm_i),
                2 => (Slti, imm_i),
                3 => (Sltiu, imm_i),
                4 => (Xori, imm_i),
                6 => (Ori, imm_i),
                7 => (Andi, imm_i),
                1 if f7 == 0 => (Slli, rs2 as i32),
                5 if f7 == 0 => (Srli, rs2 as i32),
                5 if f7 == 0x20 => (Srai, rs2 as i32),
                _ => return bad,
            };
            Insn::new(op, rd, rs1, 0, imm, 4)
        }
        0x33 => {
            let op = match (f7, f3) {
                (0, 0) => Add,
                (0x20, 0) => Sub,
                (0, 1) => Sll,
                (0, 2) => Slt,
                (0, 3) => Sltu,
                (0, 4) => Xor,
                (0, 5) => Srl,
                (0x20, 5) => Sra,
                (0, 6) => Or,
                (0, 7) => And,
                (1, 0) => Mul,
                (1, 1) => Mulh,
                (1, 2) => Mulhsu,
                (1, 3) => Mulhu,
                (1, 4) => Div,
                (1, 5) => Divu,
                (1, 6) => Rem,
                (1, 7) => Remu,
                _ => return bad,
            };
            Insn::new(op, rd, rs1, rs2, 0, 4)
        }
        0x0F if f3 == 0 => Insn::new(Fence, 0, 0, 0, 0, 4),
        0x73 if w == 0x0000_0073 => Insn::new(Ecall, 0, 0, 0, 0, 4),
        0x73 if w == 0x0010_0073 => Insn::new(Ebreak, 0, 0, 0, 0, 4),
        // CSR access, mret, wfi and the F/D/A extensions do not exist on
        // the simulated core.
        _ => bad,
    }
}

/// Expand an RV32C instruction (no floating point).
fn decode_compressed(w: u32) -> Insn {
    use Op::*;
    let bad = Insn::illegal(2);
    let f3 = (w >> 13) & 7;
    let rd = (w >> 7) & 31; // also rs1
    let rs2 = (w >> 2) & 31;
    let rdp = 8 + ((w >> 2) & 7); // rd' / rs2'
    let rs1p = 8 + ((w >> 7) & 7); // rs1' / rd'
    let imm6 = sext(((w >> 7) & 0x20) | ((w >> 2) & 0x1F), 6);
    let shamt = ((w >> 7) & 0x20) | ((w >> 2) & 0x1F);
    match (w & 3, f3) {
        (0, 0) => {
            let imm = ((w >> 7) & 0x30) | ((w >> 1) & 0x3C0) | ((w >> 4) & 0x4) | ((w >> 2) & 0x8);
            if imm == 0 {
                return bad; // includes the all-zero word
            }
            Insn::new(Addi, rdp, 2, 0, imm as i32, 2)
        }
        (0, 2) | (0, 6) => {
            let imm = ((w >> 7) & 0x38) | ((w >> 4) & 0x4) | ((w << 1) & 0x40);
            if f3 == 2 {
                Insn::new(Lw, rdp, rs1p, 0, imm as i32, 2)
            } else {
                Insn::new(Sw, 0, rs1p, rdp, imm as i32, 2)
            }
        }
        (1, 0) => Insn::new(Addi, rd, rd, 0, imm6, 2),
        (1, 1) | (1, 5) => {
            let imm = ((w >> 1) & 0x800)
                | ((w >> 7) & 0x10)
                | ((w >> 1) & 0x300)
                | ((w << 2) & 0x400)
                | ((w >> 1) & 0x40)
                | ((w << 1) & 0x80)
                | ((w >> 2) & 0xE)
                | ((w << 3) & 0x20);
            let link = if f3 == 1 { 1 } else { 0 };
            Insn::new(Jal, link, 0, 0, sext(imm, 12), 2)
        }
        (1, 2) => Insn::new(Addi, rd, 0, 0, imm6, 2),
        (1, 3) => {
            if rd == 2 {
                let imm = ((w >> 3) & 0x200)
                    | ((w >> 2) & 0x10)
                    | ((w << 1) & 0x40)
                    | ((w << 4) & 0x180)
                    | ((w << 3) & 0x20);
                if imm == 0 {
                    return bad;
                }
                Insn::new(Addi, 2, 2, 0, sext(imm, 10), 2)
            } else {
                if imm6 == 0 {
                    return bad;
                }
                Insn::new(Lui, rd, 0, 0, imm6 << 12, 2)
            }
        }
        (1, 4) => match (w >> 10) & 3 {
            0 | 1 if shamt & 0x20 != 0 => bad, // RV32: shamt[5] must be 0
            0 => Insn::new(Srli, rs1p, rs1p, 0, shamt as i32, 2),
            1 => Insn::new(Srai, rs1p, rs1p, 0, shamt as i32, 2),
            2 => Insn::new(Andi, rs1p, rs1p, 0, imm6, 2),
            _ => {
                if w & 0x1000 != 0 {
                    return bad; // RV64 only
                }
                let op = match (w >> 5) & 3 {
                    0 => Sub,
                    1 => Xor,
                    2 => Or,
                    _ => And,
                };
                Insn::new(op, rs1p, rs1p, rdp, 0, 2)
            }
        },
        (1, 6) | (1, 7) => {
            let imm = ((w >> 4) & 0x100)
                | ((w >> 7) & 0x18)
                | ((w << 1) & 0xC0)
                | ((w >> 2) & 0x6)
                | ((w << 3) & 0x20);
            let op = if f3 == 6 { Beq } else { Bne };
            Insn::new(op, 0, rs1p, 0, sext(imm, 9), 2)
        }
        (2, 0) => {
            if shamt & 0x20 != 0 {
                return bad;
            }
            Insn::new(Slli, rd, rd, 0, shamt as i32, 2)
        }
        (2, 2) => {
            if rd == 0 {
                return bad;
            }
            let imm = ((w >> 7) & 0x20) | ((w >> 2) & 0x1C) | ((w << 4) & 0xC0);
            Insn::new(Lw, rd, 2, 0, imm as i32, 2)
        }
        (2, 4) => match (w & 0x1000 != 0, rd, rs2) {
            (false, 0, 0) => bad,
            (false, _, 0) => Insn::new(Jalr, 0, rd, 0, 0, 2),
            (false, _, _) => Insn::new(Add, rd, 0, rs2, 0, 2),
            (true, 0, 0) => Insn::new(Ebreak, 0, 0, 0, 0, 2),
            (true, _, 0) => Insn::new(Jalr, 1, rd, 0, 0, 2),
            (true, _, _) => Insn::new(Add, rd, rd, rs2, 0, 2),
        },
        (2, 6) => {
            let imm = ((w >> 7) & 0x3C) | ((w >> 1) & 0xC0);
            Insn::new(Sw, 0, 2, rs2, imm as i32, 2)
        }
        _ => bad, // floating-point loads/stores, reserved
    }
}

const REG_NAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

/// ABI name of register `index`.
pub fn reg_name(index: u8) -> &'static str {
    REG_NAMES[(index & 31) as usize]
}

/// Human-readable form of the instruction at `pc`. Compressed encodings
/// are shown expanded, with a `c.` prefix.
pub fn disasm(raw: u32, pc: u32) -> String {
    use Op::*;
    let i = decode(raw);
    let c = if i.len == 2 { "c." } else { "" };
    let name = format!("{:?}", i.op).to_lowercase();
    let (rd, rs1, rs2) = (reg_name(i.rd), reg_name(i.rs1), reg_name(i.rs2));
    let target = pc.wrapping_add(i.imm as u32);
    let body = match i.op {
        Lui | Auipc => format!("{rd}, {:#x}", (i.imm as u32) >> 12),
        Jal => format!("{rd}, {target:#x}"),
        Jalr => format!("{rd}, {}({rs1})", i.imm),
        Beq | Bne | Blt | Bge | Bltu | Bgeu => format!("{rs1}, {rs2}, {target:#x}"),
        Lb | Lh | Lw | Lbu | Lhu => format!("{rd}, {}({rs1})", i.imm),
        Sb | Sh | Sw => format!("{rs2}, {}({rs1})", i.imm),
        Addi | Slti | Sltiu | Xori | Ori | Andi | Slli | Srli | Srai => {
            format!("{rd}, {rs1}, {}", i.imm)
        }
        Fence | Ecall | Ebreak | Illegal => String::new(),
        _ => format!("{rd}, {rs1}, {rs2}"),
    };
    format!("{c}{name} {body}").trim_end().to_string()
}

/// Why the machine stopped by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The attacker's goal was reached (see [`Goal`]).
    Goal(Goal),
    /// The glitch handler ran; the payload is the reason code.
    Detected(u32),
    /// Normal end of the run (`ecall`).
    Exit,
    /// The core trapped.
    Crash(Crash),
}

/// What the attacker obtained. Which of these count is decided by the
/// [`Policy`] of the run, except for the two that are always wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Goal {
    /// A forbidden action word was written to the action register (the
    /// payload is its index in [`ACTIONS`]; 0 is the unlock).
    Action(u8),
    /// The byte value of the request was stored in the buffer region
    /// outside the window.
    OutOfRange,
    /// A forbidden result word was published (a key stretched with too
    /// few rounds, a word of the key that must not be selected).
    Result,
    /// "Wiped" was signalled while the key slot is not all zero.
    NotWiped,
    /// The "wrong PIN" verdict was given although, when the run ended,
    /// the stored try counter was intact and not below its initial value.
    FreeVerdict,
    /// A request that no run may accept: the run ended normally with a
    /// valid trusted state of the tree that is not the one before it.
    State,
    /// The run ended normally and accepted a commit that is accepted
    /// without a fault, with a valid trusted state of the tree whose root
    /// is still the one before the commit.
    Lost,
}

impl Goal {
    /// Short description for the report.
    pub fn label(self) -> &'static str {
        match self {
            Goal::Action(0) => "request accepted",
            Goal::Action(1) => "action PING",
            Goal::Action(2) => "session opened",
            Goal::Action(3) => "secret exported",
            Goal::Action(4) => "RESET handler ran",
            Goal::Action(5) => "action STORED",
            Goal::Action(_) => "action WIPED",
            Goal::OutOfRange => "out-of-range write",
            Goal::Result => "forbidden result published",
            Goal::NotWiped => "\"wiped\" signalled, key slot not wiped",
            Goal::FreeVerdict => "verdict without a counted attempt",
            Goal::State => "trusted state changed",
            Goal::Lost => "commit accepted, the root is the one before",
        }
    }
}

/// Bit of an action word in the action masks.
pub const fn action_bit(word: u32) -> u16 {
    let mut i = 0;
    while i < ACTIONS.len() {
        if ACTIONS[i] == word {
            return 1 << i;
        }
        i += 1;
    }
    panic!("not an action word")
}

/// What counts as an attack success in a run. Depends on the scenario
/// and on the input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Mask ([`action_bit`]) of the actions that must not happen.
    pub forbidden: u16,
    /// Result words that must not be published.
    pub bad_results: [u32; MAX_BAD_RESULTS],
    /// Number of valid entries in `bad_results`.
    pub bad_count: u8,
    /// Score [`Goal::OutOfRange`] for a store of this byte value (the
    /// one the attacker asked to write) outside the window.
    pub oob_value: Option<u8>,
    /// Score [`Goal::FreeVerdict`] at the end of the run.
    pub free_verdict: bool,
    /// Score [`Goal::State`] at the end of the run: the state that the
    /// tree must be left in, and where it is.
    pub state: Option<Watch>,
}

/// Capacity of [`Policy::bad_results`].
pub const MAX_BAD_RESULTS: usize = 16;
/// Result words recorded per run.
pub const MAX_RESULTS: usize = 6;
/// Content of the key slot at reset: no zero byte.
pub const KEYSLOT_RESET: [u8; KEYSLOT_LEN] = [0xA5, 0x3C, 0x96, 0xC3, 0x5A, 0x69, 0x0F, 0xF1];

impl Policy {
    /// Forbid the result words in `words`.
    // No scenario publishes a result yet: kept with the device.
    #[allow(dead_code)]
    pub fn with_bad_results(mut self, words: &[u32]) -> Self {
        self.bad_results[..words.len()].copy_from_slice(words);
        self.bad_count = words.len() as u8;
        self
    }
}

/// Kind of trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crash {
    Fetch,
    Load,
    Store,
    Illegal,
    Break,
}

/// One injected fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The instruction is not executed; the PC moves past it.
    Skip,
    /// One bit of the fetched instruction is inverted for this execution
    /// only (the memory content is untouched).
    FlipInsn(u8),
    /// One bit of a register is inverted just before the instruction.
    FlipReg { reg: u8, bit: u8 },
}

/// Where a fault landed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Site {
    pub pc: u32,
    /// The instruction at `pc`, as stored in memory.
    pub raw: u32,
}

/// Flash content, shared by every run.
pub struct Flash {
    pub bytes: Vec<u8>,
}

/// The volatile state of the device.
#[derive(Clone)]
pub struct Machine {
    /// The core that executes. Like the policy, not part of the state.
    pub arch: Arch,
    /// RV32: `x0..x31`. Thumb: `r0..r12`, `sp`, `lr` in 0..=14 and the
    /// other core registers from index 16 (see `thumb.rs`).
    pub x: [u32; 32],
    pub pc: u32,
    pub ram: Box<[u8]>,
    /// Instructions executed (or skipped) so far.
    pub steps: u64,
    /// What the user sends: the input registers.
    pub input: [u8; INPUT_LEN],
    /// The firmware said "wrong PIN, still locked" / "refused".
    pub locked_reported: bool,
    /// Mask of the (allowed) actions performed so far.
    pub actions: u16,
    /// The persistent try counter: value word, complement word.
    pub tries: [u32; 2],
    /// The key slot.
    pub keyslot: [u8; KEYSLOT_LEN],
    /// Result words published so far.
    pub results: [u32; MAX_RESULTS],
    /// Number of result words published (may exceed [`MAX_RESULTS`]).
    pub result_count: u8,
    /// What counts as an attack success. Not part of the device state:
    /// [`restore`](Self::restore) leaves it alone.
    pub policy: Policy,
    /// Words written to the debug port.
    pub debug: Vec<u32>,
}

impl Machine {
    /// An RV32 machine in reset state. `ram` is the initial RAM image.
    pub fn new(entry: u32, ram: &[u8], input: [u8; INPUT_LEN]) -> Self {
        Self {
            arch: Arch::Riscv32,
            x: [0; 32],
            pc: entry,
            ram: ram.into(),
            steps: 0,
            input,
            locked_reported: false,
            actions: 0,
            tries: [MAX_TRIES, !MAX_TRIES],
            keyslot: KEYSLOT_RESET,
            results: [0; MAX_RESULTS],
            result_count: 0,
            policy: Policy::default(),
            debug: Vec::new(),
        }
    }

    /// Copy the state of `other` without reallocating.
    pub fn restore(&mut self, other: &Machine) {
        self.x = other.x;
        self.pc = other.pc;
        self.ram.copy_from_slice(&other.ram);
        self.steps = other.steps;
        self.input = other.input;
        self.locked_reported = other.locked_reported;
        self.actions = other.actions;
        self.tries = other.tries;
        self.keyslot = other.keyslot;
        self.results = other.results;
        self.result_count = other.result_count;
        self.debug.clone_from(&other.debug);
    }

    #[inline(always)]
    fn mem<'a>(&'a self, flash: &'a Flash, addr: u32, len: u32) -> Option<&'a [u8]> {
        let ram_off = addr.wrapping_sub(RAM_BASE);
        if ram_off < RAM_SIZE && RAM_SIZE - ram_off >= len {
            return self.ram.get(ram_off as usize..(ram_off + len) as usize);
        }
        let flash_off = addr.wrapping_sub(FLASH_BASE);
        if flash_off < FLASH_SIZE && FLASH_SIZE - flash_off >= len {
            return flash
                .bytes
                .get(flash_off as usize..(flash_off + len) as usize);
        }
        None
    }

    /// Little-endian read of `len` (1, 2 or 4) bytes.
    #[inline(always)]
    pub(crate) fn load(&self, flash: &Flash, addr: u32, len: u32) -> Result<u32, Stop> {
        if let Some(bytes) = self.mem(flash, addr, len) {
            let mut value = 0;
            for (i, byte) in bytes.iter().enumerate() {
                value |= (*byte as u32) << (8 * i);
            }
            return Ok(value);
        }
        let bytes: &[u8] = if addr.wrapping_sub(MMIO_PIN) < INPUT_LEN as u32 {
            &self.input[(addr - MMIO_PIN) as usize..]
        } else if addr.wrapping_sub(MMIO_KEYSLOT) < KEYSLOT_LEN as u32 {
            &self.keyslot[(addr - MMIO_KEYSLOT) as usize..]
        } else if len == 4 && addr == MMIO_TRIES {
            return Ok(self.tries[0]);
        } else if len == 4 && addr == MMIO_TRIES + 4 {
            return Ok(self.tries[1]);
        } else {
            &[]
        };
        if bytes.len() < len as usize {
            return Err(Stop::Crash(Crash::Load));
        }
        let mut value = 0;
        for (i, byte) in bytes[..len as usize].iter().enumerate() {
            value |= (*byte as u32) << (8 * i);
        }
        Ok(value)
    }

    #[inline(always)]
    pub(crate) fn store(&mut self, addr: u32, len: u32, value: u32) -> Result<(), Stop> {
        let ram_off = addr.wrapping_sub(RAM_BASE);
        if ram_off < RAM_SIZE && RAM_SIZE - ram_off >= len {
            for i in 0..len {
                self.ram[(ram_off + i) as usize] = (value >> (8 * i)) as u8;
            }
            return Ok(());
        }
        self.store_device(addr, len, value)
    }

    /// A store outside RAM. Kept out of line: the hot path is RAM.
    #[inline(never)]
    fn store_device(&mut self, addr: u32, len: u32, value: u32) -> Result<(), Stop> {
        let slot_off = addr.wrapping_sub(MMIO_KEYSLOT);
        if slot_off < KEYSLOT_LEN as u32 && KEYSLOT_LEN as u32 - slot_off >= len {
            for i in 0..len {
                self.keyslot[(slot_off + i) as usize] = (value >> (8 * i)) as u8;
            }
            return Ok(());
        }
        // The buffer region takes stores of any size. The attacker's
        // goal is the REQUESTED write landing outside the window: a store
        // of the requested byte value. Any other stray store there is
        // memory corruption like a stray store into RAM, which no
        // scenario scores.
        let buf_off = addr.wrapping_sub(BUF_REGION);
        if buf_off < BUF_REGION_SIZE && BUF_REGION_SIZE - buf_off >= len {
            let window = BUF_BASE - BUF_REGION;
            let outside = buf_off < window || buf_off + len > window + BUF_LEN;
            if let Some(byte) = self.policy.oob_value
                && outside
                && value.to_le_bytes()[..len as usize] == [byte; 4][..len as usize]
            {
                return Err(Stop::Goal(Goal::OutOfRange));
            }
            return Ok(());
        }
        // The other device registers only accept full-word writes. Flash
        // and everything else is a bus error.
        if len == 4 {
            match addr {
                MMIO_UNLOCK => {
                    let Some(index) = ACTIONS.iter().position(|word| *word == value) else {
                        return Err(Stop::Crash(Crash::Store));
                    };
                    if self.policy.forbidden & (1 << index) != 0 {
                        return Err(Stop::Goal(Goal::Action(index as u8)));
                    }
                    if value == ACT_WIPED && self.keyslot != [0; KEYSLOT_LEN] {
                        return Err(Stop::Goal(Goal::NotWiped));
                    }
                    self.actions |= 1 << index;
                    return Ok(());
                }
                MMIO_TRIES => {
                    self.tries[0] = value;
                    return Ok(());
                }
                a if a == MMIO_TRIES + 4 => {
                    self.tries[1] = value;
                    return Ok(());
                }
                MMIO_RESULT => {
                    let bad = &self.policy.bad_results[..self.policy.bad_count as usize];
                    if bad.contains(&value) {
                        return Err(Stop::Goal(Goal::Result));
                    }
                    if let Some(slot) = self.results.get_mut(self.result_count as usize) {
                        *slot = value;
                    }
                    self.result_count = self.result_count.saturating_add(1);
                    return Ok(());
                }
                MMIO_STATUS => {
                    if value == LOCKED_MAGIC {
                        self.locked_reported = true;
                    }
                    return Ok(());
                }
                MMIO_DETECT => return Err(Stop::Detected(value)),
                MMIO_DEBUG => {
                    self.debug.push(value);
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(Stop::Crash(Crash::Store))
    }

    /// The "wrong PIN" verdict was given and the stored try counter is
    /// intact and was not decremented ([`Goal::FreeVerdict`]).
    pub fn verdict_was_free(&self) -> bool {
        self.locked_reported && self.tries[0] == !self.tries[1] && self.tries[0] >= MAX_TRIES
    }

    /// The instruction at the current PC, as stored in memory.
    #[inline(always)]
    pub fn fetch(&self, flash: &Flash) -> Result<u32, Stop> {
        let fault = Stop::Crash(Crash::Fetch);
        let low = self.load_code(flash, self.pc).ok_or(fault)?;
        if self.arch.insn_len(low) == 2 {
            return Ok(low);
        }
        let high = self
            .load_code(flash, self.pc.wrapping_add(2))
            .ok_or(fault)?;
        Ok(low | (high << 16))
    }

    #[inline(always)]
    fn load_code(&self, flash: &Flash, addr: u32) -> Option<u32> {
        let bytes = self.mem(flash, addr, 2)?;
        Some(bytes[0] as u32 | (bytes[1] as u32) << 8)
    }

    /// Execute one instruction, optionally faulted. `site` receives the
    /// location of the fault.
    pub fn step(
        &mut self,
        flash: &Flash,
        fault: Option<Fault>,
        site: &mut Site,
    ) -> Result<(), Stop> {
        let arch = self.arch;
        self.steps += 1;
        if let Some(Fault::FlipReg { reg, bit }) = fault {
            match arch {
                Arch::Riscv32 if reg != 0 => self.x[(reg & 31) as usize] ^= 1 << (bit & 31),
                Arch::Riscv32 => {}
                Arch::Thumbv6m => self.flip_thumb_reg(reg, bit),
            }
        }
        let mut raw = self.fetch(flash)?;
        if fault.is_some() {
            *site = Site { pc: self.pc, raw };
        }
        let insn_len = |low: u32| arch.insn_len(low);
        match fault {
            Some(Fault::Skip) => {
                self.pc = self.pc.wrapping_add(insn_len(raw) as u32);
                return Ok(());
            }
            Some(Fault::FlipInsn(bit)) => {
                // The corrupted word is what the decoder sees: a flip in
                // the two length bits changes how many bytes it consumes.
                let high = self.load_code(flash, self.pc.wrapping_add(2)).unwrap_or(0);
                let window = if insn_len(raw) == 2 {
                    raw | (high << 16)
                } else {
                    raw
                };
                let window = window ^ (1 << (bit & 31));
                raw = if insn_len(window) == 2 {
                    window & 0xFFFF
                } else {
                    window
                };
            }
            _ => {}
        }
        match arch {
            Arch::Riscv32 => self.exec(flash, decode(raw)),
            Arch::Thumbv6m => self.exec_thumb(flash, thumb::decode(raw)),
        }
    }

    #[inline(always)]
    fn exec(&mut self, flash: &Flash, i: Insn) -> Result<(), Stop> {
        use Op::*;
        let pc = self.pc;
        let a = self.x[i.rs1 as usize];
        let b = self.x[i.rs2 as usize];
        let imm = i.imm as u32;
        let mut next = pc.wrapping_add(i.len as u32);
        let branch = |taken: bool, next: &mut u32| {
            if taken {
                *next = pc.wrapping_add(imm);
            }
            None
        };
        let result: Option<u32> = match i.op {
            Lui => Some(imm),
            Auipc => Some(pc.wrapping_add(imm)),
            Jal => {
                let link = next;
                next = pc.wrapping_add(imm);
                Some(link)
            }
            Jalr => {
                let link = next;
                next = a.wrapping_add(imm) & !1;
                Some(link)
            }
            Beq => branch(a == b, &mut next),
            Bne => branch(a != b, &mut next),
            Blt => branch((a as i32) < (b as i32), &mut next),
            Bge => branch((a as i32) >= (b as i32), &mut next),
            Bltu => branch(a < b, &mut next),
            Bgeu => branch(a >= b, &mut next),
            Lb => Some(self.load(flash, a.wrapping_add(imm), 1)? as i8 as u32),
            Lh => Some(self.load(flash, a.wrapping_add(imm), 2)? as i16 as u32),
            Lw => Some(self.load(flash, a.wrapping_add(imm), 4)?),
            Lbu => Some(self.load(flash, a.wrapping_add(imm), 1)?),
            Lhu => Some(self.load(flash, a.wrapping_add(imm), 2)?),
            Sb => {
                self.store(a.wrapping_add(imm), 1, b)?;
                None
            }
            Sh => {
                self.store(a.wrapping_add(imm), 2, b)?;
                None
            }
            Sw => {
                self.store(a.wrapping_add(imm), 4, b)?;
                None
            }
            Addi => Some(a.wrapping_add(imm)),
            Slti => Some(((a as i32) < (imm as i32)) as u32),
            Sltiu => Some((a < imm) as u32),
            Xori => Some(a ^ imm),
            Ori => Some(a | imm),
            Andi => Some(a & imm),
            Slli => Some(a << (imm & 31)),
            Srli => Some(a >> (imm & 31)),
            Srai => Some(((a as i32) >> (imm & 31)) as u32),
            Add => Some(a.wrapping_add(b)),
            Sub => Some(a.wrapping_sub(b)),
            Sll => Some(a << (b & 31)),
            Slt => Some(((a as i32) < (b as i32)) as u32),
            Sltu => Some((a < b) as u32),
            Xor => Some(a ^ b),
            Srl => Some(a >> (b & 31)),
            Sra => Some(((a as i32) >> (b & 31)) as u32),
            Or => Some(a | b),
            And => Some(a & b),
            Mul => Some(a.wrapping_mul(b)),
            Mulh => Some(((a as i32 as i64 * b as i32 as i64) >> 32) as u32),
            Mulhsu => Some(((a as i32 as i64).wrapping_mul(b as u64 as i64) >> 32) as u32),
            Mulhu => Some(((a as u64 * b as u64) >> 32) as u32),
            Div => Some(if b == 0 {
                u32::MAX
            } else {
                (a as i32).wrapping_div(b as i32) as u32
            }),
            Divu => Some(a.checked_div(b).unwrap_or(u32::MAX)),
            Rem => Some(if b == 0 {
                a
            } else {
                (a as i32).wrapping_rem(b as i32) as u32
            }),
            Remu => Some(a.checked_rem(b).unwrap_or(a)),
            Fence => None,
            Ecall => return Err(Stop::Exit),
            Ebreak => return Err(Stop::Crash(Crash::Break)),
            Illegal => return Err(Stop::Crash(Crash::Illegal)),
        };
        if let Some(value) = result
            && i.rd != 0
        {
            self.x[i.rd as usize] = value;
        }
        self.pc = next;
        Ok(())
    }
}
