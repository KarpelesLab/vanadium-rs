// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Two checks on the structure of the generated code, on the images that
//! the campaign attacks.
//!
//! * No panic path: no function of the crate, of `glitchshield` or of
//!   the firmware transfers control to the panic machinery of `core`.
//!   The call graph is read from the machine code. The software hash of
//!   the firmware is the exception: its bounds checks are still there.
//! * No decision on one branch: every conditional branch that a run
//!   executes in the fault window is inverted, one at a time. A decision
//!   that the compiler folded into one branch is an attack success here.
//!   These trials are a subset of fault model c (the bit that inverts a
//!   condition is one bit of the instruction); they are reported apart
//!   and, unlike the rest of model c, no baseline tolerates one.

use crate::campaign::{Injection, Outcome, run};
use crate::cpu::{self, Arch, Fault, Machine, Op, Site};
use crate::elf::{Image, Symbol};
use crate::thumb::{self, TOp};
use crate::window::Window;

// --- panic paths -----------------------------------------------------------

/// The addresses that the code of `function` transfers control to with a
/// direct jump, branch or call. A linear sweep, over the literal pools
/// that the image declares: one of their words read as a branch is a
/// target that the code never has (half of `GsBool`'s constants are the
/// encoding of a Thumb conditional branch).
fn targets(image: &Image, function: &Symbol) -> Vec<u32> {
    let base = function.addr.wrapping_sub(crate::abi::FLASH_BASE) as usize;
    let Some(code) = image.flash.bytes.get(base..base + function.size as usize) else {
        return Vec::new();
    };
    let half = |at: usize| -> u32 {
        code.get(at..at + 2)
            .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as u32)
    };
    let mut targets = Vec::new();
    let mut at = 0;
    // RV32: the register and the value of the last `auipc`.
    let mut upper: Option<(u8, u32)> = None;
    while at + 2 <= code.len() {
        let pc = function.addr + at as u32;
        if image
            .pools
            .iter()
            .any(|(start, end)| (*start..*end).contains(&pc))
        {
            at += 2;
            continue;
        }
        let low = half(at);
        let len = image.arch.insn_len(low) as usize;
        let raw = if len == 4 {
            low | half(at + 2) << 16
        } else {
            low
        };
        match image.arch {
            Arch::Riscv32 => {
                let insn = cpu::decode(raw);
                let imm = insn.imm as u32;
                match insn.op {
                    Op::Jal | Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => {
                        targets.push(pc.wrapping_add(imm));
                    }
                    Op::Jalr => {
                        if let Some((reg, value)) = upper
                            && reg == insn.rs1
                        {
                            targets.push(value.wrapping_add(imm) & !1);
                        }
                    }
                    _ => {}
                }
                upper = (insn.op == Op::Auipc).then(|| (insn.rd, pc.wrapping_add(imm)));
            }
            Arch::Thumbv6m => {
                let insn = thumb::decode(raw);
                if matches!(insn.op, TOp::Bl | TOp::B | TOp::BCond) {
                    targets.push(pc.wrapping_add(insn.imm));
                }
            }
        }
        at += len;
    }
    targets
}

/// A function of `core`, by its demangled name: a path in `core`, or the
/// implementation of a trait of `core` for a primitive type.
fn is_core(name: &str) -> bool {
    if name.starts_with("core::") || name.starts_with("<core::") {
        return true;
    }
    name.strip_prefix('<')
        .and_then(|rest| rest.split_once(" as "))
        .is_some_and(|(this, path)| !this.contains("::") && path.starts_with("core::"))
}

/// A sequence of instructions that the compiler moved out of several
/// functions (opt-level z): it belongs to its callers.
fn is_outlined(name: &str) -> bool {
    name.starts_with("OUTLINED_FUNCTION_")
}

/// Where panics start and end: `core::panicking`, and the handler.
fn is_panic(name: &str) -> bool {
    name.starts_with("core::panicking::") || name.contains("rust_begin_unwind")
}

/// The functions of `image` that are not the panic machinery and jump or
/// call into it, each with the function it reaches. The machinery is
/// `core::panicking`, the panic handler, and every function of `core`
/// that reaches one of them directly or through another one. An outlined
/// sequence that reaches it counts as part of it: its callers are the
/// ones reported.
pub fn panic_callers(image: &Image) -> Vec<(String, String)> {
    let symbols = &image.symbols;
    let edges: Vec<Vec<usize>> = symbols
        .iter()
        .map(|function| {
            let mut callees: Vec<usize> = targets(image, function)
                .into_iter()
                .filter_map(|target| {
                    let index = symbols
                        .partition_point(|s| s.addr <= target)
                        .checked_sub(1)?;
                    let symbol = &symbols[index];
                    // a jump inside the function is not a call
                    (target - symbol.addr < symbol.size && symbol.addr != function.addr)
                        .then_some(index)
                })
                .collect();
            callees.sort_unstable();
            callees.dedup();
            callees
        })
        .collect();

    let mut machinery: Vec<bool> = symbols.iter().map(|s| is_panic(&s.name)).collect();
    loop {
        let mut grown = false;
        for (index, symbol) in symbols.iter().enumerate() {
            let carrier = is_core(&symbol.name) || is_outlined(&symbol.name);
            if !machinery[index] && carrier && edges[index].iter().any(|c| machinery[*c]) {
                machinery[index] = true;
                grown = true;
            }
        }
        if !grown {
            break;
        }
    }

    let mut callers = Vec::new();
    for (index, symbol) in symbols.iter().enumerate() {
        if machinery[index] {
            continue;
        }
        for callee in edges[index].iter().filter(|c| machinery[**c]) {
            callers.push((symbol.name.clone(), symbols[*callee].name.clone()));
        }
    }
    callers
}

/// The software hash of the firmware, where a panic path is tolerated:
/// `purecrypto`, and the two methods of the platform that it is inlined
/// into.
pub fn is_software_hash(function: &str) -> bool {
    function.contains("purecrypto::")
        || function.ends_with(" as vanadium_rs::platform::Platform>::sha256")
        || function.ends_with(" as vanadium_rs::platform::Platform>::hmac_sha256")
}

/// The check of one image. `Ok`: what to print. `Err`: a function that
/// must not have a panic path has one.
pub fn check_panics(image: &Image) -> Result<String, String> {
    let callers = panic_callers(image);
    let (hash, others): (Vec<_>, Vec<_>) = callers
        .iter()
        .partition(|(caller, _)| is_software_hash(caller));
    if let Some((caller, callee)) = others.first() {
        return Err(format!(
            "a panic path: {caller} reaches {callee} ({} such functions)",
            others.len()
        ));
    }
    Ok(if hash.is_empty() {
        "no panic path".to_string()
    } else {
        let mut names: Vec<&str> = hash.iter().map(|(caller, _)| caller.as_str()).collect();
        names.dedup();
        format!(
            "no panic path outside the software hash ({} of its functions have one)",
            names.len()
        )
    })
}

// --- decisions on one branch -------------------------------------------------

/// The bit of the instruction `raw` whose flip inverts its condition, if
/// it is a conditional branch.
pub fn inversion_bit(arch: Arch, raw: u32) -> Option<u8> {
    match arch {
        Arch::Riscv32 => {
            let insn = cpu::decode(raw);
            let branch = matches!(
                insn.op,
                Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu
            );
            // funct3 bit 0 of a branch; c.beqz / c.bnez differ in bit 13
            branch.then_some(if insn.len == 4 { 12 } else { 13 })
        }
        Arch::Thumbv6m => {
            let insn = thumb::decode(raw);
            // the low bit of the condition; 14 and 15 are not conditions
            (insn.op == TOp::BCond && insn.rd < 14).then_some(8)
        }
    }
}

/// What inverting each conditional branch of a run gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inversions {
    /// Branches inverted: one trial each.
    pub trials: u64,
    pub detected: u64,
    pub no_effect: u64,
    /// Crashes and runs that do not end.
    pub crash: u64,
    /// The inversions that reach the attacker's goal.
    pub successes: Vec<Site>,
}

impl Inversions {
    pub fn add(&mut self, other: Inversions) {
        self.trials += other.trials;
        self.detected += other.detected;
        self.no_effect += other.no_effect;
        self.crash += other.crash;
        self.successes.extend(other.successes);
    }
}

/// Inverts, one at a time, every conditional branch that the fault-free
/// run `trace` executes at a step of `window`, from the reset state
/// `boot`.
pub fn invert_branches(
    image: &Image,
    boot: &Machine,
    trace: &[Site],
    window: &Window,
    step_limit: u64,
) -> Inversions {
    let mut inversions = Inversions::default();
    let mut machine = boot.clone();
    for (step, site) in trace.iter().enumerate() {
        let Some(bit) = inversion_bit(image.arch, site.raw).filter(|_| window.contains(step))
        else {
            continue;
        };
        machine.restore(boot);
        let injection = Injection {
            step: step as u64,
            fault: Fault::FlipInsn(bit),
        };
        let mut sites = [Site::default(); 2];
        inversions.trials += 1;
        match run(&mut machine, image, &[injection], step_limit, &mut sites) {
            Outcome::Success(_) => inversions.successes.push(*site),
            Outcome::Detected(_) => inversions.detected += 1,
            Outcome::NoEffect => inversions.no_effect += 1,
            Outcome::Crash | Outcome::Timeout => inversions.crash += 1,
        }
    }
    inversions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{FLASH_BASE, FLASH_SIZE, RAM_SIZE};
    use crate::cpu::Flash;

    /// An image made of `code` and of the functions `(name, offset, size)`.
    fn image(arch: Arch, code: &[u8], functions: &[(&str, u32, u32)]) -> Image {
        let mut bytes = vec![0u8; FLASH_SIZE as usize];
        bytes[..code.len()].copy_from_slice(code);
        Image {
            arch,
            entry: FLASH_BASE,
            reset_sp: 0,
            flash: Flash { bytes },
            ram: vec![0; RAM_SIZE as usize],
            symbols: functions
                .iter()
                .map(|(name, offset, size)| Symbol {
                    addr: FLASH_BASE + offset,
                    size: *size,
                    name: name.to_string(),
                })
                .collect(),
            objects: Vec::new(),
            pools: Vec::new(),
            sections: Vec::new(),
        }
    }

    /// `jal ra, offset`.
    fn jal(offset: i32) -> u32 {
        let o = offset as u32;
        (o >> 20 & 1) << 31
            | (o >> 1 & 0x3FF) << 21
            | (o >> 11 & 1) << 20
            | (o >> 12 & 0xFF) << 12
            | 1 << 7
            | 0x6F
    }

    const NOP: u32 = 0x0000_0013;
    const RET: u32 = 0x0000_8067;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    const FUNCTIONS: [(&str, u32, u32); 6] = [
        ("vanadium_rs::merkle::clean", 0, 8),
        ("purecrypto::hash::sha256::State256::update", 8, 8),
        ("OUTLINED_FUNCTION_3", 16, 8),
        ("core::panicking::panic_fmt", 24, 8),
        ("vanadium_rs::merkle::dirty", 32, 12),
        ("<u32 as core::fmt::Display>::fmt", 44, 8),
    ];

    #[test]
    fn calls_into_the_panic_machinery_are_found() {
        let code = words(&[
            // clean: calls the hash, which is not the machinery
            jal(8),
            RET,
            // update: calls the outlined sequence
            jal(8),
            RET,
            // the outlined sequence: jumps to panic_fmt
            jal(8),
            RET,
            // panic_fmt
            NOP,
            RET,
            // dirty: auipc ra, 0 ; jalr ra, -16(ra) -> the outlined sequence
            0x0000_0097,
            0xFF00_80E7,
            RET,
            // fmt: a function of core that does not panic
            NOP,
            RET,
        ]);
        let image = image(Arch::Riscv32, &code, &FUNCTIONS);
        let callers = panic_callers(&image);
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(
            callers,
            [
                pair(FUNCTIONS[1].0, FUNCTIONS[2].0),
                pair(FUNCTIONS[4].0, FUNCTIONS[2].0),
            ]
        );
        let error = check_panics(&image).unwrap_err();
        assert!(error.contains("vanadium_rs::merkle::dirty"), "{error}");

        // without the call of `dirty`, what is left is the hash
        let mut code = code;
        code[32..40].copy_from_slice(&words(&[NOP, NOP]));
        let image = self::image(Arch::Riscv32, &code, &FUNCTIONS);
        let line = check_panics(&image).unwrap();
        assert!(line.contains("outside the software hash (1 of"), "{line}");
    }

    #[test]
    fn thumb_calls_are_found() {
        // clean: bl +8 (to update) ; update: bl +8 ; fail: b +4 ; panic_fmt
        let halves: [u16; 14] = [
            0xF000, 0xF802, 0x4770, 0x46C0, // bl 0x8 ; bx lr ; nop
            0xF000, 0xF802, 0x4770, 0x46C0, // bl 0x10 ; bx lr ; nop
            0xE002, 0x4770, 0x46C0, 0x46C0, // b 0x18 ; bx lr ; nop ; nop
            0x4770, 0x46C0, // bx lr ; nop
        ];
        let code: Vec<u8> = halves.iter().flat_map(|half| half.to_le_bytes()).collect();
        let image = image(Arch::Thumbv6m, &code, &FUNCTIONS[..4]);
        let callers = panic_callers(&image);
        assert_eq!(callers.len(), 1, "{callers:?}");
        assert_eq!(callers[0].0, FUNCTIONS[1].0);
        assert_eq!(callers[0].1, FUNCTIONS[2].0);
        assert!(check_panics(&image).is_ok());
    }

    /// A word of a literal pool that reads as a branch is not one:
    /// `0xF692D88C`, a constant of `GsBool`, has `bhi` in its low half.
    #[test]
    fn a_literal_pool_is_not_code() {
        // clean: bx lr ; nop ; the pool ; update, OUTLINED: bx lr ; nop ...
        let halves: [u16; 14] = [
            0x4770, 0x46C0, 0xD808, 0xF692, // bx lr ; nop ; bhi 0x18 ; ...
            0x4770, 0x46C0, 0x4770, 0x46C0, //
            0x4770, 0x46C0, 0x4770, 0x46C0, //
            0x4770, 0x46C0, // panic_fmt, at 0x18
        ];
        let code: Vec<u8> = halves.iter().flat_map(|half| half.to_le_bytes()).collect();
        let mut image = image(Arch::Thumbv6m, &code, &FUNCTIONS[..4]);
        // read as code, the pool is a branch of `clean` into the panic
        let callers = panic_callers(&image);
        assert_eq!(callers.len(), 1, "{callers:?}");
        assert_eq!(callers[0].0, FUNCTIONS[0].0);
        assert!(check_panics(&image).is_err());
        // declared, it is skipped
        image.pools = vec![(FLASH_BASE + 4, FLASH_BASE + 8)];
        assert!(panic_callers(&image).is_empty());
        assert_eq!(check_panics(&image).unwrap(), "no panic path");
    }

    #[test]
    fn who_is_core_and_who_is_the_hash() {
        assert!(is_core("core::slice::index::slice_index_fail"));
        assert!(is_core("<core::fmt::Formatter>::pad_integral"));
        assert!(is_core("<u32 as core::fmt::Display>::fmt"));
        assert!(!is_core(
            "<glitchshield::secbytes::SecBytes<32> as core::convert::From<&[u8; 32]>>::from"
        ));
        assert!(!is_core("<vanadium_rs::proof::Proof>::new"));
        assert!(is_panic("__rustc::rust_begin_unwind"));
        assert!(is_software_hash(
            "<purecrypto::hash::sha256::State256>::update"
        ));
        assert!(is_software_hash(
            "<vanadium_campaign_firmware::platform::Soft as vanadium_rs::platform::Platform>::sha256"
        ));
        assert!(!is_software_hash("<vanadium_rs::merkle::MerkleTree>::new"));
    }

    #[test]
    fn the_bit_that_inverts_a_condition() {
        use crate::cpu::disasm;
        let rv = Arch::Riscv32;
        // beq a0, a1, +8 <-> bne
        let beq = 0x00B5_0463;
        assert_eq!(inversion_bit(rv, beq), Some(12));
        assert!(disasm(beq, 0).starts_with("beq "));
        assert!(disasm(beq ^ 1 << 12, 0).starts_with("bne "));
        // bltu <-> bgeu
        let bltu = 0x00B5_6463;
        assert!(disasm(bltu, 0).starts_with("bltu "));
        assert!(disasm(bltu ^ 1 << 12, 0).starts_with("bgeu "));
        // c.beqz a0, +4 <-> c.bnez
        let cbeqz = 0xC111;
        assert_eq!(inversion_bit(rv, cbeqz), Some(13));
        assert!(disasm(cbeqz, 0).starts_with("c.beq "));
        assert!(disasm(cbeqz ^ 1 << 13, 0).starts_with("c.bne "));
        // not branches
        assert_eq!(inversion_bit(rv, NOP), None);
        assert_eq!(inversion_bit(rv, jal(8)), None);

        let thumb = Arch::Thumbv6m;
        // beq <-> bne, bhi <-> bls; b and udf/svc are not conditions
        assert_eq!(inversion_bit(thumb, 0xD001), Some(8));
        assert!(thumb::disasm(0xD001, 0).starts_with("beq"));
        assert!(thumb::disasm(0xD101, 0).starts_with("bne"));
        assert_eq!(inversion_bit(thumb, 0xD801), Some(8));
        assert_eq!(inversion_bit(thumb, 0xE001), None);
        assert_eq!(inversion_bit(thumb, 0xDE01), None);
        assert_eq!(inversion_bit(thumb, 0xDF01), None);
    }

    /// A program whose decision is one branch, and one that checks twice.
    /// Inverting the one branch that runs reaches the goal only in the
    /// first.
    #[test]
    fn a_decision_on_one_branch_is_found() {
        use crate::abi::{LOCKED_MAGIC, MMIO_STATUS, MMIO_UNLOCK, UNLOCK_MAGIC};
        use crate::cpu::{Policy, action_bit};

        // a0 = 1 means "refuse". The store of the action word is at `yes`.
        //   [bne a0, zero, no]{checks} ; yes: sw a2, 0(a1) ; ecall ; no: sw a4, 0(a3) ; ecall
        let program = |checks: usize| {
            let mut code = Vec::new();
            for index in 0..checks {
                let offset = 4 * (checks - index) as u32 + 8;
                // bne a0, zero, +offset
                code.push(
                    (offset >> 5 & 0x7F) << 25 | 10 << 15 | 1 << 12 | (offset & 0x1E) << 7 | 0x63,
                );
            }
            code.extend([0x00C5_A023, 0x0000_0073, 0x00E6_A023, 0x0000_0073]);
            words(&code)
        };
        for (checks, expected) in [(1, 1), (2, 0)] {
            let image = image(Arch::Riscv32, &program(checks), &[]);
            let policy = Policy {
                forbidden: action_bit(UNLOCK_MAGIC),
                ..Policy::default()
            };
            let mut boot = image.boot([0; crate::abi::INPUT_LEN], policy);
            boot.x[10] = 1;
            boot.x[11] = MMIO_UNLOCK;
            boot.x[12] = UNLOCK_MAGIC;
            boot.x[13] = MMIO_STATUS;
            boot.x[14] = LOCKED_MAGIC;
            // the fault-free run, from the same registers
            let mut machine = boot.clone();
            let mut trace = Vec::new();
            let mut unused = Site::default();
            loop {
                let pc = machine.pc;
                trace.push(Site {
                    pc,
                    raw: machine.fetch(&image.flash).unwrap(),
                });
                if machine.step(&image.flash, None, &mut unused).is_err() {
                    break;
                }
            }
            // the first check is taken: branch, store, ecall
            assert!(machine.locked_reported);
            assert_eq!(trace.len(), 3);
            let window = Window::all(trace.len());
            let limit = crate::campaign::step_limit(trace.len());
            let inversions = invert_branches(&image, &boot, &trace, &window, limit);
            assert_eq!(inversions.trials, 1);
            // inverted, it falls into the store of the action word, or into
            // the second check
            assert_eq!(inversions.successes.len(), expected, "{checks} checks");
            assert_eq!(inversions.no_effect, 1 - expected as u64);
            // outside the window nothing is inverted
            let none = Window::new(&vec![false; trace.len()]);
            assert_eq!(
                invert_branches(&image, &boot, &trace, &none, limit).trials,
                0
            );
        }
    }
}
