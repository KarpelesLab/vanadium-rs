// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/tests_cost.rs: the image has data objects; the gated image is one of this campaign
//! The cost profiler on small hand-assembled programs whose stack depth,
//! call tree and instruction counts are known by construction, for both
//! instruction sets; the Cortex-M0 cycle table; the tolerance of the gate.

use std::collections::BTreeMap;

use crate::Config;
use crate::abi::*;
use crate::cost::{ConfigCost, FnCost, ImageCost, InputCost, Metric, Profile, Profiler, gate};
use crate::cpu::{Arch, Flash, Policy, Stop};
use crate::elf::{Image, Section, Symbol};
use crate::scenario::Role;
use crate::thumb;

const STACK_TOP: u32 = RAM_BASE + RAM_SIZE;

/// An image made of `code` at the start of the flash and of the symbols
/// `(name, offset, size)`.
fn image(arch: Arch, code: &[u8], symbols: &[(&str, u32, u32)]) -> Image {
    let mut bytes = vec![0u8; FLASH_SIZE as usize];
    bytes[..code.len()].copy_from_slice(code);
    Image {
        arch,
        entry: FLASH_BASE,
        reset_sp: STACK_TOP,
        flash: Flash { bytes },
        ram: vec![0; RAM_SIZE as usize],
        symbols: symbols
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

fn profile(image: &Image) -> Profile {
    let profile = Profiler::new(image).run([0; INPUT_LEN], Policy::default(), 10_000);
    assert_eq!(profile.stop, Stop::Exit);
    assert!(!profile.psp_used);
    profile
}

fn cost(calls: u64, exclusive: u64, inclusive: u64, stack: u32) -> FnCost {
    FnCost {
        calls,
        exclusive,
        inclusive,
        stack,
    }
}

// --- RV32 -------------------------------------------------------------------

const ZERO: u32 = 0;
const RA: u32 = 1;
const SP: u32 = 2;
const A0: u32 = 10;
const ECALL: u32 = 0x0000_0073;
/// `jalr zero, 0(ra)`
const RET: u32 = 0x0000_8067;
const NOP: u32 = 0x0000_0013;

fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32) & 0xFFF) << 20 | rs1 << 15 | rd << 7 | 0x13
}

fn lw(rd: u32, imm: u32, rs1: u32) -> u32 {
    imm << 20 | rs1 << 15 | 2 << 12 | rd << 7 | 0x03
}

fn sw(rs2: u32, imm: u32, rs1: u32) -> u32 {
    (imm >> 5) << 25 | rs2 << 20 | rs1 << 15 | 2 << 12 | (imm & 31) << 7 | 0x23
}

/// `jal rd, .+offset`
fn jal(rd: u32, offset: i32) -> u32 {
    let o = offset as u32;
    ((o >> 20) & 1) << 31
        | ((o >> 1) & 0x3FF) << 21
        | ((o >> 11) & 1) << 20
        | ((o >> 12) & 0xFF) << 12
        | rd << 7
        | 0x6F
}

/// `beq rs1, rs2, .+offset`
fn beq(rs1: u32, rs2: u32, offset: i32) -> u32 {
    let o = offset as u32;
    ((o >> 12) & 1) << 31
        | ((o >> 5) & 0x3F) << 25
        | rs2 << 20
        | rs1 << 15
        | ((o >> 1) & 0xF) << 8
        | ((o >> 11) & 1) << 7
        | 0x63
}

/// `lui sp, 0x80002`: the stack pointer at the top of the RAM.
const SET_SP: u32 = 0x8000_2137;

fn rv_image(words: &[u32], symbols: &[(&str, u32, u32)]) -> Image {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    image(Arch::Riscv32, &code, symbols)
}

/// `_start` calls `f` twice; `f` saves `ra` in a 16-byte frame, calls
/// `g` (32-byte frame, stores at its bottom) and leaves with a tail call
/// to `h` (8-byte frame, nothing stored).
fn rv_calls() -> Image {
    rv_image(
        &[
            // _start
            SET_SP,       // 0x00
            jal(RA, 0xC), // 0x04 -> f
            jal(RA, 0x8), // 0x08 -> f
            ECALL,        // 0x0c
            // f
            addi(SP, SP, -16), // 0x10
            sw(RA, 12, SP),    // 0x14
            jal(RA, 0x18),     // 0x18 -> g
            lw(RA, 12, SP),    // 0x1c
            addi(SP, SP, 16),  // 0x20
            jal(ZERO, 0x1C),   // 0x24 -> h, a tail call
            NOP,               // 0x28
            NOP,               // 0x2c
            // g
            addi(SP, SP, -32), // 0x30
            sw(ZERO, 0, SP),   // 0x34
            addi(SP, SP, 32),  // 0x38
            RET,               // 0x3c
            // h
            addi(SP, SP, -8), // 0x40
            addi(SP, SP, 8),  // 0x44
            RET,              // 0x48
        ],
        &[
            ("_start", 0x00, 0x10),
            ("f", 0x10, 0x20),
            ("g", 0x30, 0x10),
            ("h", 0x40, 0x0C),
        ],
    )
}

#[test]
fn rv32_stack_and_attribution() {
    let profile = profile(&rv_calls());
    assert_eq!(profile.steps, 30);
    assert_eq!(profile.cycles, 0, "no cycle model for RV32");
    // f's frame and g's below it; h's 8 bytes come after f's are released
    assert_eq!(profile.stack, 48);
    // g stores at the very bottom of its frame
    assert_eq!(profile.painted, 48);
    assert_eq!(
        profile.functions,
        [
            // the whole run is inside _start
            cost(1, 4, 30, 48),
            // f: 6 of its own, twice; g and the tail-called h are its callees
            cost(2, 12, 26, 48),
            cost(2, 8, 8, 32),
            cost(2, 6, 6, 8),
            // nothing outside the symbols
            cost(0, 0, 0, 0),
        ]
    );
}

#[test]
fn rv32_reserved_but_not_written() {
    // h reserves 8 bytes and writes nothing: the stack pointer says 8,
    // the painted area says 0
    let image = rv_image(
        &[
            SET_SP,
            jal(RA, 8),
            ECALL,
            addi(SP, SP, -8),
            addi(SP, SP, 8),
            RET,
        ],
        &[("_start", 0, 12), ("h", 12, 12)],
    );
    let profile = profile(&image);
    assert_eq!((profile.stack, profile.painted), (8, 0));
    assert_eq!(profile.functions[1], cost(1, 3, 3, 8));
}

#[test]
fn rv32_recursion_is_counted_once() {
    // r(n): if n != 0 { r(n - 1) }, with a 16-byte frame; called with 3
    let image = rv_image(
        &[
            SET_SP,            // 0x00
            addi(A0, ZERO, 3), // 0x04
            jal(RA, 8),        // 0x08 -> r
            ECALL,             // 0x0c
            // r
            addi(SP, SP, -16),  // 0x10
            sw(RA, 12, SP),     // 0x14
            beq(A0, ZERO, 0xC), // 0x18 -> 0x24
            addi(A0, A0, -1),   // 0x1c
            jal(RA, -0x10),     // 0x20 -> r
            lw(RA, 12, SP),     // 0x24
            addi(SP, SP, 16),   // 0x28
            RET,                // 0x2c
        ],
        &[("_start", 0, 0x10), ("r", 0x10, 0x20)],
    );
    let profile = profile(&image);
    assert_eq!(profile.steps, 34);
    assert_eq!(profile.stack, 64);
    // four activations, 8 + 8 + 8 + 6 instructions, 4 frames deep; the
    // inner activations are not added again to the inclusive count
    assert_eq!(profile.functions[1], cost(4, 30, 30, 64));
    assert_eq!(profile.functions[0], cost(1, 4, 34, 64));
}

#[test]
fn code_outside_every_symbol() {
    // the same program with no symbol for g and h: their instructions
    // are in the last entry, f's inclusive count still covers them
    let mut image = rv_calls();
    image.symbols.truncate(2);
    let profile = profile(&image);
    assert_eq!(profile.functions[1], cost(2, 12, 26, 48));
    assert_eq!(profile.functions[2].exclusive, 14);
    assert_eq!(profile.stack, 48);
}

// --- Thumb ------------------------------------------------------------------

/// `bl .+offset` (a small forward offset), as two halfwords.
fn bl(offset: u32) -> [u16; 2] {
    let o = offset - 4;
    assert!(o < 1 << 12);
    [0xF000, 0xF800 | (o >> 1) as u16]
}

fn thumb_image(halfwords: &[u16], symbols: &[(&str, u32, u32)]) -> Image {
    let code: Vec<u8> = halfwords.iter().flat_map(|h| h.to_le_bytes()).collect();
    image(Arch::Thumbv6m, &code, symbols)
}

/// The Thumb twin of [`rv_calls`]: `f` pushes two registers and reserves
/// 8 bytes, `g` reserves 16 and stores at the bottom, `h` (tail-called)
/// pushes `lr` and returns with `pop {pc}`.
fn thumb_calls() -> Image {
    let [a, b] = bl(0x0C);
    let [c, d] = bl(0x08);
    let [e, f] = bl(0x10);
    thumb_image(
        &[
            // _start
            a, b, // 0x00 bl f
            c, d,      // 0x04 bl f
            0xDF00, // 0x08 svc 0
            0xBF00, // 0x0a nop
            // f
            0xB510, // 0x0c push {r4, lr}
            0xB082, // 0x0e sub sp, #8
            e, f,      // 0x10 bl g
            0xB002, // 0x14 add sp, #8
            0xBC10, // 0x16 pop {r4}
            0xBC02, // 0x18 pop {r1}
            0x468E, // 0x1a mov lr, r1
            0xE004, // 0x1c b h, a tail call
            0xBF00, // 0x1e nop
            // g
            0xB084, // 0x20 sub sp, #16
            0x9000, // 0x22 str r0, [sp]
            0xB004, // 0x24 add sp, #16
            0x4770, // 0x26 bx lr
            // h
            0xB500, // 0x28 push {lr}
            0xBD00, // 0x2a pop {pc}
        ],
        &[
            ("_start", 0x00, 0x0C),
            ("f", 0x0C, 0x14),
            ("g", 0x20, 0x08),
            ("h", 0x28, 0x04),
        ],
    )
}

#[test]
fn thumb_stack_and_attribution() {
    let image = thumb_calls();
    assert_eq!(thumb::disasm(0x468E, 0), "mov lr, r1");
    assert_eq!(thumb::disasm(0xE004, FLASH_BASE + 0x1C), "b 0x20000028");
    let profile = profile(&image);
    assert_eq!(profile.steps, 31);
    // f: 8 pushed + 8 reserved, g: 16 below; h's 4 come after
    assert_eq!(profile.stack, 32);
    assert_eq!(profile.painted, 32);
    assert_eq!(
        profile.functions,
        [
            cost(1, 3, 31, 32),
            cost(2, 16, 28, 32),
            cost(2, 8, 8, 16),
            cost(2, 4, 4, 4),
            cost(0, 0, 0, 0),
        ]
    );
    // per call of f: bl 4; push {r4, lr} 3, sub 1, bl 4, add 1, pop 2,
    // pop 2, mov 1, b 3 = 17; g: sub 1, str 2, add 1, bx 3 = 7; h:
    // push {lr} 2, pop {pc} 5 = 7. The final svc is not counted.
    assert_eq!(profile.cycles, 2 * (4 + 17 + 7 + 7));
    assert_eq!(profile.muls, 0);
}

#[test]
fn cortex_m0_cycle_table() {
    let cycles = |halfword: u32, taken: bool| thumb::cycles_m0(&thumb::decode(halfword), taken);
    for (raw, taken, expected, what) in [
        (0x1840, false, 1, "adds r0, r0, r1"),
        (0x2001, false, 1, "movs r0, #1"),
        (0x4288, false, 1, "cmp r0, r1"),
        (0x0040, false, 1, "lsls r0, r0, #1"),
        (0xB2C0, false, 1, "uxtb r0, r0"),
        (0x4348, false, 1, "muls r0, r1, r0"),
        (0x4770, false, 3, "bx lr"),
        (0x4780, false, 3, "blx r0"),
        (0x4687, false, 3, "mov pc, r0"),
        (0x4487, false, 3, "add pc, r0"),
        (0x4686, false, 1, "mov lr, r0"),
        (0x6800, false, 2, "ldr r0, [r0]"),
        (0x4800, false, 2, "ldr r0, [pc, #0]"),
        (0x9800, false, 2, "ldr r0, [sp]"),
        (0x7008, false, 2, "strb r0, [r1]"),
        (0x5E08, false, 2, "ldrsh r0, [r1, r0]"),
        (0xB500, false, 2, "push {lr}"),
        (0xB5F0, false, 6, "push {r4, r5, r6, r7, lr}"),
        (0xBC10, false, 2, "pop {r4}"),
        (0xBD00, false, 5, "pop {pc}"),
        (0xBDF0, false, 9, "pop {r4, r5, r6, r7, pc}"),
        (0xC007, false, 4, "stm r0!, {r0, r1, r2}"),
        (0xC806, false, 3, "ldm r0!, {r1, r2}"),
        (0xD001, false, 1, "beq, not taken"),
        (0xD001, true, 3, "beq, taken"),
        (0xE7FE, false, 3, "b ."),
        (0xB082, false, 1, "sub sp, #8"),
        (0xA800, false, 1, "add r0, sp, #0"),
        (0xBF00, false, 1, "nop"),
        (0xB672, false, 1, "cpsid i"),
        (0xDF00, false, 0, "svc 0"),
    ] {
        assert_eq!(cycles(raw, taken), expected, "{what}");
    }
    let wide = |h1: u32, h2: u32| thumb::cycles_m0(&thumb::decode(h1 | h2 << 16), false);
    assert_eq!(wide(0xF000, 0xF800), 4, "bl");
    assert_eq!(wide(0xF3EF, 0x8000), 4, "mrs r0, apsr");
    assert_eq!(wide(0xF380, 0x8800), 4, "msr apsr, r0");
    assert_eq!(wide(0xF3BF, 0x8F6F), 4, "isb");
}

// --- sizes, gate --------------------------------------------------------------

#[test]
fn section_sizes_by_region() {
    let mut image = thumb_calls();
    let section = |name: &str, addr: u32, size: u32, nobits: bool| Section {
        name: name.to_string(),
        addr,
        size,
        nobits,
    };
    image.sections = vec![
        section(".vector_table", FLASH_BASE, 64, false),
        section(".text", FLASH_BASE + 64, 300, false),
        section(".rodata", FLASH_BASE + 364, 20, false),
        section(".data", RAM_BASE, 8, false),
        section(".bss", RAM_BASE + 8, 12, true),
    ];
    assert_eq!(crate::cost::section_sizes(&image), [300, 20, 64, 8, 12]);
    // the painted area starts after .bss: a store just above it is seen
    let profile = profile(&image);
    assert_eq!(profile.stack, 32);
}

#[test]
fn tolerance_of_the_gate() {
    // sizes: 2 %, and at least 16 bytes
    assert_eq!(Metric::Text.allowed(100), 116);
    assert_eq!(Metric::Stack.allowed(32), 48);
    assert_eq!(Metric::Ram.allowed(0), 16);
    assert_eq!(Metric::Text.allowed(4000), 4080);
    // time: 2 %
    assert_eq!(Metric::Insns.allowed(1000), 1020);
    assert_eq!(Metric::Cycles.allowed(49), 49);
    assert!(!Metric::Cycles.applies(Arch::Riscv32));
    assert!(Metric::Cycles.applies(Arch::Thumbv6m));
}

fn measured(text: u32, stack: u32, insns: u64) -> Vec<ConfigCost> {
    vec![ConfigCost {
        config: Config::parse("s").unwrap(),
        images: vec![ImageCost {
            name: "verify_protected",
            role: Role::Protected,
            scenario: 0,
            text,
            rodata: 0,
            vectors: 0,
            data: 0,
            bss: 0,
            inputs: vec![InputCost {
                input: [0; INPUT_LEN],
                honest: false,
                insns,
                cycles: 0,
                muls: 0,
                stack,
                painted: stack,
            }],
            functions: Vec::new(),
        }],
    }]
}

#[test]
fn gate_against_a_baseline() {
    let baseline: BTreeMap<String, u64> = [
        ("verify_protected s text", 1000),
        ("verify_protected s ram", 0),
        ("verify_protected s stack", 64),
        ("verify_protected s insns", 500),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let arch = Arch::Riscv32;
    assert!(gate(arch, &measured(1000, 64, 500), &baseline));
    // better, and within the tolerance
    assert!(gate(arch, &measured(900, 48, 400), &baseline));
    assert!(gate(arch, &measured(1020, 80, 510), &baseline));
    // text: +21 bytes is over 2 % and over 16 bytes
    assert!(!gate(arch, &measured(1021, 64, 500), &baseline));
    // stack: +17 bytes
    assert!(!gate(arch, &measured(1000, 81, 500), &baseline));
    // instructions: +2.2 %
    assert!(!gate(arch, &measured(1000, 64, 511), &baseline));
    // a metric without a line fails: the baseline must be refreshed
    let mut partial = baseline.clone();
    partial.remove("verify_protected s stack");
    assert!(!gate(arch, &measured(1000, 64, 500), &partial));
    // on Thumb the cycles are gated too, and have no line here
    assert!(!gate(Arch::Thumbv6m, &measured(1000, 64, 500), &baseline));
}
