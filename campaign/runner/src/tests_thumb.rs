// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/tests_thumb.rs: the inputs are 256 bytes instead of 8; the name of a temporary directory
//! Validation of the ARMv6-M Thumb simulator: encodings cross-checked
//! with two disassemblers, the flag semantics of the architecture manual
//! (ARM DDI 0419), known answers produced by an independent emulator
//! (Unicorn/QEMU, see `tools/thumb_unicorn.py`), the fault hooks.

use crate::abi::*;
use crate::cpu::*;
use crate::thumb::{self, APSR, FLAG_C, FLAG_N, FLAG_V, FLAG_Z, LR, SP, TOp};

const CODE: u32 = FLASH_BASE + 0x1000;
const SVC: u32 = 0xDF00;

fn flash_with(code: &[u32], at: u32) -> Flash {
    let mut bytes = vec![0u8; FLASH_SIZE as usize];
    let mut offset = (at - FLASH_BASE) as usize;
    for word in code {
        let len = thumb::insn_len(*word) as usize;
        bytes[offset..offset + len].copy_from_slice(&word.to_le_bytes()[..len]);
        offset += len;
    }
    Flash { bytes }
}

fn machine(regs: &[(usize, u32)]) -> Machine {
    let mut machine = Machine::new_thumb(
        RAM_BASE + RAM_SIZE,
        CODE | 1,
        &vec![0u8; RAM_SIZE as usize],
        crate::scenario::input(&[1, 2, 3, 9]),
    );
    for (reg, value) in regs {
        machine.x[*reg] = *value;
    }
    machine
}

/// Run `code` (one instruction per word, 16-bit ones in the low half)
/// from `CODE` until `svc`.
fn exec(code: &[u32], regs: &[(usize, u32)]) -> Result<Machine, Stop> {
    let mut code = code.to_vec();
    code.push(SVC);
    let flash = flash_with(&code, CODE);
    let mut machine = machine(regs);
    let mut site = Site::default();
    for _ in 0..10_000 {
        match machine.step(&flash, None, &mut site) {
            Ok(()) => {}
            Err(Stop::Exit) => return Ok(machine),
            Err(stop) => return Err(stop),
        }
    }
    panic!("program did not stop");
}

fn run(code: &[u32], regs: &[(usize, u32)]) -> Machine {
    exec(code, regs).expect("program did not end with svc")
}

/// The four flags as a string, e.g. "nZCv".
fn flags(machine: &Machine) -> String {
    [(FLAG_N, 'n'), (FLAG_Z, 'z'), (FLAG_C, 'c'), (FLAG_V, 'v')]
        .iter()
        .map(|(flag, name)| {
            if machine.x[APSR] & flag != 0 {
                name.to_ascii_uppercase()
            } else {
                *name
            }
        })
        .collect()
}

/// `insn` on `r0` (first operand, destination) and `r1`, with the flags
/// `before`: the result and the flags after.
fn op2(insn: u32, r0: u32, r1: u32, before: u32) -> (u32, String) {
    let m = run(&[insn], &[(0, r0), (1, r1), (APSR, before)]);
    (m.x[0], flags(&m))
}

#[test]
fn known_encodings() {
    // Every line was cross-checked against llvm-objdump 22
    // (--triple=thumbv6m) and GNU objdump 2.4x (-M force-thumb), which
    // print some of them differently: GNU has `negs r0, r1` for
    // `rsbs r0, r1, #0`, `muls r0, r1`, `add r0, pc, #4` for `adr`,
    // `ldmia`/`stmia`, decimal immediates, `nop {14}` for `hint #0xe` and
    // upper-case special registers. Addresses are relative to 0x1000.
    let cases: &[(u32, &str)] = &[
        // shift by immediate, add, subtract, move, compare
        (0x0000, "movs r0, r0"),
        (0x0088, "lsls r0, r1, #0x2"),
        (0x07CA, "lsls r2, r1, #0x1f"),
        (0x0848, "lsrs r0, r1, #0x1"),
        (0x0808, "lsrs r0, r1, #0x20"),
        (0x1008, "asrs r0, r1, #0x20"),
        (0x17E3, "asrs r3, r4, #0x1f"),
        (0x1888, "adds r0, r1, r2"),
        (0x1A88, "subs r0, r1, r2"),
        (0x1DC8, "adds r0, r1, #0x7"),
        (0x1E48, "subs r0, r1, #0x1"),
        (0x20FF, "movs r0, #0xff"),
        (0x2D10, "cmp r5, #0x10"),
        (0x3701, "adds r7, #0x1"),
        (0x3A80, "subs r2, #0x80"),
        // data processing
        (0x4008, "ands r0, r1"),
        (0x4048, "eors r0, r1"),
        (0x4088, "lsls r0, r1"),
        (0x40C8, "lsrs r0, r1"),
        (0x4108, "asrs r0, r1"),
        (0x4148, "adcs r0, r1"),
        (0x4188, "sbcs r0, r1"),
        (0x41C8, "rors r0, r1"),
        (0x4208, "tst r0, r1"),
        (0x4248, "rsbs r0, r1, #0"),
        (0x4288, "cmp r0, r1"),
        (0x42C8, "cmn r0, r1"),
        (0x4308, "orrs r0, r1"),
        (0x4348, "muls r0, r1, r0"),
        (0x4388, "bics r0, r1"),
        (0x43C8, "mvns r0, r1"),
        // high registers, bx, blx
        (0x4440, "add r0, r8"),
        (0x4485, "add sp, r0"),
        (0x446D, "add r5, sp, r5"),
        (0x4487, "add pc, r0"),
        (0x4588, "cmp r8, r1"),
        (0x4578, "cmp r0, pc"),
        (0x4680, "mov r8, r0"),
        (0x46C0, "mov r8, r8"),
        (0x4687, "mov pc, r0"),
        (0x466F, "mov r7, sp"),
        (0x4770, "bx lr"),
        (0x4708, "bx r1"),
        (0x4780, "blx r0"),
        (0x47F0, "blx lr"),
        // loads and stores
        (0x4801, "ldr r0, [pc, #0x4]"),
        (0x4F00, "ldr r7, [pc, #0x0]"),
        (0x5088, "str r0, [r1, r2]"),
        (0x5288, "strh r0, [r1, r2]"),
        (0x5488, "strb r0, [r1, r2]"),
        (0x5688, "ldrsb r0, [r1, r2]"),
        (0x5888, "ldr r0, [r1, r2]"),
        (0x5A88, "ldrh r0, [r1, r2]"),
        (0x5C88, "ldrb r0, [r1, r2]"),
        (0x5E88, "ldrsh r0, [r1, r2]"),
        (0x6008, "str r0, [r1]"),
        (0x67C8, "str r0, [r1, #0x7c]"),
        (0x6848, "ldr r0, [r1, #0x4]"),
        (0x7048, "strb r0, [r1, #0x1]"),
        (0x7FC8, "ldrb r0, [r1, #0x1f]"),
        (0x8048, "strh r0, [r1, #0x2]"),
        (0x8FC8, "ldrh r0, [r1, #0x3e]"),
        (0x9001, "str r0, [sp, #0x4]"),
        (0x9FFF, "ldr r7, [sp, #0x3fc]"),
        (0x9800, "ldr r0, [sp]"),
        // address generation, stack pointer
        (0xA001, "adr r0, #4"),
        (0xAF00, "add r7, sp, #0x0"),
        (0xA902, "add r1, sp, #0x8"),
        (0xB07F, "add sp, #0x1fc"),
        (0xB082, "sub sp, #0x8"),
        // extend, reverse, stack, cps, bkpt, hints
        (0xB208, "sxth r0, r1"),
        (0xB248, "sxtb r0, r1"),
        (0xB288, "uxth r0, r1"),
        (0xB2C8, "uxtb r0, r1"),
        (0xB5F0, "push {r4, r5, r6, r7, lr}"),
        (0xB401, "push {r0}"),
        (0xBDF0, "pop {r4, r5, r6, r7, pc}"),
        (0xBC02, "pop {r1}"),
        (0xB662, "cpsie i"),
        (0xB672, "cpsid i"),
        (0xBA08, "rev r0, r1"),
        (0xBA48, "rev16 r0, r1"),
        (0xBAC8, "revsh r0, r1"),
        (0xBEAB, "bkpt #0xab"),
        (0xBF00, "nop"),
        (0xBF10, "yield"),
        (0xBF20, "wfe"),
        (0xBF30, "wfi"),
        (0xBF40, "sev"),
        (0xBFE0, "hint #0xe"),
        // multiple load and store
        (0xC0FE, "stm r0!, {r1, r2, r3, r4, r5, r6, r7}"),
        (0xC8FE, "ldm r0!, {r1, r2, r3, r4, r5, r6, r7}"),
        (0xC903, "ldm r1, {r0, r1}"),
        // branches
        (0xD0FE, "beq 0x1000"),
        (0xD100, "bne 0x1004"),
        (0xD27F, "bhs 0x1102"),
        (0xD380, "blo 0xf04"),
        (0xD4FF, "bmi 0x1002"),
        (0xD501, "bpl 0x1006"),
        (0xD6FE, "bvs 0x1000"),
        (0xD7FE, "bvc 0x1000"),
        (0xD8FE, "bhi 0x1000"),
        (0xD9FE, "bls 0x1000"),
        (0xDAFE, "bge 0x1000"),
        (0xDBFE, "blt 0x1000"),
        (0xDCFE, "bgt 0x1000"),
        (0xDDFE, "ble 0x1000"),
        (0xDE00, "udf #0x0"),
        (0xDEFF, "udf #0xff"),
        (0xDF00, "svc #0x0"),
        (0xDFAB, "svc #0xab"),
        (0xE7FE, "b 0x1000"),
        (0xE3FF, "b 0x1802"),
        (0xE400, "b 0x804"),
        // 32-bit: second halfword in the high half
        (0xF802_F000, "bl 0x1008"),
        (0xFFFE_F7FF, "bl 0x1000"),
        (0xF800_F400, "bl 0xffc01004"),
        (0xD000_F000, "bl 0xc01004"),
        (0x8000_F3EF, "mrs r0, apsr"),
        (0x8103_F3EF, "mrs r1, xpsr"),
        (0x8205_F3EF, "mrs r2, ipsr"),
        (0x8308_F3EF, "mrs r3, msp"),
        (0x8409_F3EF, "mrs r4, psp"),
        (0x8510_F3EF, "mrs r5, primask"),
        (0x8614_F3EF, "mrs r6, control"),
        (0x8800_F380, "msr apsr, r0"),
        (0x8808_F381, "msr msp, r1"),
        (0x8809_F382, "msr psp, r2"),
        (0x8810_F383, "msr primask, r3"),
        (0x8814_F384, "msr control, r4"),
        (0x8F4F_F3BF, "dsb sy"),
        (0x8F5F_F3BF, "dmb sy"),
        (0x8F6F_F3BF, "isb sy"),
    ];
    for (word, text) in cases {
        assert_eq!(thumb::disasm(*word, 0x1000), *text, "word {word:#x}");
        let expected = if *word & 0xFFFF >= 0xE800 { 4 } else { 2 };
        assert_eq!(thumb::decode(*word).len, expected, "word {word:#x}");
    }
}

#[test]
fn encodings_that_do_not_exist_on_armv6m() {
    let undefined16 = [
        0xB100u32, // cbz
        0xB900,    // cbnz
        0xB300,    // cbz, i = 1
        0xBB00,    // cbnz, i = 1
        0xBF08,    // it eq
        0xBFFF,    // it
        0xB650,    // setend
        0xB660,    // cpsie with no flag
        0xB661,    // cpsie f (no FAULTMASK on ARMv6-M)
        0xB673,    // cpsid if
        0xB600,    // unallocated
        0xB700,    // unallocated
        0xB800,    // unallocated
        0xBA80,    // unallocated (between rev16 and revsh)
        0xB400,    // push with an empty list
        0xBC00,    // pop with an empty list
        0xC000,    // stm with an empty list
        0xC900,    // ldm with an empty list
        0x4701,    // bx with a non-zero should-be-zero field
        0x4784,    // blx with a non-zero should-be-zero field
    ];
    for word in undefined16 {
        let insn = thumb::decode(word);
        assert_eq!((insn.op, insn.len), (TOp::Undefined, 2), "word {word:#x}");
    }
    let undefined32 = [
        (0xF240u32, 0x0001u32), // movw
        (0xFB90, 0xF0F1),       // sdiv
        (0xF000, 0xB800),       // b.w
        (0xF000, 0x8000),       // conditional b.w
        (0xF000, 0xC000),       // blx to ARM code
        (0xE92D, 0x4010),       // push.w
        (0xF8DF, 0x0004),       // ldr.w
        (0xEA40, 0x0001),       // orr.w
        (0xE800, 0x0000),       // first of the 0b11101 prefixes
        (0xF7F0, 0xA000),       // udf.w
        (0xF3BF, 0x8F2F),       // clrex
        (0xF3BF, 0x8F7F),       // unallocated barrier
        (0xF3AF, 0x8000),       // nop.w
        (0xF3EF, 0x8D00),       // mrs sp
        (0xF38F, 0x8800),       // msr from pc
        (0xF390, 0x8800),       // msr, should-be-zero bit set
        (0xF380, 0x8900),       // msr, should-be-zero bit set
        (0xF380, 0x8000),       // msr, should-be-one bit clear
        (0xF3EF, 0x9000),       // mrs, should-be-zero bit set
        (0xFFFF, 0xFFFF),       // all ones
    ];
    for (h1, h2) in undefined32 {
        let insn = thumb::decode(h1 | h2 << 16);
        assert_eq!((insn.op, insn.len), (TOp::Undefined, 4), "{h1:#x} {h2:#x}");
        let stop = exec(&[h1 | h2 << 16], &[]).err().unwrap();
        assert_eq!(stop, Stop::Crash(Crash::Illegal));
    }
    // the instruction length only depends on the first halfword
    for h1 in 0..0x1_0000u32 {
        let len = if h1 >> 11 >= 0b11101 { 4 } else { 2 };
        assert_eq!(thumb::insn_len(h1), len);
        assert_eq!(thumb::decode(h1).len, len);
        assert_eq!(thumb::decode(h1 | 0xFFFF_0000).len, len);
    }
}

#[test]
fn add_sub_flags() {
    // adds r0, r0, r1
    assert_eq!(op2(0x1840, 1, 2, 0), (3, "nzcv".into()));
    assert_eq!(op2(0x1840, 0, 0, 0), (0, "nZcv".into()));
    assert_eq!(op2(0x1840, u32::MAX, 1, 0), (0, "nZCv".into())); // carry out
    // signed overflow
    assert_eq!(op2(0x1840, 0x7FFF_FFFF, 1, 0), (0x8000_0000, "NzcV".into()));
    assert_eq!(op2(0x1840, 0x8000_0000, 0x8000_0000, 0), (0, "nZCV".into()));
    assert_eq!(op2(0x1840, 0x8000_0000, u32::MAX, 0).1, "nzCV");
    assert_eq!(
        op2(0x1840, u32::MAX, u32::MAX, 0),
        (0xFFFF_FFFE, "NzCv".into())
    );
    // the old flags do not matter
    assert_eq!(op2(0x1840, 1, 2, 0xF000_0000), (3, "nzcv".into()));

    // subs r0, r0, r1: C is NOT borrow
    assert_eq!(op2(0x1A40, 5, 3, 0), (2, "nzCv".into()));
    assert_eq!(op2(0x1A40, 3, 3, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x1A40, 3, 5, 0), (0xFFFF_FFFE, "Nzcv".into()));
    assert_eq!(op2(0x1A40, 0, 0, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x1A40, 0x8000_0000, 1, 0), (0x7FFF_FFFF, "nzCV".into()));
    assert_eq!(
        op2(0x1A40, 0x7FFF_FFFF, u32::MAX, 0),
        (0x8000_0000, "NzcV".into())
    );
    assert_eq!(op2(0x1A40, 0, 0x8000_0000, 0), (0x8000_0000, "NzcV".into()));
    assert_eq!(op2(0x1A40, 0, u32::MAX, 0), (1, "nzcv".into()));

    // immediates: adds r0, r1, #7 / subs r0, r1, #1 / adds r0, #255 / subs r0, #255
    assert_eq!(op2(0x1DC8, 0, 0xFFFF_FFF9, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x1E48, 0, 0, 0), (u32::MAX, "Nzcv".into()));
    assert_eq!(op2(0x1E48, 0, 0x8000_0000, 0), (0x7FFF_FFFF, "nzCV".into()));
    assert_eq!(op2(0x30FF, 0x7FFF_FF01, 0, 0), (0x8000_0000, "NzcV".into()));
    assert_eq!(op2(0x38FF, 0xFF, 0, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x38FF, 0xFE, 0, 0), (u32::MAX, "Nzcv".into()));
}

#[test]
fn carry_chain_flags() {
    let c = FLAG_C;
    // adcs r0, r1
    assert_eq!(op2(0x4148, 1, 2, 0), (3, "nzcv".into()));
    assert_eq!(op2(0x4148, 1, 2, c), (4, "nzcv".into()));
    assert_eq!(op2(0x4148, u32::MAX, 0, c), (0, "nZCv".into()));
    assert_eq!(
        op2(0x4148, u32::MAX, u32::MAX, c),
        (u32::MAX, "NzCv".into())
    );
    assert_eq!(op2(0x4148, 0x7FFF_FFFF, 0, c), (0x8000_0000, "NzcV".into()));
    assert_eq!(op2(0x4148, 0x7FFF_FFFF, 0x8000_0000, c), (0, "nZCv".into()));
    assert_eq!(
        op2(0x4148, 0x8000_0000, 0x7FFF_FFFF, 0),
        (u32::MAX, "Nzcv".into())
    );
    // sbcs r0, r1: r0 - r1 - !C
    assert_eq!(op2(0x4188, 5, 3, c), (2, "nzCv".into()));
    assert_eq!(op2(0x4188, 5, 3, 0), (1, "nzCv".into()));
    assert_eq!(op2(0x4188, 3, 3, 0), (u32::MAX, "Nzcv".into()));
    assert_eq!(op2(0x4188, 3, 3, c), (0, "nZCv".into()));
    assert_eq!(op2(0x4188, 0, u32::MAX, 0), (0, "nZcv".into()));
    assert_eq!(op2(0x4188, 0x8000_0000, 0, 0), (0x7FFF_FFFF, "nzCV".into()));
    assert_eq!(op2(0x4188, 0x8000_0000, 1, c), (0x7FFF_FFFF, "nzCV".into()));
    assert_eq!(
        op2(0x4188, 0x7FFF_FFFF, u32::MAX, 0),
        (0x7FFF_FFFF, "nzcv".into())
    );
    assert_eq!(
        op2(0x4188, 0x7FFF_FFFF, u32::MAX, c),
        (0x8000_0000, "NzcV".into())
    );
    // rsbs r0, r1, #0 (neg)
    assert_eq!(op2(0x4248, 9, 0, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x4248, 9, 1, 0), (u32::MAX, "Nzcv".into()));
    assert_eq!(op2(0x4248, 9, 0x8000_0000, 0), (0x8000_0000, "NzcV".into()));
    assert_eq!(op2(0x4248, 9, u32::MAX, c), (1, "nzcv".into()));
}

#[test]
fn compare_flags() {
    // cmp r0, r1 / cmn r0, r1 / cmp r0, #imm / cmp with a high register:
    // the registers are untouched
    assert_eq!(op2(0x4288, 5, 5, 0), (5, "nZCv".into()));
    assert_eq!(op2(0x4288, 4, 5, 0), (4, "Nzcv".into()));
    assert_eq!(op2(0x4288, 6, 5, 0), (6, "nzCv".into()));
    assert_eq!(op2(0x4288, 0x8000_0000, 1, 0).1, "nzCV");
    assert_eq!(op2(0x4288, 0x7FFF_FFFF, 0x8000_0000, 0).1, "NzcV");
    assert_eq!(op2(0x42C8, 1, u32::MAX, 0), (1, "nZCv".into()));
    assert_eq!(op2(0x42C8, 0x7FFF_FFFF, 1, 0).1, "NzcV");
    assert_eq!(op2(0x42C8, 0x8000_0000, 0x8000_0000, 0).1, "nZCV");
    assert_eq!(op2(0x42C8, 1, 2, 0xF000_0000).1, "nzcv");
    assert_eq!(op2(0x2805, 5, 0, 0).1, "nZCv");
    assert_eq!(op2(0x28FF, 0, 0, 0).1, "Nzcv");
    assert_eq!(op2(0x2800, 0, 0, 0).1, "nZCv"); // cmp r0, #0 always sets C
    let m = run(&[0x4588], &[(8, 3), (1, 4)]); // cmp r8, r1
    assert_eq!(flags(&m), "Nzcv");
    let m = run(&[0x4541], &[(8, 4), (1, 4)]); // cmp r1, r8
    assert_eq!(flags(&m), "nZCv");
    // tst r0, r1: N and Z only
    assert_eq!(
        op2(0x4208, 0xF0, 0x0F, FLAG_C | FLAG_V),
        (0xF0, "nZCV".into())
    );
    assert_eq!(op2(0x4208, 0x8000_0000, u32::MAX, 0).1, "Nzcv");
}

#[test]
fn shift_flags() {
    let (c, v) = (FLAG_C, FLAG_V);
    let x = 0x8000_0001;
    // lsls r0, r1, #imm: #0 is `movs` and leaves C alone
    assert_eq!(op2(0x0008, 0, x, c | v), (x, "NzCV".into()));
    assert_eq!(op2(0x0008, 0, 0, 0), (0, "nZcv".into()));
    assert_eq!(op2(0x0048, 0, x, 0), (2, "nzCv".into())); // #1
    assert_eq!(op2(0x07C8, 0, x, c), (0x8000_0000, "Nzcv".into())); // #31
    assert_eq!(op2(0x07C8, 0, 3, 0), (0x8000_0000, "NzCv".into()));
    // lsrs r0, r1, #imm: #0 encodes 32
    assert_eq!(op2(0x0848, 0, x, 0), (0x4000_0000, "nzCv".into())); // #1
    assert_eq!(op2(0x0FC8, 0, x, 0), (1, "nzcv".into())); // #31
    assert_eq!(op2(0x0FC8, 0, 0xC000_0000, 0), (1, "nzCv".into()));
    assert_eq!(op2(0x0808, 0, x, 0), (0, "nZCv".into())); // #32
    assert_eq!(op2(0x0808, 0, 0x7FFF_FFFF, c | v), (0, "nZcV".into()));
    // asrs r0, r1, #imm
    assert_eq!(op2(0x1048, 0, x, 0), (0xC000_0000, "NzCv".into())); // #1
    assert_eq!(op2(0x17C8, 0, x, c), (u32::MAX, "Nzcv".into())); // #31
    assert_eq!(op2(0x17C8, 0, 0x4000_0000, 0), (0, "nZCv".into()));
    assert_eq!(op2(0x1008, 0, x, 0), (u32::MAX, "NzCv".into())); // #32
    assert_eq!(op2(0x1008, 0, 0x7FFF_FFFF, c), (0, "nZcv".into()));

    // by register: the low byte of r1 is the amount
    // lsls r0, r1
    assert_eq!(op2(0x4088, x, 0, c), (x, "NzCv".into())); // 0: C unchanged
    assert_eq!(op2(0x4088, x, 0x100, 0), (x, "Nzcv".into())); // 256 is 0
    assert_eq!(op2(0x4088, x, 1, 0), (2, "nzCv".into()));
    assert_eq!(op2(0x4088, x, 31, c), (0x8000_0000, "Nzcv".into()));
    assert_eq!(op2(0x4088, x, 32, 0), (0, "nZCv".into())); // C = bit 0
    assert_eq!(op2(0x4088, 2, 32, c), (0, "nZcv".into()));
    assert_eq!(op2(0x4088, x, 33, c), (0, "nZcv".into()));
    assert_eq!(op2(0x4088, x, 255, c), (0, "nZcv".into()));
    // lsrs r0, r1
    assert_eq!(op2(0x40C8, x, 0, c), (x, "NzCv".into()));
    assert_eq!(op2(0x40C8, x, 1, 0), (0x4000_0000, "nzCv".into()));
    assert_eq!(op2(0x40C8, x, 31, c), (1, "nzcv".into()));
    assert_eq!(op2(0x40C8, x, 32, 0), (0, "nZCv".into())); // C = bit 31
    assert_eq!(op2(0x40C8, 1, 32, c), (0, "nZcv".into()));
    assert_eq!(op2(0x40C8, x, 33, c), (0, "nZcv".into()));
    assert_eq!(op2(0x40C8, x, 0x120, 0), (0, "nZCv".into())); // 0x20
    // asrs r0, r1
    assert_eq!(op2(0x4108, x, 0, 0), (x, "Nzcv".into()));
    assert_eq!(op2(0x4108, x, 1, 0), (0xC000_0000, "NzCv".into()));
    assert_eq!(op2(0x4108, x, 31, c), (u32::MAX, "Nzcv".into()));
    assert_eq!(op2(0x4108, x, 32, 0), (u32::MAX, "NzCv".into()));
    assert_eq!(op2(0x4108, x, 200, 0), (u32::MAX, "NzCv".into()));
    assert_eq!(op2(0x4108, 0x7FFF_FFFF, 33, c), (0, "nZcv".into()));
    // rors r0, r1
    assert_eq!(op2(0x41C8, x, 0, c), (x, "NzCv".into())); // 0: nothing
    assert_eq!(op2(0x41C8, x, 1, 0), (0xC000_0000, "NzCv".into()));
    assert_eq!(op2(0x41C8, 2, 1, c), (1, "nzcv".into()));
    assert_eq!(op2(0x41C8, x, 31, 0), (3, "nzcv".into()));
    assert_eq!(op2(0x41C8, x, 32, 0), (x, "NzCv".into())); // C = bit 31
    assert_eq!(op2(0x41C8, 1, 32, c), (1, "nzcv".into()));
    assert_eq!(op2(0x41C8, x, 33, 0), (0xC000_0000, "NzCv".into()));
    assert_eq!(op2(0x41C8, 0, 4, c | v), (0, "nZcV".into()));
}

#[test]
fn logic_multiply_move_flags() {
    let (c, v) = (FLAG_C, FLAG_V);
    let all = 0xF000_0000;
    // N and Z from the result, C and V untouched
    assert_eq!(op2(0x4008, 0xF0F0, 0xFF00, c | v), (0xF000, "nzCV".into())); // ands
    assert_eq!(op2(0x4048, 0xFF, 0xFF, 0), (0, "nZcv".into())); // eors
    assert_eq!(op2(0x4308, 0x8000_0000, 1, c), (0x8000_0001, "NzCv".into())); // orrs
    assert_eq!(op2(0x4388, 0xFF, 0x0F, v), (0xF0, "nzcV".into())); // bics
    assert_eq!(op2(0x43C8, 7, 0, 0), (u32::MAX, "Nzcv".into())); // mvns
    assert_eq!(op2(0x43C8, 7, u32::MAX, all), (0, "nZCV".into()));
    // muls r0, r1, r0: low 32 bits, C and V untouched
    assert_eq!(op2(0x4348, 6, 7, c | v), (42, "nzCV".into()));
    assert_eq!(op2(0x4348, 0x1_0000, 0x1_0000, 0), (0, "nZcv".into()));
    assert_eq!(op2(0x4348, u32::MAX, 2, 0), (0xFFFF_FFFE, "Nzcv".into()));
    assert_eq!(
        op2(0x4348, 0x8000_0000, 0x8000_0001, c),
        (0x8000_0000, "NzCv".into())
    );
    assert_eq!(
        op2(0x4348, 0x1234_5678, 0x9ABC_DEF0, 0).0,
        0x1234_5678u32.wrapping_mul(0x9ABC_DEF0)
    );
    // movs r0, #imm
    assert_eq!(op2(0x2000, 9, 0, c | v), (0, "nZCV".into()));
    assert_eq!(op2(0x20FF, 9, 0, all), (0xFF, "nzCV".into()));
    // mov, add with high registers: no flags at all
    let m = run(&[0x4680, 0x4440], &[(0, 0x8000_0000), (APSR, FLAG_Z)]); // mov r8, r0; add r0, r8
    assert_eq!(
        (m.x[8], m.x[0], flags(&m).as_str()),
        (0x8000_0000, 0, "nZcv")
    );
    // add / sub sp, adr, extends, reverses: no flags
    let m = run(
        &[0xB082, 0xA901, 0xB252, 0xBA1B],
        &[(2, 0x80), (3, 0x1122_3344), (APSR, all)],
    );
    assert_eq!(m.x[SP], RAM_BASE + RAM_SIZE - 8);
    assert_eq!(m.x[1], RAM_BASE + RAM_SIZE - 4); // add r1, sp, #4
    assert_eq!(m.x[2], 0xFFFF_FF80); // sxtb
    assert_eq!(m.x[3], 0x4433_2211); // rev
    assert_eq!(flags(&m), "NZCV");
}

#[test]
fn extends_and_reverses() {
    let x = 0x1234_F6F8;
    let one = |insn: u32| run(&[insn], &[(1, x)]).x[0];
    assert_eq!(one(0xB208), 0xFFFF_F6F8); // sxth r0, r1
    assert_eq!(one(0xB248), 0xFFFF_FFF8); // sxtb
    assert_eq!(one(0xB288), 0x0000_F6F8); // uxth
    assert_eq!(one(0xB2C8), 0x0000_00F8); // uxtb
    assert_eq!(one(0xBA08), 0xF8F6_3412); // rev
    assert_eq!(one(0xBA48), 0x3412_F8F6); // rev16
    assert_eq!(one(0xBAC8), 0xFFFF_F8F6); // revsh
    assert_eq!(run(&[0xBAC8], &[(1, 0x0000_807F)]).x[0], 0x0000_7F80);
}

#[test]
fn conditions() {
    // b<cond> over a `movs r0, #1`: r0 stays 0 when the branch is taken
    let taken =
        |cond: u32, apsr: u32| run(&[0xD000 | cond << 8, 0x2001], &[(APSR, apsr)]).x[0] == 0;
    let (n, z, c, v) = (FLAG_N, FLAG_Z, FLAG_C, FLAG_V);
    for apsr in (0..16u32).map(|bits| bits << 28) {
        let (fn_, fz, fc, fv) = (apsr & n != 0, apsr & z != 0, apsr & c != 0, apsr & v != 0);
        let expected = [
            fz,               // eq
            !fz,              // ne
            fc,               // hs
            !fc,              // lo
            fn_,              // mi
            !fn_,             // pl
            fv,               // vs
            !fv,              // vc
            fc && !fz,        // hi
            !fc || fz,        // ls
            fn_ == fv,        // ge
            fn_ != fv,        // lt
            !fz && fn_ == fv, // gt
            fz || fn_ != fv,  // le
        ];
        for (cond, expected) in expected.iter().enumerate() {
            assert_eq!(
                taken(cond as u32, apsr),
                *expected,
                "cond {cond} apsr {apsr:#x}"
            );
        }
    }
    // signed and unsigned compares through cmp
    let after_cmp = |a: u32, b: u32, cond: u32| {
        run(&[0x4288, 0xD000 | cond << 8, 0x2201], &[(0, a), (1, b)]).x[2] == 0
    };
    assert!(after_cmp(1, 2, 3)); // lo
    assert!(after_cmp(u32::MAX, 2, 8)); // hi: unsigned
    assert!(after_cmp(u32::MAX, 2, 11)); // lt: signed
    assert!(after_cmp(0x8000_0000, 1, 11)); // lt with overflow
    assert!(after_cmp(0x7FFF_FFFF, 0x8000_0000, 12)); // gt with overflow
    assert!(after_cmp(7, 7, 13) && after_cmp(7, 7, 10) && after_cmp(7, 7, 9));
}

#[test]
fn loads_and_stores() {
    let ram = RAM_BASE + 0x100;
    // str / ldr with every addressing mode, widths and sign extension
    let m = run(
        &[
            0x6008, // str r0, [r1]
            0x7108, // strb r0, [r1, #4]
            0x80C8, // strh r0, [r1, #6]
            0x508A, // str r2, [r1, r2]
            0x680B, // ldr r3, [r1]
            0x790C, // ldrb r4, [r1, #4]
            0x88CD, // ldrh r5, [r1, #6]
            0x9001, // str r0, [sp, #4]
            0x9E01, // ldr r6, [sp, #4]
            0x588F, // ldr r7, [r1, r2]
        ],
        &[(0, 0x8765_F3F2), (1, ram), (2, 8), (SP, RAM_BASE + 0x800)],
    );
    assert_eq!(
        m.ram[0x100..0x108],
        [0xF2, 0xF3, 0x65, 0x87, 0xF2, 0, 0xF2, 0xF3]
    );
    assert_eq!((m.x[3], m.x[4], m.x[5]), (0x8765_F3F2, 0xF2, 0xF3F2));
    assert_eq!((m.x[6], m.x[7]), (0x8765_F3F2, 8));
    assert_eq!(m.ram[0x804..0x808], [0xF2, 0xF3, 0x65, 0x87]);
    let m = run(
        &[0x5688, 0x5E8B, 0x5C8C, 0x5A8D, 0x548E, 0x528E], // ldrsb, ldrsh, ldrb, ldrh, strb, strh
        &[(1, RAM_BASE), (2, 0x40), (6, 0xAABB)],
    );
    assert_eq!((m.x[0], m.x[3], m.x[4], m.x[5]), (0, 0, 0, 0));
    assert_eq!(m.ram[0x40..0x42], [0xBB, 0xAA]);
    let mut high = machine(&[(1, RAM_BASE), (2, 0x40)]);
    high.ram[0x40..0x42].copy_from_slice(&[0x80, 0xFF]);
    let flash = flash_with(&[0x5688, 0x5E8B, 0x5C8C, 0x5A8D, SVC], CODE);
    let mut site = Site::default();
    while high.step(&flash, None, &mut site).is_ok() {}
    assert_eq!((high.x[0], high.x[3]), (0xFFFF_FF80, 0xFFFF_FF80));
    assert_eq!((high.x[4], high.x[5]), (0x80, 0xFF80));

    // literal load and adr use the word-aligned PC: both instructions of
    // one aligned pair see the same base
    let mut code = vec![0x4802, 0x4902, 0xA201, 0xA301, 0xDF00, 0xBF00];
    code.extend([0x5678, 0x1234, 0xDEF0, 0x9ABC]);
    let flash = flash_with(&code, CODE);
    let mut m = machine(&[]);
    while m.step(&flash, None, &mut site).is_ok() {}
    assert_eq!((m.x[0], m.x[1]), (0x1234_5678, 0x1234_5678));
    assert_eq!((m.x[2], m.x[3]), (CODE + 12, CODE + 12));

    // ARMv6-M has no unaligned access: it faults
    let load = Stop::Crash(Crash::Load);
    let store = Stop::Crash(Crash::Store);
    for offset in 1..4 {
        let regs = [(1, ram + offset), (2, 0)];
        assert_eq!(exec(&[0x6808], &regs).err().unwrap(), load); // ldr
        assert_eq!(exec(&[0x6008], &regs).err().unwrap(), store); // str
        assert_eq!(exec(&[0x5888], &regs).err().unwrap(), load); // ldr reg
        assert_eq!(exec(&[0xC901], &regs).err().unwrap(), load); // ldm
        assert_eq!(exec(&[0xC101], &regs).err().unwrap(), store); // stm
        assert_eq!(exec(&[0x8808], &regs).is_err(), offset != 2); // ldrh
        assert_eq!(exec(&[0x8008], &regs).is_err(), offset != 2); // strh
        assert_eq!(exec(&[0x5E88], &regs).is_err(), offset != 2); // ldrsh
        assert!(exec(&[0x7808, 0x7008, 0x5688], &regs).is_ok()); // bytes
    }
    // out of range, and flash is read-only
    assert_eq!(exec(&[0x6808], &[(1, 0x4000_0000)]).err().unwrap(), load);
    assert_eq!(
        exec(&[0x6808], &[(1, RAM_BASE + RAM_SIZE)]).err().unwrap(),
        load
    );
    assert_eq!(exec(&[0x6008], &[(1, FLASH_BASE)]).err().unwrap(), store);
    assert_eq!(exec(&[0x6808], &[(1, FLASH_BASE)]).map(|m| m.x[0]), Ok(0));
    // the device registers are there
    assert_eq!(run(&[0x7808], &[(1, MMIO_PIN + 3)]).x[0], 9);
}

#[test]
fn stack_and_multiple() {
    let top = RAM_BASE + 0x400;
    // push {r0, r2, lr}: lowest register at the lowest address
    let m = run(&[0xB505], &[(0, 0x11), (2, 0x22), (LR, 0x33), (SP, top)]);
    assert_eq!(m.x[SP], top - 12);
    assert_eq!(
        m.ram[0x3F4..0x400],
        [0x11, 0, 0, 0, 0x22, 0, 0, 0, 0x33, 0, 0, 0]
    );
    // push then pop into other registers
    let m = run(&[0xB407, 0xBC38], &[(0, 1), (1, 2), (2, 3), (SP, top)]);
    assert_eq!((m.x[3], m.x[4], m.x[5], m.x[SP]), (1, 2, 3, top));
    // pop {r0, pc}: an interworking branch
    let code = [0xB401, 0xB402, 0xBD01, 0xBF00, 0xDE00, 0x2707];
    let m = run(&code, &[(0, (CODE + 10) | 1), (1, 0x77), (SP, top)]);
    assert_eq!((m.x[0], m.x[7], m.x[SP]), (0x77, 7, top));
    // ... which faults when the Thumb bit is clear
    let stop = exec(&code, &[(0, CODE + 10), (1, 0x77), (SP, top)])
        .err()
        .unwrap();
    assert_eq!(stop, Stop::Crash(Crash::Illegal));
    // a push that runs out of RAM faults
    let stop = exec(&[0xB5FF], &[(SP, RAM_BASE + 8)]).err().unwrap();
    assert_eq!(stop, Stop::Crash(Crash::Store));

    // stm r1!, {r0, r2}; ldm r3!, {r4, r5}
    let m = run(
        &[0xC105, 0xCB30],
        &[
            (0, 0xA),
            (2, 0xB),
            (1, RAM_BASE + 0x20),
            (3, RAM_BASE + 0x20),
        ],
    );
    assert_eq!((m.x[1], m.x[3]), (RAM_BASE + 0x28, RAM_BASE + 0x28));
    assert_eq!((m.x[4], m.x[5]), (0xA, 0xB));
    // ldm with the base in the list: no write-back, the base is loaded
    let m = run(
        &[0xC105, 0xCB18],
        &[(0, 0xA), (2, 0xB), (1, RAM_BASE), (3, RAM_BASE)],
    );
    assert_eq!((m.x[3], m.x[4]), (0xA, 0xB));
    // stm with the base in the list stores the original base
    let m = run(&[0xC103], &[(0, 5), (1, RAM_BASE + 0x10)]);
    assert_eq!(m.x[1], RAM_BASE + 0x18);
    assert_eq!(m.ram[0x14..0x18], (RAM_BASE + 0x10).to_le_bytes());

    // sp never has its two low bits
    let m = run(&[0x4685], &[(0, RAM_BASE + 0x103)]); // mov sp, r0
    assert_eq!(m.x[SP], RAM_BASE + 0x100);
    let m = run(&[0x4485], &[(0, 3), (SP, top)]); // add sp, r0
    assert_eq!(m.x[SP], top);
    let m = run(&[0xB07F, 0xB0FF, 0xB081], &[(SP, top)]); // add sp, sub sp
    assert_eq!(m.x[SP], top - 4);
}

#[test]
fn control_flow() {
    // bl: lr is the next instruction with the Thumb bit; bx lr returns
    let code = [
        0xF802_F000, // bl +8 -> the movs r1
        0x2001,      // movs r0, #1
        SVC,
        0x2102, // movs r1, #2
        0x4770, // bx lr
    ];
    let m = run(&code, &[]);
    assert_eq!((m.x[0], m.x[1], m.x[LR]), (1, 2, (CODE + 4) | 1));
    // blx r2
    let code = [0x4790, 0x2001, SVC, 0x2102, 0x4770];
    let m = run(&code, &[(2, (CODE + 6) | 1)]);
    assert_eq!((m.x[0], m.x[1], m.x[LR]), (1, 2, (CODE + 2) | 1));
    // a backward bl and the largest offsets
    assert_eq!(thumb::decode(0xFFFE_F7FF).imm, 0u32);
    assert_eq!(thumb::decode(0xD000_F400).imm, 0xFF00_0004);
    assert_eq!(thumb::decode(0xFFFF_F3FF).imm, 0x0040_0002);
    assert_eq!(thumb::decode(0xD7FF_F3FF).imm, 0x0100_0002);
    assert_eq!(thumb::decode(0xF800_F000).imm, 4);
    assert_eq!(thumb::decode(0xD000_F000).imm, 0x00C0_0004);
    assert_eq!(thumb::decode(0xD800_F000).imm, 0x0080_0004);
    assert_eq!(thumb::decode(0xF000_F000).imm, 0x0040_0004);

    // bx / blx to an address without the Thumb bit: INVSTATE
    let illegal = Stop::Crash(Crash::Illegal);
    assert_eq!(exec(&[0x4708], &[(1, CODE + 2)]).err().unwrap(), illegal);
    assert_eq!(exec(&[0x4788], &[(1, CODE + 2)]).err().unwrap(), illegal);
    assert_eq!(exec(&[0x4778], &[]).err().unwrap(), illegal); // bx pc
    // mov pc / add pc do not interwork: bit 0 is ignored
    let m = run(&[0x4687, 0xDE00, 0x2005], &[(0, CODE + 4)]);
    assert_eq!(m.x[0], 5);
    let m = run(&[0x4687, 0xDE00, 0x2005], &[(0, (CODE + 4) | 1)]);
    assert_eq!(m.x[0], 5);
    let m = run(&[0x4487, 0xDE00, 0xDE00, 0x2005], &[(0, 2)]); // add pc, r0
    assert_eq!(m.x[0], 5);
    // a read of the pc is the instruction address plus 4
    let m = run(&[0x4678, 0xBF00, 0x4679], &[]); // mov r0, pc; nop; mov r1, pc
    assert_eq!((m.x[0], m.x[1]), (CODE + 4, CODE + 8));

    // unconditional branches, both directions
    let m = run(&[0xE001, 0xDE00, SVC, 0x2003, 0xE7FC], &[]); // b +2 ... b -8
    assert_eq!(m.x[0], 3);
    // returning from the reset handler: lr is 0xFFFFFFFF, nothing is there
    assert_eq!(
        exec(&[0x4770], &[]).err().unwrap(),
        Stop::Crash(Crash::Fetch)
    );
    // running off the flash
    let flash = flash_with(&[0xBF00], FLASH_BASE + FLASH_SIZE - 2);
    let mut m = machine(&[]);
    m.pc = FLASH_BASE + FLASH_SIZE - 2;
    let mut site = Site::default();
    assert_eq!(m.step(&flash, None, &mut site), Ok(()));
    assert_eq!(
        m.step(&flash, None, &mut site),
        Err(Stop::Crash(Crash::Fetch))
    );
    // a 32-bit instruction cut by the end of the flash
    let mut flash = flash_with(&[], FLASH_BASE);
    flash.bytes[FLASH_SIZE as usize - 2..].copy_from_slice(&[0x00, 0xF0]);
    m.pc = FLASH_BASE + FLASH_SIZE - 2;
    assert_eq!(
        m.step(&flash, None, &mut site),
        Err(Stop::Crash(Crash::Fetch))
    );
}

#[test]
fn exceptions_and_system() {
    // reset state
    let m = Machine::new_thumb(
        0x8000_2003,
        CODE | 1,
        &[0; RAM_SIZE as usize],
        [0; INPUT_LEN],
    );
    assert_eq!(
        (m.pc, m.x[SP], m.x[LR], m.x[APSR]),
        (CODE, 0x8000_2000, u32::MAX, 0)
    );
    assert_eq!(m.arch, Arch::Thumbv6m);
    // svc ends the run, bkpt and udf are crashes
    assert_eq!(exec(&[0xDF2A], &[]).map(|m| m.steps), Ok(1));
    assert_eq!(
        exec(&[0xBE00], &[]).err().unwrap(),
        Stop::Crash(Crash::Break)
    );
    assert_eq!(
        exec(&[0xDE00], &[]).err().unwrap(),
        Stop::Crash(Crash::Illegal)
    );
    assert_eq!(
        exec(&[0x0000_FFFF], &[]).err().unwrap(),
        Stop::Crash(Crash::Illegal)
    );
    // hints and barriers do nothing
    let m = run(
        &[
            0xBF00,
            0xBF10,
            0xBF40,
            0xBFE0,
            0x8F4F_F3BF,
            0x8F5F_F3BF,
            0x8F6F_F3BF,
        ],
        &[(APSR, 0xF000_0000)],
    );
    assert_eq!((m.steps, flags(&m).as_str()), (8, "NZCV"));
    // wfi / wfe: nothing ever wakes the core up
    for insn in [0xBF30, 0xBF20] {
        let flash = flash_with(&[insn, SVC], CODE);
        let mut m = machine(&[]);
        let mut site = Site::default();
        for _ in 0..100 {
            assert_eq!(m.step(&flash, None, &mut site), Ok(()));
        }
        assert_eq!((m.pc, m.steps), (CODE, 100));
    }

    // mrs / msr: flags, primask (cps), the two stack pointers, control
    let m = run(&[0x8000_F3EF, 0x8103_F3EF], &[(APSR, 0xA000_0000)]);
    assert_eq!((m.x[0], m.x[1]), (0xA000_0000, 0xA000_0000)); // T reads as 0
    let m = run(&[0x8800_F380], &[(0, 0x5FFF_FFFF), (APSR, 0x8000_0000)]);
    assert_eq!(flags(&m), "nZcV");
    let m = run(
        &[0x8205_F3EF, 0x8306_F3EF],
        &[(2, 9), (3, 9), (APSR, 0xF000_0000)],
    );
    assert_eq!((m.x[2], m.x[3]), (0, 0)); // ipsr, epsr
    let m = run(
        &[0xB672, 0x8010_F3EF, 0xB662, 0x8110_F3EF],
        &[(0, 9), (1, 9)],
    );
    assert_eq!((m.x[0], m.x[1]), (1, 0));
    let m = run(&[0x8810_F380, 0x8110_F3EF], &[(0, 0xFFFF_FFFF)]); // msr primask
    assert_eq!(m.x[1], 1);
    let msp = RAM_BASE + 0x800;
    let m = run(
        &[
            0x8809_F381, // msr psp, r1
            0x8208_F3EF, // mrs r2, msp
            0x8309_F3EF, // mrs r3, psp
            0x8814_F384, // msr control, r4 (SPSEL)
            0x466D,      // mov r5, sp
            0x8608_F3EF, // mrs r6, msp
            0x8714_F3EF, // mrs r7, control
            0x8808_F380, // msr msp, r0
        ],
        &[
            (0, RAM_BASE + 0x23),
            (1, RAM_BASE + 0x403),
            (4, 3),
            (SP, msp),
        ],
    );
    assert_eq!((m.x[2], m.x[3]), (msp, RAM_BASE + 0x400));
    assert_eq!((m.x[5], m.x[6], m.x[7]), (RAM_BASE + 0x400, msp, 2));
    assert_eq!(
        (m.x[SP], m.x[thumb::SP_OTHER]),
        (RAM_BASE + 0x400, RAM_BASE + 0x20)
    );
    // special registers that ARMv6-M does not have: read as zero
    let m = run(
        &[0x8011_F3EF, 0x8811_F381, 0x8213_F3EF],
        &[(0, 9), (1, 9), (2, 9)],
    );
    assert_eq!((m.x[0], m.x[2]), (0, 0));
}

#[test]
fn device_from_thumb_code() {
    // movs/lsls build nothing here: the addresses come in registers
    let m = run(&[0x6008], &[(0, LOCKED_MAGIC), (1, MMIO_STATUS)]);
    assert!(m.locked_reported);
    let stop = exec(&[0x6008], &[(0, 0x4753_0003), (1, MMIO_DETECT)])
        .err()
        .unwrap();
    assert_eq!(stop, Stop::Detected(0x4753_0003));
    let m = run(&[0x6008, 0x6008], &[(0, 0xCAFE), (1, MMIO_DEBUG)]);
    assert_eq!(m.debug, [0xCAFE, 0xCAFE]);
    // the unlock is a goal when the policy forbids it
    let flash = flash_with(&[0x6008, SVC], CODE);
    let mut m = machine(&[(0, UNLOCK_MAGIC), (1, MMIO_UNLOCK)]);
    m.policy.forbidden = action_bit(UNLOCK_MAGIC);
    let mut site = Site::default();
    assert_eq!(
        m.step(&flash, None, &mut site),
        Err(Stop::Goal(Goal::Action(0)))
    );
    // the try counter through stm / ldm
    let m = run(&[0xC103, 0x3908, 0xC90C], &[(0, 2), (1, MMIO_TRIES)]);
    assert_eq!((m.tries, m.x[2], m.x[3]), ([2, MMIO_TRIES], 2, MMIO_TRIES));
}

#[test]
fn fault_hooks() {
    let mut site = Site::default();
    // movs r0, #1; bl +4 (32-bit); movs r1, #2; movs r2, #3; svc
    let code = [0x2001, 0xF800_F000, 0x2102, 0x2203, SVC];
    let flash = flash_with(&code, CODE);
    let run_with = |step: u64, fault: Fault, site: &mut Site| {
        let mut m = machine(&[]);
        loop {
            let injected = (m.steps == step).then_some(fault);
            match m.step(&flash, injected, site) {
                Ok(()) => {}
                Err(stop) => return (m, stop),
            }
        }
    };

    // skip: a 16-bit and a 32-bit instruction
    let (m, stop) = run_with(0, Fault::Skip, &mut site);
    assert_eq!((m.x[0], m.x[1], m.x[2], stop), (0, 2, 3, Stop::Exit));
    assert_eq!(
        site,
        Site {
            pc: CODE,
            raw: 0x2001
        }
    );
    let (m, _) = run_with(1, Fault::Skip, &mut site);
    assert_eq!((m.x[LR], m.pc, m.steps), (u32::MAX, CODE + 10, 5));
    assert_eq!(
        site,
        Site {
            pc: CODE + 2,
            raw: 0xF800_F000
        }
    );

    // instruction bit-flip: transient, the memory is untouched
    let (m, _) = run_with(0, Fault::FlipInsn(1), &mut site); // movs r0, #3
    assert_eq!(m.x[0], 3);
    let (m, _) = run_with(0, Fault::FlipInsn(8), &mut site); // movs r1, #1
    assert_eq!((m.x[0], m.x[1]), (0, 2));
    assert_eq!(flash.bytes[0x1000..0x1002], [0x01, 0x20]);
    // second halfword of the bl: imm11 bit 0, the target moves by 2
    let (m, _) = run_with(1, Fault::FlipInsn(16), &mut site);
    assert_eq!((m.x[1], m.x[2]), (0, 3));
    // first halfword of the bl: bit 15 makes it a 16-bit `strb`, and the
    // second halfword is then executed as an instruction of its own
    let (_, stop) = run_with(1, Fault::FlipInsn(15), &mut site);
    assert_eq!(stop, Stop::Crash(Crash::Store)); // strb r0, [r0]: flash
    assert_eq!(thumb::disasm(0x7000, 0), "strb r0, [r0]");
    // a 16-bit instruction that becomes the first half of a 32-bit one
    // swallows the next halfword: adds r0, #0 (0x3000) -> 0xF000 + 0xF800
    let flash2 = flash_with(&[0x3000, 0xF800, 0x2102, SVC], CODE);
    let mut m = machine(&[]);
    for bit in [15u8, 14] {
        m = machine(&[]);
        let fault = Some(Fault::FlipInsn(bit));
        let result = m.step(&flash2, fault, &mut site);
        if bit == 15 {
            // 0xB000 is `add sp, #0`: still 16 bits
            assert_eq!((result, m.pc), (Ok(()), CODE + 2));
        } else {
            // 0x7000: 16 bits
            assert!(result.is_err());
        }
    }
    let flash3 = flash_with(&[0xE000, 0xF800, 0x2102, SVC], CODE); // b +4
    m.restore(&machine(&[]));
    assert_eq!(
        m.step(&flash3, Some(Fault::FlipInsn(12)), &mut site),
        Ok(())
    );
    // 0xF000 0xF800: bl to the next instruction, 4 bytes consumed
    assert_eq!((m.pc, m.x[LR]), (CODE + 4, (CODE + 4) | 1));
    assert_eq!(
        site,
        Site {
            pc: CODE,
            raw: 0xE000
        }
    );

    // register bit-flip, before the instruction
    let (m, _) = run_with(4, Fault::FlipReg { reg: 2, bit: 4 }, &mut site);
    assert_eq!(m.x[2], 0x13);
    let (m, _) = run_with(4, Fault::FlipReg { reg: 14, bit: 31 }, &mut site);
    assert_eq!(m.x[LR], ((CODE + 6) | 1) ^ 0x8000_0000);
    // sp has no bits 0 and 1; the APSR only has the four flags
    let (m, _) = run_with(0, Fault::FlipReg { reg: 13, bit: 0 }, &mut site);
    assert_eq!(m.x[SP], RAM_BASE + RAM_SIZE);
    let (m, _) = run_with(0, Fault::FlipReg { reg: 13, bit: 2 }, &mut site);
    assert_eq!(m.x[SP], (RAM_BASE + RAM_SIZE) ^ 4);
    let (m, _) = run_with(4, Fault::FlipReg { reg: 16, bit: 29 }, &mut site);
    assert_eq!(flags(&m), "nzCv");
    let (m, _) = run_with(4, Fault::FlipReg { reg: 16, bit: 3 }, &mut site);
    assert_eq!(m.x[APSR], 0);
    // a flag flip changes a conditional branch: cmp r0, r0; bne
    let flash4 = flash_with(&[0x4280, 0xD100, 0x2101, SVC], CODE);
    let mut m = machine(&[]);
    m.step(&flash4, None, &mut site).unwrap();
    m.step(
        &flash4,
        Some(Fault::FlipReg { reg: 16, bit: 30 }),
        &mut site,
    )
    .unwrap();
    assert_eq!(m.pc, CODE + 6);

    // the faults of model d: every bit of r0..r12 and lr, 30 bits of sp,
    // four flags, each exactly once
    let arch = Arch::Thumbv6m;
    let all: std::collections::BTreeSet<(u8, u8)> = (0..arch.reg_faults())
        .map(|index| match arch.reg_fault(index) {
            Fault::FlipReg { reg, bit } => (reg, bit),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(all.len() as u64, arch.reg_faults());
    assert_eq!(all.len(), 14 * 32 + 30 + 4);
    for (reg, bit) in &all {
        let mut m = machine(&[]);
        let before = m.x;
        m.flip_thumb_reg(*reg, *bit);
        let changed: Vec<usize> = (0..32).filter(|i| m.x[*i] != before[*i]).collect();
        assert_eq!(changed, [*reg as usize], "{reg} {bit}");
        assert_eq!(m.x[*reg as usize] ^ before[*reg as usize], 1 << bit);
    }
    assert!(!all.contains(&(15, 0)) && !all.contains(&(13, 1)) && all.contains(&(16, 28)));
    assert_eq!(arch.reg_name(13), "sp");
    assert_eq!(arch.reg_name(16), "apsr");
    // RV32 is what it was: x1..x31
    let rv = Arch::Riscv32;
    assert_eq!(rv.reg_faults(), 31 * 32);
    assert_eq!(rv.reg_fault(0), Fault::FlipReg { reg: 1, bit: 0 });
    assert_eq!(
        rv.reg_fault(31 * 32 - 1),
        Fault::FlipReg { reg: 31, bit: 31 }
    );
}

// --- known answers from Unicorn (QEMU) --------------------------------

/// The pseudo-random machine state of `tools/thumb_unicorn.py`.
struct Rng(u32);

impl Rng {
    fn new(seed: u32) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B1).wrapping_add(0x7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    fn pick(&mut self) -> u32 {
        const EDGE: [u32; 12] = [
            0,
            1,
            2,
            31,
            32,
            33,
            255,
            0x100,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            0xFFFF_FF80,
        ];
        let kind = self.next() % 8;
        let v = self.next();
        match kind {
            0 | 1 => v,
            2 => EDGE[(v % 12) as usize],
            3 => v % 64,
            4 | 5 => RAM_BASE + 0x800 + ((v % 0x400) & !3),
            6 => RAM_BASE + 0x800 + v % 0x400,
            _ => FLASH_BASE + 0x1000 + v % 0x400,
        }
    }
}

struct Vectors {
    flash: Flash,
    ram: Vec<u8>,
}

impl Vectors {
    fn new() -> Self {
        let words = |count: u32, mul: u32, xor: u32| -> Vec<u8> {
            (0..count)
                .flat_map(|k| (k.wrapping_mul(mul) ^ xor).to_le_bytes())
                .collect()
        };
        Self {
            flash: Flash {
                bytes: words(FLASH_SIZE / 4, 0x9E37_79B1, 0xA5A5_A5A5),
            },
            ram: words(RAM_SIZE / 4, 0x85EB_CA6B, 0x5A5A_5A5A),
        }
    }

    /// Replay one line; `Err` describes the difference.
    fn check(&mut self, line: &str) -> Result<(), String> {
        let mut fields = line.split_whitespace();
        let mut field = || fields.next().ok_or("truncated line");
        let raw = u32::from_str_radix(field()?, 16).map_err(|e| e.to_string())?;
        let seed = u32::from_str_radix(field()?, 16).map_err(|e| e.to_string())?;
        let outcome = field()?;

        let mut rng = Rng::new(seed);
        let mut regs = [0u32; 15];
        for reg in regs.iter_mut().take(13) {
            *reg = rng.pick();
        }
        regs[13] = RAM_BASE + 0x1000 + 4 * (rng.next() % 0x100);
        regs[14] = rng.pick();
        let apsr = rng.next() & 0xF000_0000;
        let pc = FLASH_BASE + 0x1000 + 2 * (rng.next() & 1);

        let len = thumb::insn_len(raw) as usize;
        let at = (pc - FLASH_BASE) as usize;
        let saved: [u8; 4] = self.flash.bytes[at..at + 4].try_into().unwrap();
        self.flash.bytes[at..at + len].copy_from_slice(&raw.to_le_bytes()[..len]);
        let mut m = Machine::new_thumb(regs[13], pc | 1, &self.ram, [0; INPUT_LEN]);
        m.x[..15].copy_from_slice(&regs);
        m.x[APSR] = apsr;
        let mut site = Site::default();
        let result = m.step(&self.flash, None, &mut site);
        self.flash.bytes[at..at + 4].copy_from_slice(&saved);

        let mine = match result {
            Ok(()) => "ok",
            Err(Stop::Exit) => "exit",
            Err(Stop::Crash(_)) => "crash",
            Err(other) => return Err(format!("stopped with {other:?}")),
        };
        if mine != outcome {
            return Err(format!("the simulator says {mine} ({result:?})"));
        }
        if outcome != "ok" {
            return Ok(());
        }
        let hex = |text: &str| u32::from_str_radix(text, 16).map_err(|e| e.to_string());
        let new_pc = hex(field()?)?;
        let new_flags = hex(field()?)? << 28;
        let mut ram = self.ram.clone();
        for change in fields {
            let (target, value) = change.split_once('=').ok_or("bad change")?;
            if let Some(reg) = target.strip_prefix('r') {
                regs[reg.parse::<usize>().map_err(|e| e.to_string())?] = hex(value)?;
            } else {
                let addr = hex(target.strip_prefix('m').ok_or("bad change")?)?;
                ram[(addr - RAM_BASE) as usize] = hex(value)? as u8;
            }
        }
        if m.pc != new_pc {
            return Err(format!("pc {:#x}", m.pc));
        }
        if m.x[APSR] != new_flags {
            return Err(format!("flags {:x}", m.x[APSR] >> 28));
        }
        if m.x[..15] != regs {
            return Err(format!("registers {:08x?}", &m.x[..15]));
        }
        if *m.ram != *ram {
            let at = (0..ram.len()).find(|i| m.ram[*i] != ram[*i]).unwrap();
            return Err(format!(
                "RAM at {:#x}: {:02x}",
                RAM_BASE as usize + at,
                m.ram[at]
            ));
        }
        Ok(())
    }

    /// Replay a whole file. Returns the number of vectors.
    fn check_all(&mut self, text: &str) -> usize {
        let mut count = 0;
        let mut errors = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            count += 1;
            if let Err(error) = self.check(line) {
                let raw = u32::from_str_radix(line.split(' ').next().unwrap(), 16).unwrap();
                errors.push(format!("{line}\n    [{}] {error}", thumb::disasm(raw, 0)));
            }
        }
        assert!(
            errors.is_empty(),
            "{} of {count} vectors differ:\n{}",
            errors.len(),
            errors[..errors.len().min(60)].join("\n")
        );
        count
    }
}

/// Known answers from Unicorn 2.1.4 (QEMU) as a Cortex-M0: every
/// instruction class, several machine states each.
#[test]
fn unicorn_vectors() {
    let count = Vectors::new().check_all(include_str!("thumb_vectors.txt"));
    assert!(count > 2000, "only {count} vectors");
}

/// The same on a file produced by `tools/thumb_unicorn.py vectors`
/// (every 16-bit encoding): `THUMB_VECTORS=file cargo test -- --ignored`.
#[test]
#[ignore = "needs a vector file in THUMB_VECTORS"]
fn unicorn_vectors_from_file() {
    let path = std::env::var("THUMB_VECTORS").expect("THUMB_VECTORS is not set");
    let text = std::fs::read_to_string(&path).expect("cannot read the vector file");
    let count = Vectors::new().check_all(&text);
    println!("{count} vectors from {path} match");
}

// --- every encoding against the LLVM disassembler ---------------------

/// What `llvm-objdump` prints, in the form of `thumb::disasm`.
fn normalize_llvm(text: &str) -> String {
    let text = text.split('@').next().unwrap_or("");
    let text = text.split('<').next().unwrap_or("").trim();
    let text = text.replace('\t', " ");
    match text.as_str() {
        "" => "<undefined>".to_string(),
        "__brkdiv0" => "udf #0xf9".to_string(),
        "trap" => "udf #0xfe".to_string(),
        "ssbb" => "dsb #0x0".to_string(),
        "pssbb" => "dsb #0x4".to_string(),
        _ => text,
    }
}

/// Disassemble every 16-bit encoding and a set of 32-bit ones with
/// `llvm-mc` + `llvm-objdump` (thumbv6m) and compare with `thumb::disasm`.
/// `cargo test -- --ignored llvm` (needs the LLVM tools in the PATH).
#[test]
#[ignore = "needs llvm-mc and llvm-objdump"]
fn every_encoding_against_llvm_objdump() {
    use std::process::Command;
    let mut words: Vec<u32> = (0..0xE800).collect();
    for h1 in [0xF000u32, 0xF3FF, 0xF400, 0xF7FF, 0xF155] {
        for h2 in [0xD000u32, 0xD7FF, 0xF800, 0xFFFF, 0xF000, 0xDAAA, 0xFD55] {
            words.push(h1 | h2 << 16); // bl
        }
    }
    for reg in 0..16 {
        for sysm in [0u32, 1, 2, 3, 5, 6, 7, 8, 9, 16, 20] {
            words.push(0xF380 | reg | (0x8800 | sysm) << 16); // msr
            words.push(0xF3EF | (0x8000 | reg << 8 | sysm) << 16); // mrs
        }
    }
    for op in 0..16 {
        for option in 0..16 {
            words.push(0xF3BF | (0x8F00 | op << 4 | option) << 16); // barriers
        }
    }
    // ARMv7-M instructions, to see them rejected
    for h1 in (0xE800..0x1_0000u32).step_by(0x35) {
        for h2 in [
            0x0000u32, 0x0F01, 0x8000, 0x9000, 0xA000, 0xB800, 0xC000, 0xE801,
        ] {
            words.push(h1 | h2 << 16);
        }
    }

    let dir = std::env::temp_dir().join(format!("vanadium-campaign-thumb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut source = String::from(".syntax unified\n.thumb\n.text\n");
    for word in &words {
        // 8 bytes per instruction: the address is 8 * index
        if thumb::insn_len(*word) == 2 {
            source += &format!(".inst.n {:#x}\n.inst.n 0xbf00\n", word & 0xFFFF);
        } else {
            source += &format!(".inst.n {:#x}\n.inst.n {:#x}\n", word & 0xFFFF, word >> 16);
        }
        source += ".inst.n 0xbf00\n.inst.n 0xbf00\n";
    }
    std::fs::write(dir.join("all.s"), source).unwrap();
    let status = Command::new("llvm-mc")
        .args(["-triple=thumbv6m-none-eabi", "-filetype=obj", "-o"])
        .arg(dir.join("all.o"))
        .arg(dir.join("all.s"))
        .status()
        .expect("cannot run llvm-mc");
    assert!(status.success());
    let output = Command::new("llvm-objdump")
        .args(["-d", "--triple=thumbv6m-none-eabi", "--no-show-raw-insn"])
        .arg(dir.join("all.o"))
        .output()
        .expect("cannot run llvm-objdump");
    assert!(output.status.success());
    std::fs::remove_dir_all(&dir).unwrap();

    let mut llvm = vec![None; words.len()];
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((addr, text)) = line.split_once(':') else {
            continue;
        };
        let Ok(addr) = usize::from_str_radix(addr.trim(), 16) else {
            continue;
        };
        if addr % 8 == 0 && addr / 8 < words.len() {
            llvm[addr / 8] = Some(normalize_llvm(text));
        }
    }

    let (mut same, mut accepted) = (0, 0);
    let mut errors = Vec::new();
    for (index, word) in words.iter().enumerate() {
        let theirs = llvm[index].clone().expect("an instruction is missing");
        let mine = thumb::disasm(*word, 8 * index as u32);
        let (h1, h2) = (word & 0xFFFF, word >> 16);
        let insn = thumb::decode(*word);
        // Where the two are allowed to differ:
        let tolerated =
            // `cps` with other flags than `i`, or none: LLVM prints them,
            // ARMv6-M only has PRIMASK
            (h1 & 0xFFE8 == 0xB660 && mine == "<undefined>")
            // `bx` with a non-zero should-be-zero field: LLVM prints it
            // (not for `blx`), UNPREDICTABLE
            || (h1 & 0xFF80 == 0x4700 && h1 & 7 != 0 && mine == "<undefined>")
            // `mrs`/`msr` with `sp` or `pc`, which LLVM prints: UNPREDICTABLE
            || (theirs.starts_with("mrs sp,")
                || theirs.starts_with("mrs pc,")
                || theirs.ends_with(", sp")
                || theirs.ends_with(", pc"))
                && mine == "<undefined>"
            // `msr` with a should-be-zero or should-be-one bit the other
            // way, which LLVM does not look at: UNPREDICTABLE
            || theirs.starts_with("msr ")
                && (h1 & 0x10 != 0 || h2 & 0x2F00 != 0x0800)
                && mine == "<undefined>"
            // barrier options are printed by name
            || matches!(insn.op, TOp::Dsb | TOp::Dmb | TOp::Isb)
                && theirs.split(' ').next() == mine.split(' ').next()
            // EPSR / IEPSR: LLVM prints them for `msr`, not for `mrs`
            || insn.op == TOp::Mrs && matches!(h2 & 0xFF, 6 | 7) && theirs == "<undefined>";
        if mine == theirs {
            same += 1;
        } else if tolerated {
            accepted += 1;
        } else {
            errors.push(format!("{word:#010x}: llvm '{theirs}', simulator '{mine}'"));
        }
    }
    assert!(
        errors.is_empty(),
        "{} differences:\n{}",
        errors.len(),
        errors[..errors.len().min(80)].join("\n")
    );
    println!("{same} encodings identical, {accepted} tolerated differences");
    assert!(same > 59_000);
}
