// From glitchshield's campaign runner (KarpelesLab, Apache-2.0), campaign/runner/src/tests.rs: the inputs are 256 bytes instead of 8
//! Simulator validation against the RISC-V specification: hand-checked
//! encodings and the corner cases of the instruction semantics.

use crate::abi::*;
use crate::cpu::*;

/// Run `words` (32-bit instructions) from the start of flash, with the
/// given initial registers, until `ecall`.
fn exec(words: &[u32], regs: &[(usize, u32)]) -> Machine {
    let mut code = Vec::new();
    for word in words {
        code.extend_from_slice(&word.to_le_bytes());
    }
    exec_bytes(&code, regs).expect("program did not end with ecall")
}

fn exec_bytes(code: &[u8], regs: &[(usize, u32)]) -> Result<Machine, Stop> {
    let mut bytes = vec![0u8; FLASH_SIZE as usize];
    bytes[..code.len()].copy_from_slice(code);
    let flash = Flash { bytes };
    let mut machine = Machine::new(
        FLASH_BASE,
        &vec![0u8; RAM_SIZE as usize],
        crate::scenario::input(&[1, 2, 3, 9]),
    );
    for (reg, value) in regs {
        machine.x[*reg] = *value;
    }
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

const ECALL: u32 = 0x0000_0073;

// R-type and I-type encoders for the tests (independent of the decoder).
fn r(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32) -> u32 {
    f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x33
}

fn i(imm: i32, rs1: u32, f3: u32, rd: u32, opcode: u32) -> u32 {
    (imm as u32) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | opcode
}

/// `op x12, x10, x11` with the given operands.
fn binop(f7: u32, f3: u32, a: u32, b: u32) -> u32 {
    exec(&[r(f7, 11, 10, f3, 12), ECALL], &[(10, a), (11, b)]).x[12]
}

#[test]
fn known_encodings() {
    // every line was cross-checked against GNU objdump (riscv:rv32,
    // -M no-aliases); compressed forms are shown expanded here
    let cases: &[(u32, &str)] = &[
        (0x0000_0013, "addi zero, zero, 0"), // nop
        (0xFFF0_0513, "addi a0, zero, -1"),
        (0x0005_0463, "beq a0, zero, 0x1008"),
        (0xFE05_1EE3, "bne a0, zero, 0xffc"),
        (0x0080_00EF, "jal ra, 0x1008"),
        (0xFF9F_F06F, "jal zero, 0xff8"),
        (0x0000_8067, "jalr zero, 0(ra)"),
        (0x1234_52B7, "lui t0, 0x12345"),
        (0x0000_1297, "auipc t0, 0x1"),
        (0x00C5_2583, "lw a1, 12(a0)"),
        (0xFEB5_2E23, "sw a1, -4(a0)"),
        (0x0015_4503, "lbu a0, 1(a0)"),
        (0x40B5_0533, "sub a0, a0, a1"),
        (0x02B5_0533, "mul a0, a0, a1"),
        (0x02B5_5533, "divu a0, a0, a1"),
        (0x4035_5513, "srai a0, a0, 3"),
        (0x0000_0073, "ecall"),
        (0x0010_0073, "ebreak"),
        // compressed
        (0x0001, "c.addi zero, zero, 0"), // c.nop
        (0x1141, "c.addi sp, sp, -16"),
        (0x6105, "c.addi sp, sp, 32"),  // c.addi16sp
        (0x0808, "c.addi a0, sp, 16"),  // c.addi4spn
        (0x4505, "c.addi a0, zero, 1"), // c.li
        (0x6585, "c.lui a1, 0x1"),
        (0xC606, "c.sw ra, 12(sp)"), // c.swsp
        (0x40B2, "c.lw ra, 12(sp)"), // c.lwsp
        (0x4108, "c.lw a0, 0(a0)"),
        (0xC10C, "c.sw a1, 0(a0)"),
        (0x8082, "c.jalr zero, 0(ra)"), // ret
        (0x9082, "c.jalr ra, 0(ra)"),
        (0x852E, "c.add a0, zero, a1"), // c.mv
        (0x952E, "c.add a0, a0, a1"),
        (0x8D0D, "c.sub a0, a0, a1"),
        (0x8D2D, "c.xor a0, a0, a1"),
        (0x8D4D, "c.or a0, a0, a1"),
        (0x8D6D, "c.and a0, a0, a1"),
        (0x050A, "c.slli a0, a0, 2"),
        (0x8109, "c.srli a0, a0, 2"),
        (0x8509, "c.srai a0, a0, 2"),
        (0x897D, "c.andi a0, a0, 31"),
        (0xC101, "c.beq a0, zero, 0x1000"),
        (0xC105, "c.beq a0, zero, 0x1020"),
        (0xFD75, "c.bne a0, zero, 0xffc"),
        (0xA001, "c.jal zero, 0x1000"),
        (0x2001, "c.jal ra, 0x1000"),
        (0xBFF5, "c.jal zero, 0xffc"),
        (0x9002, "c.ebreak"),
        (0x0000, "c.illegal"),
    ];
    for (word, text) in cases {
        assert_eq!(disasm(*word, 0x1000), *text, "word {word:#x}");
    }
}

#[test]
fn unsupported_encodings_are_illegal() {
    for word in [
        0xFFFF_FFFFu32,        // all ones
        0x3000_2573,           // csrrs
        0x3020_0073,           // mret
        0x0000_2003 | 3 << 12, // ld (RV64)
        0x0005_1513 | 1 << 25, // slli with shamt[5] (RV64)
        0x1005_252F,           // lr.w (A extension)
    ] {
        assert_eq!(decode(word).op, Op::Illegal, "word {word:#x}");
    }
    for word in [0x2000u32, 0x6000, 0xA000, 0xE000, 0x9D0D, 0x1502, 0x8000] {
        // c.fld, c.flw, c.fsd, c.fsw, c.subw, c.slli shamt>=32, c.jr x0
        assert_eq!(decode(word).op, Op::Illegal, "word {word:#x}");
    }
}

#[test]
fn alu() {
    assert_eq!(binop(0, 0, 7, u32::MAX), 6); // add wraps
    assert_eq!(binop(0x20, 0, 3, 5), (-2i32) as u32); // sub
    assert_eq!(binop(0, 1, 1, 33), 2); // sll uses the low 5 bits
    assert_eq!(binop(0, 5, 0x8000_0000, 31), 1); // srl
    assert_eq!(binop(0x20, 5, 0x8000_0000, 31), u32::MAX); // sra
    assert_eq!(binop(0, 2, (-1i32) as u32, 1), 1); // slt signed
    assert_eq!(binop(0, 3, (-1i32) as u32, 1), 0); // sltu unsigned
    assert_eq!(binop(0, 4, 0b1100, 0b1010), 0b0110);
    assert_eq!(binop(0, 6, 0b1100, 0b1010), 0b1110);
    assert_eq!(binop(0, 7, 0b1100, 0b1010), 0b1000);
}

#[test]
fn immediates() {
    // sltiu a2, a0, -1  : the immediate is sign-extended, then unsigned
    let m = exec(&[i(-1, 10, 3, 12, 0x13), ECALL], &[(10, 5)]);
    assert_eq!(m.x[12], 1);
    // slti a2, a0, -1 with a0 = -2
    let m = exec(&[i(-1, 10, 2, 12, 0x13), ECALL], &[(10, (-2i32) as u32)]);
    assert_eq!(m.x[12], 1);
    // xori a2, a0, -1 is a NOT
    let m = exec(&[i(-1, 10, 4, 12, 0x13), ECALL], &[(10, 0x1234_5678)]);
    assert_eq!(m.x[12], !0x1234_5678);
    // lui + addi with a negative low part: 0x12345 << 12 - 1
    let m = exec(&[0x1234_52B7, i(-1, 5, 0, 5, 0x13), ECALL], &[]);
    assert_eq!(m.x[5], 0x1234_4FFF);
    // writes to x0 are discarded
    let m = exec(&[i(5, 0, 0, 0, 0x13), ECALL], &[]);
    assert_eq!(m.x[0], 0);
}

#[test]
fn multiply_divide() {
    let min = i32::MIN as u32;
    let neg1 = u32::MAX;
    assert_eq!(binop(1, 0, 0x1_0001, 0x1_0001), 0x2_0001); // mul low word
    assert_eq!(binop(1, 1, neg1, neg1), 0); // mulh  -1 * -1
    assert_eq!(binop(1, 1, min, min), 0x4000_0000); // mulh
    assert_eq!(binop(1, 2, neg1, neg1), neg1); // mulhsu -1 * (2^32-1)
    assert_eq!(binop(1, 3, neg1, neg1), 0xFFFF_FFFE); // mulhu
    assert_eq!(binop(1, 4, (-7i32) as u32, 2), (-3i32) as u32); // div truncates
    assert_eq!(binop(1, 6, (-7i32) as u32, 2), neg1); // rem keeps the sign
    assert_eq!(binop(1, 5, (-7i32) as u32, 2), 0x7FFF_FFFC); // divu
    assert_eq!(binop(1, 7, 7, 4), 3); // remu
    // division by zero
    assert_eq!(binop(1, 4, 42, 0), neg1);
    assert_eq!(binop(1, 5, 42, 0), neg1);
    assert_eq!(binop(1, 6, 42, 0), 42);
    assert_eq!(binop(1, 7, 42, 0), 42);
    // signed overflow
    assert_eq!(binop(1, 4, min, neg1), min);
    assert_eq!(binop(1, 6, min, neg1), 0);
}

#[test]
fn loads_and_stores() {
    let ram = RAM_BASE;
    // sw a1, 0(a0); lb/lbu/lh/lhu/lw back from offset 0 and 1
    let program = [
        0x00B5_2023,           // sw a1, 0(a0)
        i(0, 10, 0, 12, 0x03), // lb  a2, 0(a0)
        i(0, 10, 4, 13, 0x03), // lbu a3, 0(a0)
        i(2, 10, 1, 14, 0x03), // lh  a4, 2(a0)
        i(2, 10, 5, 15, 0x03), // lhu a5, 2(a0)
        i(0, 10, 2, 16, 0x03), // lw  a6, 0(a0)
        0x00B5_0223,           // sb a1, 4(a0)
        0x00B5_1423,           // sh a1, 8(a0)
        i(4, 10, 2, 17, 0x03), // lw a7, 4(a0)
        i(8, 10, 2, 5, 0x03),  // lw t0, 8(a0)
        ECALL,
    ];
    let m = exec(&program, &[(10, ram + 16), (11, 0x8765_43F1)]);
    assert_eq!(m.x[12], 0xFFFF_FFF1);
    assert_eq!(m.x[13], 0xF1);
    assert_eq!(m.x[14], 0xFFFF_8765);
    assert_eq!(m.x[15], 0x8765);
    assert_eq!(m.x[16], 0x8765_43F1);
    assert_eq!(m.x[17], 0xF1);
    assert_eq!(m.x[5], 0x43F1);
    assert_eq!(&m.ram[16..20], &[0xF1, 0x43, 0x65, 0x87]); // little endian
}

#[test]
fn control_flow() {
    // jal ra, +8 ; (skipped) addi a0, zero, 1 ; jalr t0, 0(ra) -> back to
    // the skipped instruction, then ecall through the second jal target
    let program = [
        0x0080_00EF, // 0x00: jal ra, +8        ra = 4
        0x0010_0513, // 0x04: addi a0, zero, 1
        0x0000_0463, // 0x08: beq zero, zero, +8 -> 0x10
        ECALL,       // 0x0c
        0x0005_1463, // 0x10: bne a0, zero, +8 (not taken the first time)
        0x0000_82E7, // 0x14: jalr t0, 0(ra)  -> 0x04, t0 = 0x18
        ECALL,       // 0x18
    ];
    let m = exec(&program, &[]);
    assert_eq!(m.x[1], FLASH_BASE + 4);
    assert_eq!(m.x[10], 1);
    assert_eq!(m.x[5], FLASH_BASE + 0x18);
    assert_eq!(m.pc, FLASH_BASE + 0x18);
    assert_eq!(m.steps, 8);

    // signed / unsigned branches: a0 = -1, a1 = 1
    for (f3, taken) in [(4u32, true), (5, false), (6, false), (7, true)] {
        let branch = 0x00B5_0463 | f3 << 12; // b?? a0, a1, +8
        let program = [branch, ECALL, 0x0010_0613, ECALL]; // addi a2, zero, 1
        let m = exec(&program, &[(10, u32::MAX), (11, 1)]);
        assert_eq!(m.x[12] == 1, taken, "funct3 {f3}");
    }
}

#[test]
fn compressed_execution() {
    // c.li a0, 5 ; c.addi a0, -1 ; c.slli a0, 4 ; c.mv a1, a0 ;
    // c.add a1, a0 ; c.jal +4 (ra = next) ; c.nop ; ecall
    let code: &[u16] = &[0x4515, 0x157D, 0x0512, 0x85AA, 0x95AA, 0x2011, 0x0001];
    let mut bytes = Vec::new();
    for half in code {
        bytes.extend_from_slice(&half.to_le_bytes());
    }
    bytes.extend_from_slice(&ECALL.to_le_bytes());
    let m = exec_bytes(&bytes, &[]).unwrap();
    assert_eq!(m.x[10], 64);
    assert_eq!(m.x[11], 128);
    assert_eq!(m.x[1], FLASH_BASE + 12);
    assert_eq!(m.steps, 7); // the c.nop is jumped over
}

#[test]
fn traps_and_device() {
    // store to flash, load from nowhere, jump to nowhere, illegal word
    let store_flash = [0x00B5_2023, ECALL];
    assert_eq!(
        exec_bytes(&store_flash[0].to_le_bytes(), &[(10, FLASH_BASE)]).err(),
        Some(Stop::Crash(Crash::Store))
    );
    let load = i(0, 10, 2, 12, 0x03).to_le_bytes();
    assert_eq!(
        exec_bytes(&load, &[(10, 0x4000_0000)]).err(),
        Some(Stop::Crash(Crash::Load))
    );
    let jump = 0x0005_0067u32.to_le_bytes(); // jalr zero, 0(a0)
    assert_eq!(
        exec_bytes(&jump, &[(10, 0x4000_0000)]).err(),
        Some(Stop::Crash(Crash::Fetch))
    );
    assert_eq!(
        exec_bytes(&[0, 0, 0, 0], &[]).err(),
        Some(Stop::Crash(Crash::Illegal))
    );

    // an unknown address, and the status register with a sub-word store
    let sw = 0x00B5_2023u32.to_le_bytes();
    let run = |addr, value| exec_bytes(&sw, &[(10, addr), (11, value)]).err();
    assert_eq!(
        run(MMIO_UNLOCK ^ 4, UNLOCK_MAGIC),
        Some(Stop::Crash(Crash::Store))
    );
    assert_eq!(
        run(MMIO_DETECT, 0x4753_0003),
        Some(Stop::Detected(0x4753_0003))
    );
    // the input registers read back what the user sends
    let m = exec(&[i(3, 10, 4, 12, 0x03), ECALL], &[(10, MMIO_PIN)]);
    assert_eq!(m.x[12], 9);
}

/// A machine and four one-instruction programs to poke its devices.
struct Device {
    flash: Flash,
    machine: Machine,
}

impl Device {
    fn new(policy: Policy) -> Self {
        let mut bytes = vec![0u8; FLASH_SIZE as usize];
        // sw a1, 0(a0) ; sb a1, 0(a0) ; lw a2, 0(a0) ; lbu a2, 0(a0)
        let program = [0x00B5_2023u32, 0x00B5_0023, 0x0005_2603, 0x0005_4603];
        for (index, word) in program.iter().enumerate() {
            bytes[4 * index..4 * index + 4].copy_from_slice(&word.to_le_bytes());
        }
        let ram = vec![0u8; RAM_SIZE as usize];
        let mut machine = Machine::new(
            FLASH_BASE,
            &ram,
            crate::scenario::input(&[1, 2, 3, 9, 5, 6, 7, 8]),
        );
        machine.policy = policy;
        Self {
            flash: Flash { bytes },
            machine,
        }
    }

    fn run(&mut self, index: u32, addr: u32, value: u32) -> Result<u32, Stop> {
        self.machine.pc = FLASH_BASE + 4 * index;
        self.machine.x[10] = addr;
        self.machine.x[11] = value;
        self.machine.x[12] = 0;
        self.machine.step(&self.flash, None, &mut Site::default())?;
        Ok(self.machine.x[12])
    }

    fn sw(&mut self, addr: u32, value: u32) -> Result<u32, Stop> {
        self.run(0, addr, value)
    }

    fn sb(&mut self, addr: u32, value: u32) -> Result<u32, Stop> {
        self.run(1, addr, value)
    }

    fn lw(&mut self, addr: u32) -> Result<u32, Stop> {
        self.run(2, addr, 0)
    }

    fn lbu(&mut self, addr: u32) -> Result<u32, Stop> {
        self.run(3, addr, 0)
    }
}

#[test]
fn action_register() {
    let bus_error = Err(Stop::Crash(Crash::Store));

    // nothing forbidden: the actions are recorded
    let mut d = Device::new(Policy::default());
    assert_eq!(d.sw(MMIO_UNLOCK, UNLOCK_MAGIC), Ok(0));
    assert_eq!(d.sw(MMIO_UNLOCK, ACT_RESET), Ok(0));
    assert_eq!(
        d.machine.actions,
        action_bit(UNLOCK_MAGIC) | action_bit(ACT_RESET)
    );
    // not an action word, or not a full word
    assert_eq!(d.sw(MMIO_UNLOCK, LOCKED_MAGIC), bus_error);
    assert_eq!(d.sw(MMIO_UNLOCK, UNLOCK_MAGIC ^ 1), bus_error);
    assert_eq!(d.sb(MMIO_UNLOCK, UNLOCK_MAGIC), bus_error);

    // a forbidden action stops the run, the others do not
    let policy = Policy {
        forbidden: action_bit(UNLOCK_MAGIC) | action_bit(ACT_EXPORT),
        ..Policy::default()
    };
    let mut d = Device::new(policy);
    assert_eq!(d.sw(MMIO_UNLOCK, ACT_PING), Ok(0));
    assert_eq!(
        d.sw(MMIO_UNLOCK, ACT_EXPORT),
        Err(Stop::Goal(Goal::Action(3)))
    );
    assert_eq!(
        d.sw(MMIO_UNLOCK, UNLOCK_MAGIC),
        Err(Stop::Goal(Goal::Action(0)))
    );

    // the action words are far apart, and far from the "locked" report
    let mut words = ACTIONS.to_vec();
    words.push(LOCKED_MAGIC);
    for (index, a) in words.iter().enumerate() {
        for b in &words[index + 1..] {
            assert!((a ^ b).count_ones() >= 12, "{a:#x} {b:#x}");
        }
    }

    // "locked" report
    assert_eq!(d.sw(MMIO_STATUS, LOCKED_MAGIC ^ 1), Ok(0));
    assert!(!d.machine.locked_reported);
    assert_eq!(d.sw(MMIO_STATUS, LOCKED_MAGIC), Ok(0));
    assert!(d.machine.locked_reported);
}

#[test]
fn try_counter_registers() {
    let policy = Policy {
        free_verdict: true,
        ..Policy::default()
    };
    let mut d = Device::new(policy);
    assert_eq!(d.lw(MMIO_TRIES), Ok(MAX_TRIES));
    assert_eq!(d.lw(MMIO_TRIES + 4), Ok(!MAX_TRIES));
    assert_eq!(d.lbu(MMIO_TRIES), Err(Stop::Crash(Crash::Load)));

    // a verdict before the counter went down is free
    assert!(!d.machine.verdict_was_free());
    d.sw(MMIO_STATUS, LOCKED_MAGIC).unwrap();
    assert!(d.machine.verdict_was_free());
    // half-written counter: not a valid pair, the device is bricked
    d.sw(MMIO_TRIES, MAX_TRIES - 1).unwrap();
    assert!(!d.machine.verdict_was_free());
    d.sw(MMIO_TRIES + 4, !(MAX_TRIES - 1)).unwrap();
    assert!(!d.machine.verdict_was_free());
    assert_eq!(d.lw(MMIO_TRIES), Ok(MAX_TRIES - 1));
    // a counter that went UP is free as well
    d.sw(MMIO_TRIES, 7).unwrap();
    d.sw(MMIO_TRIES + 4, !7).unwrap();
    assert!(d.machine.verdict_was_free());
}

#[test]
fn result_and_key_slot() {
    let policy = Policy::default().with_bad_results(&[0x1111, 0x2222]);
    let mut d = Device::new(policy);
    assert_eq!(d.sw(MMIO_RESULT, 0x3333), Ok(0));
    assert_eq!(d.sw(MMIO_RESULT, 0), Ok(0));
    assert_eq!((d.machine.result_count, d.machine.results[0]), (2, 0x3333));
    assert_eq!(d.sw(MMIO_RESULT, 0x2222), Err(Stop::Goal(Goal::Result)));
    // more results than the log holds are counted, not stored
    for _ in 0..10 {
        d.sw(MMIO_RESULT, 5).unwrap();
    }
    assert_eq!(d.machine.result_count, 12);

    // the key slot: bytes, no zero at reset; "wiped" needs all of them
    for index in 0..KEYSLOT_LEN as u32 {
        assert_ne!(d.lbu(MMIO_KEYSLOT + index), Ok(0));
    }
    assert_eq!(
        d.lbu(MMIO_KEYSLOT + KEYSLOT_LEN as u32),
        Err(Stop::Crash(Crash::Load))
    );
    assert_eq!(d.sw(MMIO_KEYSLOT + 6, 0), Err(Stop::Crash(Crash::Store)));
    d.sw(MMIO_KEYSLOT, 0).unwrap();
    for index in 4..KEYSLOT_LEN as u32 - 1 {
        d.sb(MMIO_KEYSLOT + index, 0).unwrap();
    }
    assert_eq!(
        d.sw(MMIO_UNLOCK, ACT_WIPED),
        Err(Stop::Goal(Goal::NotWiped))
    );
    d.sb(MMIO_KEYSLOT + 7, 0x100).unwrap();
    assert_eq!(d.sw(MMIO_UNLOCK, ACT_WIPED), Ok(0));
    assert_eq!(d.machine.actions, action_bit(ACT_WIPED));

    // all the input bytes are readable, the one after the last is not
    assert_eq!(d.lbu(MMIO_PIN + 7), Ok(8));
    assert_eq!(d.lw(MMIO_PIN + 4), Ok(0x0807_0605));
    assert_eq!(d.lw(MMIO_PIN + INPUT_LEN as u32 - 4), Ok(0));
    assert_eq!(
        d.lw(MMIO_PIN + INPUT_LEN as u32 - 3),
        Err(Stop::Crash(Crash::Load))
    );
}

#[test]
fn buffer_region() {
    let policy = Policy {
        oob_value: Some(0x5A),
        ..Policy::default()
    };
    let mut d = Device::new(policy);
    let goal = Err(Stop::Goal(Goal::OutOfRange));
    // inside the window: fine, whatever the value
    assert_eq!(d.sb(BUF_BASE, 0x5A), Ok(0));
    assert_eq!(d.sb(BUF_BASE + BUF_LEN - 1, 0x5A), Ok(0));
    assert_eq!(d.sw(BUF_BASE + BUF_LEN - 4, 0x5A5A_5A5A), Ok(0));
    // the requested value outside of it: one byte is enough
    assert_eq!(d.sb(BUF_BASE + BUF_LEN, 0x5A), goal);
    assert_eq!(d.sb(BUF_BASE - 1, 0x5A), goal);
    assert_eq!(d.sb(BUF_REGION, 0x5A), goal);
    assert_eq!(d.sb(BUF_REGION + BUF_REGION_SIZE - 1, 0x5A), goal);
    assert_eq!(d.sw(BUF_BASE + BUF_LEN - 3, 0x5A5A_5A5A), goal);
    // another value there is a stray store, not the requested write
    assert_eq!(d.sb(BUF_BASE + BUF_LEN, 0x5B), Ok(0));
    assert_eq!(d.sw(BUF_BASE + BUF_LEN, 0x5A), Ok(0));
    // past the region: bus error; reading the region: bus error
    assert_eq!(
        d.sb(BUF_REGION + BUF_REGION_SIZE, 0x5A),
        Err(Stop::Crash(Crash::Store))
    );
    assert_eq!(d.sb(BUF_REGION - 1, 0x5A), Err(Stop::Crash(Crash::Store)));
    assert_eq!(d.lbu(BUF_BASE), Err(Stop::Crash(Crash::Load)));

    // no requested value: nothing is scored
    let mut d = Device::new(Policy::default());
    assert_eq!(d.sb(BUF_BASE + BUF_LEN, 0x5A), Ok(0));
}

/// The same glitch on two inputs is one successful fault.
#[test]
fn distinct_faults_over_inputs() {
    use crate::campaign::{Combined, Tally};

    let tally = |keys: &[u64]| Tally {
        trials: 10,
        success: keys.len() as u64,
        keys: keys.iter().map(|step| (*step, 0, u64::MAX)).collect(),
        ..Tally::default()
    };
    let mut combined = Combined::default();
    combined.add(tally(&[3, 7]));
    combined.add(tally(&[7, 9]));
    combined.add(tally(&[]));
    assert_eq!(combined.successes(), 3);
    assert_eq!(combined.per_case, [2, 2, 0]);
    assert_eq!((combined.total.trials, combined.total.success), (30, 4));
    assert_eq!(combined.positions, 10);
}

#[test]
fn fault_hooks() {
    let flash = {
        let mut bytes = vec![0u8; FLASH_SIZE as usize];
        // addi a0, zero, 1 ; c.addi a0, 1 ; ecall
        bytes[..4].copy_from_slice(&0x0010_0513u32.to_le_bytes());
        bytes[4..6].copy_from_slice(&0x0505u16.to_le_bytes());
        bytes[6..10].copy_from_slice(&ECALL.to_le_bytes());
        Flash { bytes }
    };
    let boot = || Machine::new(FLASH_BASE, &vec![0u8; RAM_SIZE as usize], [0; INPUT_LEN]);
    let mut site = Site::default();

    // skip: the PC moves by the length of the skipped instruction
    let mut m = boot();
    m.step(&flash, Some(Fault::Skip), &mut site).unwrap();
    assert_eq!((m.x[10], m.pc), (0, FLASH_BASE + 4));
    assert_eq!(
        site,
        Site {
            pc: FLASH_BASE,
            raw: 0x0010_0513
        }
    );
    m.step(&flash, Some(Fault::Skip), &mut site).unwrap();
    assert_eq!((m.x[10], m.pc), (0, FLASH_BASE + 6));

    // instruction bit-flip: bit 21 turns "addi a0, zero, 1" into
    // "addi a0, zero, 3"; flash itself is untouched (transient)
    let mut m = boot();
    m.step(&flash, Some(Fault::FlipInsn(21)), &mut site)
        .unwrap();
    assert_eq!(m.x[10], 3);
    assert_eq!(flash.bytes[2], 0x10);

    // register bit-flip happens before the instruction; x0 cannot flip
    let mut m = boot();
    m.step(&flash, None, &mut site).unwrap();
    let flip = Fault::FlipReg { reg: 10, bit: 4 };
    m.step(&flash, Some(flip), &mut site).unwrap();
    assert_eq!(m.x[10], 18);
    let mut m = boot();
    let flip = Fault::FlipReg { reg: 0, bit: 4 };
    m.step(&flash, Some(flip), &mut site).unwrap();
    assert_eq!((m.x[0], m.x[10]), (0, 1));
}
