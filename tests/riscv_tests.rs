// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The official RISC-V tests of the user-level integer instructions:
//! the `rv32ui`, `rv32um` and `rv32uc` suites of `riscv-tests`.
//!
//! The images are in `testdata/riscv-tests`, built by
//! `tools/riscv-tests/build.sh`: see the `README.md` next to them. A test
//! is loaded at [`BASE`] and started at its first byte with every register
//! at zero. It ends with the exit system call: code 0 if it passes, the
//! number of the test case that failed otherwise.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use vanadium_rs::cpu::{Bus, Cpu, Op, Trap, Width, decode, instruction_size, reg};

/// Where the images are.
const IMAGES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/riscv-tests");

/// Address of an image, and of its entry point.
const BASE: u32 = 0x8000_0000;

/// Zeroed memory after an image: none of the tests uses any.
const SLACK: usize = 4096;

/// More instructions than any of the tests runs: the longest takes fewer
/// than 1 000.
const FUEL: u32 = 100_000;

/// What a test is expected to do.
#[derive(Clone, Copy)]
enum Expect {
    /// It passes.
    Pass,
    /// It cannot pass on this machine, for the reason given: it is
    /// stopped at its first `fence` or `fence.i`.
    StopsOnFence(&'static str),
}

use Expect::{Pass, StopsOnFence};

/// Every test of the three suites, by the name of its image.
const TESTS: &[(&str, Expect)] = &[
    ("rv32ui-add", Pass),
    ("rv32ui-addi", Pass),
    ("rv32ui-and", Pass),
    ("rv32ui-andi", Pass),
    ("rv32ui-auipc", Pass),
    ("rv32ui-beq", Pass),
    ("rv32ui-bge", Pass),
    ("rv32ui-bgeu", Pass),
    ("rv32ui-blt", Pass),
    ("rv32ui-bltu", Pass),
    ("rv32ui-bne", Pass),
    (
        "rv32ui-fence",
        StopsOnFence("fence stops the guest on this machine"),
    ),
    (
        "rv32ui-fence_i",
        StopsOnFence("fence.i is not an instruction of this machine, and code is not writable"),
    ),
    ("rv32ui-jal", Pass),
    ("rv32ui-jalr", Pass),
    ("rv32ui-lb", Pass),
    ("rv32ui-lbu", Pass),
    ("rv32ui-ld_st", Pass),
    ("rv32ui-lh", Pass),
    ("rv32ui-lhu", Pass),
    ("rv32ui-lui", Pass),
    ("rv32ui-lw", Pass),
    ("rv32ui-ma_data", Pass),
    ("rv32ui-or", Pass),
    ("rv32ui-ori", Pass),
    ("rv32ui-sb", Pass),
    ("rv32ui-sh", Pass),
    ("rv32ui-simple", Pass),
    ("rv32ui-sll", Pass),
    ("rv32ui-slli", Pass),
    ("rv32ui-slt", Pass),
    ("rv32ui-slti", Pass),
    ("rv32ui-sltiu", Pass),
    ("rv32ui-sltu", Pass),
    ("rv32ui-sra", Pass),
    ("rv32ui-srai", Pass),
    ("rv32ui-srl", Pass),
    ("rv32ui-srli", Pass),
    ("rv32ui-st_ld", Pass),
    ("rv32ui-sub", Pass),
    ("rv32ui-sw", Pass),
    ("rv32ui-xor", Pass),
    ("rv32ui-xori", Pass),
    ("rv32um-div", Pass),
    ("rv32um-divu", Pass),
    ("rv32um-mul", Pass),
    ("rv32um-mulh", Pass),
    ("rv32um-mulhsu", Pass),
    ("rv32um-mulhu", Pass),
    ("rv32um-rem", Pass),
    ("rv32um-remu", Pass),
    ("rv32uc-rvc", Pass),
];

/// A flat memory that holds one image, and the exit system call.
struct Machine {
    /// The image, then [`SLACK`] zero bytes, at [`BASE`].
    memory: Vec<u8>,
    /// Whether stores are accepted.
    writable: bool,
    /// The code the guest exited with.
    exit: Option<u32>,
}

impl Machine {
    fn load_image(name: &str) -> Self {
        let path = Path::new(IMAGES).join(format!("{name}.bin"));
        let mut memory = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        memory.resize(memory.len() + SLACK, 0);
        Self {
            memory,
            writable: true,
            exit: None,
        }
    }

    /// The bytes of an access, if all of them are in the memory.
    fn range(&self, addr: u32, width: Width) -> Option<std::ops::Range<usize>> {
        let start = addr.checked_sub(BASE)? as usize;
        let end = start.checked_add(width.bytes() as usize)?;
        (end <= self.memory.len()).then_some(start..end)
    }
}

impl Bus for Machine {
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let range = self.range(addr, width).ok_or(Trap::Load)?;
        let mut bytes = [0; 4];
        bytes[..range.len()].copy_from_slice(&self.memory[range]);
        Ok(u32::from_le_bytes(bytes))
    }

    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let range = self.range(addr, width).ok_or(Trap::Store)?;
        if !self.writable {
            return Err(Trap::Store);
        }
        let len = range.len();
        self.memory[range].copy_from_slice(&value.to_le_bytes()[..len]);
        Ok(())
    }

    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        if cpu.regs[reg::T0] != 2 {
            return Err(Trap::Syscall);
        }
        self.exit = Some(cpu.regs[reg::A0]);
        Err(Trap::Exit)
    }
}

/// How a run ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The guest exited with this code.
    Exit(u32),
    /// The guest was stopped.
    Stopped {
        trap: Trap,
        /// Address of the instruction.
        pc: u32,
        /// The instruction, if it could be fetched.
        inst: Option<u32>,
        /// The test case that was running.
        test_case: u32,
    },
    /// The guest was still running after [`FUEL`] instructions.
    OutOfFuel,
}

/// Fetches the instruction at `pc`: 16 bits, and 16 more if they are the
/// first half of a 32-bit instruction.
fn fetch(machine: &mut Machine, pc: u32) -> Option<u32> {
    let low = machine.load(pc, Width::Half).ok()?;
    if instruction_size(low as u16) == 2 {
        return Some(low);
    }
    let high = machine.load(pc.wrapping_add(2), Width::Half).ok()?;
    Some((high << 16) | low)
}

/// Runs the image of `machine` from its first byte.
fn run(machine: &mut Machine) -> End {
    let mut cpu = Cpu::new();
    cpu.pc = BASE;
    for _ in 0..FUEL {
        let pc = cpu.pc;
        let inst = fetch(machine, pc);
        let result = match inst {
            Some(inst) => cpu.execute(inst, machine),
            None => Err(Trap::Fetch),
        };
        match result {
            Ok(()) => {}
            Err(Trap::Exit) => return End::Exit(machine.exit.expect("an exit code")),
            Err(trap) => {
                return End::Stopped {
                    trap,
                    pc,
                    inst,
                    test_case: cpu.regs[reg::GP],
                };
            }
        }
    }
    End::OutOfFuel
}

/// Runs every test of `suite`, and fails with the list of those that did
/// not end as expected.
fn run_suite(suite: &str) {
    let mut failures = Vec::new();
    let mut count = 0;
    for &(name, expect) in TESTS.iter().filter(|(name, _)| name.starts_with(suite)) {
        count += 1;
        let end = run(&mut Machine::load_image(name));
        let as_expected = match (expect, &end) {
            (Pass, End::Exit(0)) => true,
            (
                StopsOnFence(reason),
                &End::Stopped {
                    trap: Trap::IllegalInstruction,
                    inst: Some(inst),
                    ..
                },
            ) => {
                println!("{name}: skipped, {reason}");
                // The opcode of fence and of fence.i.
                inst & 0x7f == 0x0f
            }
            _ => false,
        };
        if !as_expected {
            failures.push(format!("{name}: {end:x?}"));
        }
    }
    assert!(count > 0, "no test in {suite}");
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn rv32ui() {
    run_suite("rv32ui-");
}

#[test]
fn rv32um() {
    run_suite("rv32um-");
}

#[test]
fn rv32uc() {
    run_suite("rv32uc-");
}

/// The table names every image, and every name has an image: a test is
/// skipped by an entry of the table, not by its absence.
#[test]
fn every_image_is_listed() {
    let listed: BTreeSet<String> = TESTS.iter().map(|(name, _)| (*name).to_owned()).collect();
    assert_eq!(listed.len(), TESTS.len(), "a test is listed twice");
    let images: BTreeSet<String> = fs::read_dir(IMAGES)
        .expect("testdata/riscv-tests")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "bin"))
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(listed, images);
    assert_eq!(images.len(), 52);
}

/// `rvc.S` keeps the words that it loads and stores with `c.lw`, `c.sw`,
/// `c.lwsp` and `c.swsp` in its code section. On a machine that does not
/// let the guest write its code, as upstream's test runner and as the
/// streamed machine, the test is stopped at its first `c.sw`: by the
/// memory, not by the instruction.
#[test]
fn rvc_stores_into_its_code() {
    let mut machine = Machine::load_image("rv32uc-rvc");
    machine.writable = false;
    let End::Stopped {
        trap,
        inst,
        test_case,
        ..
    } = run(&mut machine)
    else {
        panic!("the test went on");
    };
    assert_eq!(trap, Trap::Store);
    assert_eq!(inst.and_then(decode), Some(Op::CSw));
    // Test case 6 is the one of c.lw and c.sw, and the first that stores.
    assert_eq!(test_case, 6);
}

/// A test that fails says which test case did: the environment reports
/// both ways. With the `add` of its test case 3 turned into a `sub`, the
/// test of `add` computes 1 - 1 where it expects 1 + 1.
#[test]
fn a_failing_test_exits_with_its_test_case() {
    let mut machine = Machine::load_image("rv32ui-add");
    let (words, _) = machine.memory.as_chunks::<4>();
    let at = words
        .iter()
        .enumerate()
        .filter(|&(_, &word)| decode(u32::from_le_bytes(word)) == Some(Op::Add))
        .map(|(index, _)| 4 * index)
        .nth(1)
        .expect("a second add in the test of add");
    // funct7 = 0x20 makes it a sub.
    machine.memory[at + 3] |= 0x40;
    assert_eq!(run(&mut machine), End::Exit(3));
}
