// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The interpreter against upstream's, case by case.
//!
//! `tools/cpu-oracle` links upstream's `cpu.c` into a program that runs
//! instructions and prints what each one is and what it did. This test
//! runs the same cases through [`decode`] and [`Cpu::execute`] and
//! compares: the instruction, whether it completed, the program counter,
//! every register, and what was asked of the bus.
//!
//! A sample of cases is checked in, so that this needs no C compiler:
//! `testdata/cpu/vectors.txt`, whose `README.md` specifies the format and
//! the model below. The whole comparison, with every 16-bit encoding and
//! millions of 32-bit words, is the ignored test, which needs the oracle.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use vanadium_rs::cpu::{Bus, Cpu, Op, Trap, Width, decode, reg};

/// The cases that are checked in.
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/cpu/vectors.txt");

// The model: the state of the processor before an instruction, and the
// answers of the machine around it, both from the seed of the case. It is
// written twice, here and in tools/cpu-oracle/oracle.c.

/// A 32-bit mixing function (the finalizer of MurmurHash3).
fn mix(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^= x >> 16;
    x
}

/// Operands at the limits of what the instructions distinguish.
const EDGES: [u32; 10] = [
    0,
    1,
    2,
    31,
    32,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    0xffff_fffe,
    0xffff_ffff,
];

/// Seeds from this one on give every pair of edges: the first one to the
/// registers with an odd number, the second one to the others.
const PAIR_SEED: u32 = 0x1_0000;

/// Value of register `index` before the instruction; index 32 is the
/// program counter.
fn initial(seed: u32, index: u32) -> u32 {
    let edges = EDGES.len() as u32;
    if seed >= PAIR_SEED {
        let pair = (seed - PAIR_SEED) % (edges * edges);
        let edge = if index % 2 == 1 {
            pair / edges
        } else {
            pair % edges
        };
        return EDGES[edge as usize];
    }
    let h = mix(mix(seed).wrapping_add(index));
    let v = mix(h ^ 0x9e37_79b9);
    match h & 7 {
        0 => EDGES[((h >> 3) % edges) as usize],
        1 => v & 0x3f,
        2 => 0u32.wrapping_sub(v & 0x3f),
        _ => v,
    }
}

/// The processor before the instruction of a case.
fn initial_cpu(seed: u32) -> Cpu {
    let mut cpu = Cpu::new();
    cpu.pc = initial(seed, 32) & !1;
    for (index, register) in cpu.regs.iter_mut().enumerate().skip(1) {
        *register = initial(seed, index as u32);
    }
    cpu
}

/// What an instruction asked of the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Load { size: u32, addr: u32 },
    Store { size: u32, addr: u32, value: u32 },
    Ecall,
}

/// The machine around the processor: it records what it is asked, and
/// answers from the seed.
struct Machine {
    seed: u32,
    accesses: Vec<Access>,
}

impl Bus for Machine {
    /// A load is refused at one address in 8. Otherwise the value depends
    /// on the address and on the size, and is zero-extended.
    fn load(&mut self, addr: u32, width: Width) -> Result<u32, Trap> {
        let size = width.bytes();
        self.accesses.push(Access::Load { size, addr });
        let h = mix(mix(self.seed ^ 0x4c4f_4144).wrapping_add(addr));
        if h & 7 == 0 {
            return Err(Trap::Load);
        }
        let v = mix(h.wrapping_add(size));
        Ok(match width {
            Width::Byte => v & 0xff,
            Width::Half => v & 0xffff,
            Width::Word => v,
        })
    }

    /// A store is refused at one address in 8.
    fn store(&mut self, addr: u32, width: Width, value: u32) -> Result<(), Trap> {
        let size = width.bytes();
        self.accesses.push(Access::Store { size, addr, value });
        let h = mix(mix(self.seed ^ 0x5354_4f52).wrapping_add(addr));
        if h & 7 == 0 {
            return Err(Trap::Store);
        }
        Ok(())
    }

    /// A system call returns in `a0` a value that depends on its number
    /// and on its three arguments, writes `x0` and the program counter,
    /// which it should not, and fails for one number in 4.
    fn ecall(&mut self, cpu: &mut Cpu) -> Result<(), Trap> {
        self.accesses.push(Access::Ecall);
        let h = mix(mix(self.seed ^ 0x4543_414c).wrapping_add(cpu.regs[reg::T0]));
        cpu.regs[reg::A0] = mix(h
            .wrapping_add(cpu.regs[reg::A0])
            .wrapping_add(cpu.regs[reg::A1].wrapping_mul(3))
            .wrapping_add(cpu.regs[reg::A2].wrapping_mul(5)));
        cpu.regs[reg::ZERO] = h | 1;
        cpu.pc = !cpu.pc;
        if h & 3 == 0 {
            return Err(Trap::Syscall);
        }
        Ok(())
    }
}

/// The name of each instruction in the vectors.
const NAMES: [(Op, &str); 76] = [
    (Op::Lui, "lui"),
    (Op::Auipc, "auipc"),
    (Op::Jal, "jal"),
    (Op::Jalr, "jalr"),
    (Op::Beq, "beq"),
    (Op::Bne, "bne"),
    (Op::Blt, "blt"),
    (Op::Bge, "bge"),
    (Op::Bltu, "bltu"),
    (Op::Bgeu, "bgeu"),
    (Op::Lb, "lb"),
    (Op::Lh, "lh"),
    (Op::Lw, "lw"),
    (Op::Lbu, "lbu"),
    (Op::Lhu, "lhu"),
    (Op::Sb, "sb"),
    (Op::Sh, "sh"),
    (Op::Sw, "sw"),
    (Op::Addi, "addi"),
    (Op::Slti, "slti"),
    (Op::Sltiu, "sltiu"),
    (Op::Xori, "xori"),
    (Op::Ori, "ori"),
    (Op::Andi, "andi"),
    (Op::Slli, "slli"),
    (Op::Srli, "srli"),
    (Op::Srai, "srai"),
    (Op::Add, "add"),
    (Op::Sub, "sub"),
    (Op::Sll, "sll"),
    (Op::Slt, "slt"),
    (Op::Sltu, "sltu"),
    (Op::Xor, "xor"),
    (Op::Srl, "srl"),
    (Op::Sra, "sra"),
    (Op::Or, "or"),
    (Op::And, "and"),
    (Op::Fence, "fence"),
    (Op::FenceTso, "fence.tso"),
    (Op::Pause, "pause"),
    (Op::Ecall, "ecall"),
    (Op::Ebreak, "ebreak"),
    (Op::Mul, "mul"),
    (Op::Mulh, "mulh"),
    (Op::Mulhsu, "mulhsu"),
    (Op::Mulhu, "mulhu"),
    (Op::Div, "div"),
    (Op::Divu, "divu"),
    (Op::Rem, "rem"),
    (Op::Remu, "remu"),
    (Op::CAddi4spn, "c.addi4spn"),
    (Op::CLw, "c.lw"),
    (Op::CSw, "c.sw"),
    (Op::CAddi, "c.addi"),
    (Op::CJ, "c.j"),
    (Op::CJal, "c.jal"),
    (Op::CLi, "c.li"),
    (Op::CAddi16sp, "c.addi16sp"),
    (Op::CLui, "c.lui"),
    (Op::CSlli, "c.slli"),
    (Op::CSrli, "c.srli"),
    (Op::CSrai, "c.srai"),
    (Op::CAndi, "c.andi"),
    (Op::CAdd, "c.add"),
    (Op::CSub, "c.sub"),
    (Op::CXor, "c.xor"),
    (Op::COr, "c.or"),
    (Op::CAnd, "c.and"),
    (Op::CJr, "c.jr"),
    (Op::CBeqz, "c.beqz"),
    (Op::CBnez, "c.bnez"),
    (Op::CLwsp, "c.lwsp"),
    (Op::CMv, "c.mv"),
    (Op::CEbreak, "c.ebreak"),
    (Op::CJalr, "c.jalr"),
    (Op::CSwsp, "c.swsp"),
];

/// The name of a word that is not an instruction.
const UNKNOWN: &str = "unknown";

/// The name of what `inst` decodes to.
fn name_of(inst: u32) -> &'static str {
    match decode(inst) {
        None => UNKNOWN,
        Some(op) => NAMES
            .iter()
            .find(|&&(named, _)| named == op)
            .map(|&(_, name)| name)
            .unwrap_or_else(|| panic!("{op:?} has no name")),
    }
}

/// What an instruction is and what it did: the right-hand side of a case.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Name of the instruction.
    name: String,
    /// Whether it completed.
    ok: bool,
    /// The program counter after it.
    pc: u32,
    /// The registers that it changed, in order, with their value.
    changes: Vec<(usize, u32)>,
    /// What it asked of the machine.
    accesses: Vec<Access>,
}

/// One line of the vectors.
struct Case {
    inst: u32,
    seed: u32,
    upstream: Outcome,
}

fn hex(field: &str) -> Result<u32, String> {
    u32::from_str_radix(field, 16).map_err(|e| format!("{field:?}: {e}"))
}

fn decimal(field: &str) -> Result<u32, String> {
    field.parse().map_err(|e| format!("{field:?}: {e}"))
}

/// Parses `<inst> <seed> <name> <+ or !> <pc> <registers> <accesses>`.
fn parse(line: &str) -> Result<Case, String> {
    let fields: Vec<&str> = line.split(' ').collect();
    let &[inst, seed, name, ok, pc, changes, accesses] = fields.as_slice() else {
        return Err(format!("{} fields", fields.len()));
    };
    let ok = match ok {
        "+" => true,
        "!" => false,
        _ => return Err(format!("{ok:?} is neither + nor !")),
    };
    let changes = match changes {
        "-" => Vec::new(),
        list => list
            .split(',')
            .map(|change| {
                let (index, value) = change.split_once(':').ok_or("no colon in a register")?;
                Ok((decimal(index)? as usize, hex(value)?))
            })
            .collect::<Result<_, String>>()?,
    };
    let accesses = match accesses {
        "-" => Vec::new(),
        list => list
            .split(',')
            .map(|access| {
                let parts: Vec<&str> = access.split(':').collect();
                match parts.as_slice() {
                    ["e"] => Ok(Access::Ecall),
                    [kind, addr] if kind.starts_with('l') => Ok(Access::Load {
                        size: decimal(&kind[1..])?,
                        addr: hex(addr)?,
                    }),
                    [kind, addr, value] if kind.starts_with('s') => Ok(Access::Store {
                        size: decimal(&kind[1..])?,
                        addr: hex(addr)?,
                        value: hex(value)?,
                    }),
                    _ => Err(format!("{access:?} is not an access")),
                }
            })
            .collect::<Result<_, String>>()?,
    };
    Ok(Case {
        inst: hex(inst)?,
        seed: hex(seed)?,
        upstream: Outcome {
            name: name.to_owned(),
            ok,
            pc: hex(pc)?,
            changes,
            accesses,
        },
    })
}

/// Runs `inst` on the state of `seed`, and returns what it did and the
/// trap, if any.
fn run(inst: u32, seed: u32) -> (Outcome, Option<Trap>) {
    let before = initial_cpu(seed);
    let mut cpu = before.clone();
    let mut machine = Machine {
        seed,
        accesses: Vec::new(),
    };
    let result = cpu.execute(inst, &mut machine);
    assert_eq!(cpu.regs[0], 0, "x0 after {inst:#010x} on seed {seed:#x}");
    let changes = (1..32)
        .filter(|&index| cpu.regs[index] != before.regs[index])
        .map(|index| (index, cpu.regs[index]))
        .collect();
    let outcome = Outcome {
        name: name_of(inst).to_owned(),
        ok: result.is_ok(),
        pc: cpu.pc,
        changes,
        accesses: machine.accesses,
    };
    (outcome, result.err())
}

/// What was compared.
struct Tally {
    /// Number of cases.
    cases: u64,
    /// Number of cases whose instruction did not complete.
    failed: u64,
    /// Number of cases of each instruction, in the order of [`NAMES`],
    /// then of the words that are none.
    by_name: [u64; NAMES.len() + 1],
    /// Number of `c.jr` and `c.jalr` whose target had bit 0 set.
    odd_targets: u64,
}

/// Compares one case with what the port does.
fn check(line: &str, tally: &mut Tally) -> Result<(), String> {
    let Case {
        inst,
        seed,
        upstream: mut expected,
    } = parse(line)?;
    let (outcome, trap) = run(inst, seed);

    // The one place where the port does not follow upstream: `c.jr` and
    // `c.jalr` clear bit 0 of their target, as `jalr` does.
    let is_register_jump = matches!(expected.name.as_str(), "c.jr" | "c.jalr");
    if is_register_jump && expected.ok && expected.pc & 1 == 1 {
        expected.pc &= !1;
        tally.odd_targets += 1;
    }

    if outcome != expected {
        return Err(format!("upstream: {expected:x?}\n    port: {outcome:x?}"));
    }

    // Upstream only says that the instruction failed. The trap says why,
    // which here can be told from what the instruction did.
    let cause = match (expected.ok, expected.accesses.last()) {
        (true, _) => None,
        (false, Some(Access::Load { .. })) => Some(Trap::Load),
        (false, Some(Access::Store { .. })) => Some(Trap::Store),
        (false, Some(Access::Ecall)) => Some(Trap::Syscall),
        (false, None) => Some(match expected.name.as_str() {
            "ebreak" | "c.ebreak" => Trap::Breakpoint,
            _ => Trap::IllegalInstruction,
        }),
    };
    if trap != cause {
        return Err(format!("the trap is {trap:?}, not {cause:?}"));
    }

    tally.cases += 1;
    tally.failed += u64::from(!expected.ok);
    let index = NAMES
        .iter()
        .position(|&(_, name)| name == expected.name)
        .unwrap_or(NAMES.len());
    tally.by_name[index] += 1;
    Ok(())
}

/// Compares every case of `lines`. A line that starts with `#` is a
/// comment, and `# end <count>` closes the list.
fn check_all(lines: impl Iterator<Item = std::io::Result<String>>) -> Tally {
    let mut tally = Tally {
        cases: 0,
        failed: 0,
        by_name: [0; NAMES.len() + 1],
        odd_targets: 0,
    };
    let mut mismatches = 0;
    let mut end = None;
    for (number, line) in lines.enumerate() {
        let line = line.expect("reading the vectors");
        if let Some(comment) = line.strip_prefix('#') {
            if let Some(count) = comment.trim().strip_prefix("end ") {
                end = Some(count.parse::<u64>().expect("the number of cases"));
            }
            continue;
        }
        assert!(end.is_none(), "line {}: a case after the end", number + 1);
        if let Err(error) = check(&line, &mut tally) {
            mismatches += 1;
            if mismatches <= 20 {
                eprintln!("line {}: {line}\n{error}", number + 1);
            }
        }
    }
    assert_eq!(mismatches, 0, "cases that differ from upstream");
    assert_eq!(end, Some(tally.cases), "the list of cases is not whole");
    tally
}

fn report(tally: &Tally) {
    println!(
        "{} cases, of which {} do not complete and {} are not instructions; \
         {} c.jr or c.jalr with an odd target",
        tally.cases,
        tally.failed,
        tally.by_name[NAMES.len()],
        tally.odd_targets
    );
}

/// The values that `cpu-oracle model` prints.
#[test]
fn the_model_is_the_one_of_the_oracle() {
    assert_eq!(mix(1), 0x514e_28b7);
    assert_eq!(mix(0xdead_beef), 0x0de5_c6a9);
    let registers = [
        0x3bcb_a926u32,
        0xb2a8_1961,
        0x8799_b68c,
        0x0000_001f,
        0x07bb_2215,
        0xd6f2_0a93,
        0xad91_627d,
        0xffff_ffd2,
        0x8535_4849,
    ];
    for (index, value) in (0..=32).step_by(4).zip(registers) {
        assert_eq!(initial(0x1234, index), value, "register {index}");
    }
    assert_eq!(initial(PAIR_SEED + 37, 1), 0x0000_001f);
    assert_eq!(initial(PAIR_SEED + 37, 2), 0x8000_0001);
}

#[test]
fn every_instruction_has_one_name() {
    for (index, (op, name)) in NAMES.iter().enumerate() {
        for (other_op, other_name) in &NAMES[..index] {
            assert_ne!(op, other_op, "{name} and {other_name}");
            assert_ne!(name, other_name);
        }
    }
}

/// The cases that are checked in: a sample that covers every instruction,
/// with operands at the limits, and one 16-bit encoding in five.
#[test]
fn the_port_agrees_with_upstream_on_the_checked_in_vectors() {
    let file = File::open(VECTORS).expect("testdata/cpu/vectors.txt");
    let tally = check_all(BufReader::new(file).lines());
    report(&tally);
    for (index, &count) in tally.by_name.iter().enumerate() {
        let name = NAMES.get(index).map_or(UNKNOWN, |&(_, name)| name);
        assert!(count >= 10, "only {count} cases of {name}");
    }
    assert!(tally.cases >= 30_000);
    assert!(tally.failed >= 1_000);
    assert!(tally.odd_targets >= 10);
}

/// The whole comparison, on the oracle itself: every 16-bit encoding on
/// 116 states, and millions of 32-bit words.
///
/// ```text
/// tools/cpu-oracle/build.sh <ph-vanadium checkout> <directory>
/// CPU_ORACLE=<directory>/cpu-oracle cargo test --release --test cpu_oracle -- --ignored --nocapture
/// ```
///
/// `CPU_ORACLE_COUNT` is the number of pseudo-random words of each of
/// the three kinds: 3 000 000 if it is not set.
#[test]
#[ignore = "needs the oracle built from upstream's cpu.c: see tools/cpu-oracle"]
fn the_port_agrees_with_upstream_on_the_oracle() {
    let oracle = std::env::var_os("CPU_ORACLE").expect("CPU_ORACLE is the path of the oracle");
    let count = std::env::var("CPU_ORACLE_COUNT").unwrap_or_else(|_| "3000000".to_owned());
    let mut child = Command::new(oracle)
        .args(["sweep", &count])
        .stdout(Stdio::piped())
        .spawn()
        .expect("starting the oracle");
    let stdout = child.stdout.take().expect("the output of the oracle");
    let tally = check_all(BufReader::new(stdout).lines());
    assert!(child.wait().expect("waiting for the oracle").success());
    report(&tally);
    for (index, &count) in tally.by_name.iter().enumerate() {
        let name = NAMES.get(index).map_or(UNKNOWN, |&(_, name)| name);
        println!("{count:>10} {name}");
    }
}
