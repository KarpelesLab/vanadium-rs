// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! The flat machine against upstream's C harness.
//!
//! `vectors.rs` is what upstream's `mapper_protected.c` left after each
//! of 350 guest programs: upstream's own, and programs that reach each
//! end of each section with each kind of access, in two layouts. The
//! machine must leave the same: the same result, cause and code, the
//! same output, the same registers and program counter, the same memory.
//!
//! It does not, and is not meant to, in the cases of [`DIFFERENT`], which
//! are checked for what they give here.

use std::vec::Vec;

use super::vectors::{Case, Run, SETS, Set};
use super::*;

/// What a run left, in the terms of the vectors.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Left {
    /// What upstream's `vh_run`, `vh_halt_cause` and `vh_exit_code` say.
    pub reported: (Run, u32, u32),
    pub pc: u32,
    pub regs: [u32; 32],
    pub output: Vec<u8>,
    /// FNV-1a of the data, of the stack and of the heap.
    pub memory: [u32; 3],
}

/// Upstream's `VH_CAUSE_*` for a cause of this port.
fn cause_of(trap: Trap) -> u32 {
    match trap {
        Trap::Fetch => 2,
        Trap::Load => 3,
        Trap::Store => 4,
        Trap::IllegalInstruction => 5,
        Trap::Syscall => 6,
        Trap::Breakpoint => 7,
        Trap::Buffer => 8,
        trap => panic!("{trap:?} is not a cause of a halt"),
    }
}

/// What upstream's harness reports for an outcome: `VH_RUN_*`, then the
/// cause (`VH_CAUSE_EXIT` is 1, `VH_CAUSE_NONE` is 0) and the code.
fn reported(outcome: Outcome) -> (Run, u32, u32) {
    match outcome {
        Outcome::Exit(code) => (Run::Exit, 1, code),
        Outcome::Trap(trap, detail) => (Run::Trap, cause_of(trap), detail),
        Outcome::Running => (Run::Fuel, 0, 0),
        Outcome::NotStarted => panic!("a machine is started when it is made"),
    }
}

fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash: u32, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

/// The bytes of a string of hex digits.
pub(super) fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

/// The words of a program of the vectors.
fn words(program: &str) -> Vec<u32> {
    program
        .split(' ')
        .map(|word| u32::from_str_radix(word, 16).unwrap())
        .collect()
}

fn layout_of(set: &Set) -> Layout {
    Layout {
        code: set.code,
        data: set.data,
        stack: set.stack,
        heap: set.heap,
    }
}

impl Left {
    /// What upstream's harness left.
    fn of_upstream(case: &Case) -> Self {
        let mut regs = [0; 32];
        for &(index, value) in case.regs {
            regs[index] = value;
        }
        Self {
            reported: (case.result, case.cause, case.code),
            pc: case.pc,
            regs,
            output: bytes(case.output),
            memory: case.memory,
        }
    }

    /// What this machine left.
    pub fn of(ran: &Ran) -> Self {
        Self {
            reported: reported(ran.outcome),
            pc: ran.cpu.pc,
            regs: ran.cpu.regs,
            output: ran.output.clone(),
            memory: [1, 2, 3].map(|index| fnv1a(ran.arena.section(index))),
        }
    }
}

/// Runs a case of the vectors on this machine.
fn run<T: Table>(set: &Set, case: &Case) -> Ran {
    let input = bytes(case.input);
    Guest {
        layout: layout_of(set),
        code: bytes_of(&words(case.program)),
        planted: Vec::new(),
        entry: None,
        input: &input,
        capacity: case.capacity,
        fuel: case.fuel,
    }
    .run_on::<T>()
}

/// Upstream's calls, with the result of the send call and of the three
/// Keccak-256 calls stored as upstream's harness stores it when it is
/// built for a 32-bit host: a C `bool`, which is one byte of `a0`. The
/// three other bytes of `a0` keep what they held, the address of the
/// buffer or of the context.
///
/// A Keccak-256 call of upstream stores its yes before it does anything
/// else, and leaves it there if it then fails.
pub(super) struct OneByte;

impl Table for OneByte {
    fn table<M: Machine>() -> Vec<Syscall<M>> {
        fn send<M: Machine>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
            let addr = cpu.regs[A0];
            let result = ecall::send(machine, cpu);
            cpu.regs[A0] |= addr & !0xff;
            result
        }

        fn hash<M: Machine>(
            call: fn(&mut M, &mut Cpu) -> Result<(), Trap>,
            machine: &mut M,
            cpu: &mut Cpu,
        ) -> Result<(), Trap> {
            let addr = cpu.regs[A0];
            let result = call(machine, cpu);
            cpu.regs[A0] = addr & !0xff | 1;
            result
        }

        fn init<M: Machine>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
            hash(ecall::keccak256_init, machine, cpu)
        }

        fn update<M: Machine>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
            hash(ecall::keccak256_update, machine, cpu)
        }

        fn finish<M: Machine>(machine: &mut M, cpu: &mut Cpu) -> Result<(), Trap> {
            hash(ecall::keccak256_final, machine, cpu)
        }

        Syscall::UPSTREAM
            .into_iter()
            .map(|call| match call.number() {
                ecall::number::SEND => Syscall::new(ecall::number::SEND, send),
                ecall::number::KECCAK256_INIT => Syscall::new(call.number(), init),
                ecall::number::KECCAK256_UPDATE => Syscall::new(call.number(), update),
                ecall::number::KECCAK256_FINAL => Syscall::new(call.number(), finish),
                _ => call,
            })
            .collect()
    }
}

/// Where this machine does not leave what upstream's harness leaves: the
/// set, the name of the case, and the outcome here, or `None` if it is
/// the outcome that upstream reports and the difference is in what else
/// the run left.
const DIFFERENT: &[(usize, &str, Option<Outcome>)] = &[
    // Upstream's harness is built without its `HAS_DEBUG`: its debug call
    // does nothing, whatever it is given. With the `debug` feature, the
    // call of this port refuses a text of more than 1023 bytes, and reads
    // the text from guest memory, which the machine has to have.
    #[cfg(feature = "debug")]
    (
        0,
        "debug: 1024 bytes",
        Some(Outcome::Trap(Trap::Syscall, 1)),
    ),
    #[cfg(feature = "debug")]
    (
        0,
        "debug: 0xffffffff bytes",
        Some(Outcome::Trap(Trap::Syscall, 1)),
    ),
    #[cfg(feature = "debug")]
    (
        0,
        "debug: 4 bytes that are not in memory",
        Some(Outcome::Trap(Trap::Buffer, 0x0001_0028)),
    ),
    #[cfg(feature = "debug")]
    (
        0,
        "debug: no byte, nowhere",
        Some(Outcome::Trap(Trap::Buffer, 0x0001_0028)),
    ),
    // Upstream's library absorbs a block of a message where the harness
    // has it, without a copy through the context, if that is at a host
    // address that is a multiple of 8. The bytes of the context that no
    // call reads again are then left from an older block. Here every
    // byte of the message goes through the context. The digest is the
    // same.
    (0, "keccak256: 300 bytes at a multiple of 8", None),
    // Upstream's harness tells a breakpoint by the 32-bit encoding of
    // `ebreak`, and reports `c.ebreak` as an illegal instruction.
    (
        0,
        "c.ebreak",
        Some(Outcome::Trap(Trap::Breakpoint, 0x0001_0008)),
    ),
    // Upstream's harness fetches 32 bits, whatever the instruction, and
    // cannot fetch the last two bytes of a section. Here they are fetched
    // if they are a 16-bit instruction: it runs, and the fetch that is
    // refused is the next one.
    (
        0,
        "data: a 16-bit instruction in its last two bytes",
        Some(Outcome::Trap(Trap::Fetch, 0x0002_1000)),
    ),
    (
        0,
        "stack: a 16-bit instruction in its last two bytes",
        Some(Outcome::Trap(Trap::Fetch, 0xdead_2000)),
    ),
    (
        0,
        "heap: a 16-bit instruction in its last two bytes",
        Some(Outcome::Trap(Trap::Fetch, 0xdf00_2000)),
    ),
    // The same where the heap ends with the address space and the code
    // is at address zero: the guest runs on into its own program, for as
    // long as it has fuel.
    (
        1,
        "heap: a 16-bit instruction in its last two bytes",
        Some(Outcome::Running),
    ),
    // The reverse call of upstream's harness takes a buffer that is in
    // one section. Here the call moves at most 64 bytes at a time, each
    // access is decided on its own, and a buffer over two writeable
    // sections that touch is reversed if no access is over both. If one
    // is, the guest is stopped as upstream stops it, after the accesses
    // that came before.
    (1, "data: reverse 2 at end-1", Some(Outcome::Exit(7))),
    (
        1,
        "reverse of 128 bytes, half in the data and half in the stack",
        Some(Outcome::Exit(7)),
    ),
    (
        1,
        "reverse of 300 bytes, 100 in the data and 200 in the stack",
        None,
    ),
    // The same for the message of a hash, which the port reads a block
    // at a time: the message with a block on each side of the two
    // sections is hashed.
    (
        1,
        "keccak256: a message of 272 bytes, half in the data and half in the stack",
        Some(Outcome::Exit(7)),
    ),
];

/// The outcome here of a case that is in [`DIFFERENT`].
fn different(set: usize, case: &Case) -> Option<Outcome> {
    let (_, _, here) = DIFFERENT
        .iter()
        .find(|(in_set, name, _)| *in_set == set && *name == case.name)?;
    Some(here.unwrap_or_else(|| match (case.result, case.cause) {
        (Run::Exit, _) => Outcome::Exit(case.code),
        (Run::Trap, 8) => Outcome::Trap(Trap::Buffer, case.code),
        // No case of `DIFFERENT` needs the other ways a run ends.
        ended => panic!("{ended:?}"),
    }))
}

#[test]
fn the_vectors_are_what_they_say() {
    assert_eq!(layout_of(&SETS[0]), Layout::UPSTREAM);
    assert_eq!(layout_of(&SETS[1]), Layout::EDGE);
    assert_eq!(SETS.len(), 2);

    // Upstream's programs, as upstream's compiler read them, are those
    // of `programs.rs`, and they come first, under upstream's names.
    let upstream: [(&str, &[u32], &[u8]); 11] = [
        ("arith + host_add + exit", &programs::OK, b""),
        (
            "reverse syscall (host->guest write)",
            &programs::REVERSE,
            b"",
        ),
        (
            "recv syscall (guest reads host input)",
            &programs::RECV,
            programs::RECV_INPUT,
        ),
        ("out-of-bounds store", &programs::OOB_STORE, b""),
        ("out-of-bounds load", &programs::OOB_LOAD, b""),
        ("write to read-only code section", &programs::RO_WRITE, b""),
        ("unregistered syscall number", &programs::BAD_SYSCALL, b""),
        (
            "syscall buffer outside guest memory",
            &programs::EVIL_SEND,
            b"",
        ),
        ("infinite loop (fuel)", &programs::LOOP, b""),
        ("illegal instruction", &programs::ILLEGAL, b""),
        ("ebreak", &programs::BREAK, b""),
    ];
    for (case, (name, program, input)) in SETS[0].cases.iter().zip(upstream) {
        assert_eq!(case.name, name);
        assert_eq!(words(case.program), program, "{name}");
        assert_eq!(bytes(case.input), input, "{name}");
        assert_eq!((case.capacity, case.fuel), (256, 1000), "{name}");
    }

    // Every way a run ends is in the vectors, and every way that the
    // mapper has a part in is there in both layouts. No name is there
    // twice.
    for (index, set) in SETS.iter().enumerate() {
        let ends = |result, cause| {
            set.cases
                .iter()
                .filter(|case| (case.result, case.cause) == (result, cause))
                .count()
        };
        assert!(ends(Run::Exit, 1) >= 20);
        assert!(ends(Run::Fuel, 0) >= 1);
        for cause in [2, 3, 4, 5, 8] {
            assert!(ends(Run::Trap, cause) >= 1, "cause {cause} in set {index}");
        }
        assert_eq!(
            ends(Run::Exit, 1)
                + ends(Run::Fuel, 0)
                + (2..=8).map(|cause| ends(Run::Trap, cause)).sum::<usize>(),
            set.cases.len()
        );
        let mut names: Vec<&str> = set.cases.iter().map(|case| case.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), set.cases.len());
    }
    for cause in [6, 7] {
        assert!(
            SETS[0]
                .cases
                .iter()
                .any(|case| (case.result, case.cause) == (Run::Trap, cause))
        );
    }
    assert_eq!((SETS[0].cases.len(), SETS[1].cases.len()), (251, 99));
}

/// The machine leaves what upstream's harness left, in every case but
/// those of [`DIFFERENT`].
#[test]
fn the_machine_leaves_what_upstream_leaves() {
    let mut same = 0;
    let mut cases = 0;
    for (index, set) in SETS.iter().enumerate() {
        cases += set.cases.len();
        for case in set.cases {
            let name = case.name;
            let upstream = Left::of_upstream(case);

            // With the result of a send stored as upstream stores it:
            // every bit of every register.
            let ran = run::<OneByte>(set, case);
            if let Some(here) = different(index, case) {
                assert_eq!(ran.outcome, here, "{name}");
                assert_ne!(Left::of(&ran), upstream, "{name}");
                continue;
            }
            assert_eq!(Left::of(&ran), upstream, "{name}");

            // With the calls of this port, a send leaves 0 or 1 in the
            // whole of `a0`. Where the guest still has that in `a0` at
            // the end, upstream has the same low byte, under three bytes
            // of the address that the call was given. Nothing else
            // differs.
            let ran = run::<Upstream>(set, case);
            let mut expected = upstream;
            if let Some(addr) = case.send_from {
                let a0 = expected.regs[A0];
                assert_eq!(a0 & !0xff, addr & !0xff, "{name}");
                assert!(a0 & 0xff <= 1, "{name}");
                expected.regs[A0] = a0 & 0xff;
            }
            // The same for a Keccak-256 call, whose low byte upstream
            // sets to 1 before the call can fail: here a call that
            // failed leaves 0.
            if let Some((addr, done)) = case.hash_from {
                assert_eq!(expected.regs[A0], addr & !0xff | 1, "{name}");
                expected.regs[A0] = u32::from(done);
            }
            assert_eq!(Left::of(&ran), expected, "{name}");
            same += 1;
        }
    }
    assert_eq!(same, cases - DIFFERENT.len());

    // The cases of `DIFFERENT` are cases of the vectors.
    for &(set, name, _) in DIFFERENT {
        assert!(
            SETS[set].cases.iter().any(|case| case.name == name),
            "{name}"
        );
    }
}

/// What the cases of [`DIFFERENT`] leave here, beyond their outcome.
#[test]
fn the_differences_are_what_they_say() {
    let find = |set: usize, name: &str| {
        let case = SETS[set].cases.iter().find(|case| case.name == name);
        (&SETS[set], case.unwrap())
    };

    // A breakpoint of either length leaves the same registers and the
    // same memory as upstream: only the cause and its detail differ.
    let (set, case) = find(0, "c.ebreak");
    let upstream = Left::of_upstream(case);
    let here = Left::of(&run::<Upstream>(set, case));
    assert_eq!(upstream.reported, (Run::Trap, 5, 0x0001_9002));
    assert_eq!(here.reported, (Run::Trap, 7, 0x0001_0008));
    assert_eq!(
        (here.pc, here.regs, here.memory),
        (upstream.pc, upstream.regs, upstream.memory)
    );

    // The 16-bit instruction in the last two bytes of a section ran.
    for section in ["data", "stack", "heap"] {
        let name = std::format!("{section}: a 16-bit instruction in its last two bytes");
        let (set, case) = find(0, &name);
        let upstream = Left::of_upstream(case);
        let ran = run::<Upstream>(set, case);
        assert_eq!(upstream.reported.1, 2, "upstream stops on the fetch too");
        assert_eq!(upstream.regs[A0], 0);
        assert_eq!(ran.cpu.regs[A0], 21);
        assert_eq!(ran.cpu.pc, upstream.pc + 2);
    }

    // The two buffers that are reversed over the data and the stack are
    // reversed as one buffer. The first program stored "5678" up to the
    // end of the data; the second one, "abcd" there and "efgh" from the
    // start of the stack.
    for (name, stored, before, size) in [
        ("data: reverse 2 at end-1", &b"5678\0\0\0\0"[..], 1, 2),
        (
            "reverse of 128 bytes, half in the data and half in the stack",
            b"abcdefgh",
            64,
            128,
        ),
    ] {
        let (set, case) = find(1, name);
        assert_eq!(Left::of_upstream(case).reported.1, 8, "upstream refuses");
        let ran = run::<Upstream>(set, case);
        let mut buffer = vec![0u8; 4096];
        buffer[2044..2052].copy_from_slice(stored);
        buffer[2048 - before..2048 - before + size].reverse();
        assert_eq!(ran.arena.section(1)[2048..], buffer[..2048], "{name}");
        assert_eq!(ran.arena.section(2)[..2048], buffer[2048..], "{name}");
    }

    // The message of a hash with a block on each side of the data and
    // the stack: "abcd" up to the end of the data, "efgh" from the start
    // of the stack. The digest that the guest sent is that of the 272
    // bytes.
    let (set, case) = find(
        1,
        "keccak256: a message of 272 bytes, half in the data and half in the stack",
    );
    assert_eq!(Left::of_upstream(case).reported.1, 8, "upstream refuses");
    let ran = run::<Upstream>(set, case);
    let mut message = [0u8; 272];
    message[132..140].copy_from_slice(b"abcdefgh");
    assert_eq!(ran.output, purecrypto::hash::keccak256(&message));

    // The message whose blocks upstream absorbs where they lie: the same
    // run, the same registers and the same digest, sent by the guest. In
    // the context, which is in the data, the bytes that wait are the
    // same, and the bytes after them are those of the last block here.
    let (set, case) = find(0, "keccak256: 300 bytes at a multiple of 8");
    let upstream = Left::of_upstream(case);
    let ran = run::<Upstream>(set, case);
    let here = Left::of(&ran);
    assert_eq!(here.reported, upstream.reported);
    assert_eq!((here.pc, here.regs), (upstream.pc, upstream.regs));
    assert_eq!(here.output, upstream.output);
    assert_eq!(here.output, purecrypto::hash::keccak256(&bytes(case.input)));
    assert_eq!(here.memory[1..], upstream.memory[1..]);
    assert_ne!(here.memory[0], upstream.memory[0]);
    let text = bytes(case.input);
    let block = &ran.arena.section(1)[0x100 + 200..][..136];
    assert_eq!(block[..28], text[272..]);
    assert_eq!(block[28..], text[136 + 28..272]);
    // At an address where upstream copies each block, the context is the
    // same too: that case is not in `DIFFERENT`.
    let (_, copied) = find(0, "keccak256: 300 bytes at an odd address");
    assert_eq!(copied.output, case.output);

    // The buffer with an access over both sections stops the guest as
    // upstream does, after the round that came before: the 64 bytes at
    // each end of the buffer have changed places.
    let (set, case) = find(
        1,
        "reverse of 300 bytes, 100 in the data and 200 in the stack",
    );
    let upstream = Left::of_upstream(case);
    let ran = run::<Upstream>(set, case);
    let here = Left::of(&ran);
    assert_eq!(here.reported, upstream.reported);
    assert_eq!((here.pc, here.regs), (upstream.pc, upstream.regs));
    assert_ne!(here.memory, upstream.memory);
    // The program stored "1234" at the start of the buffer, "abcd" up to
    // the end of the data and "efgh" at the end of the buffer.
    assert_eq!(ran.arena.section(1)[4096 - 100..][..4], *b"hgfe");
    assert_eq!(ran.arena.section(1)[4092..], *b"abcd");
    assert_eq!(ran.arena.section(2)[196..200], *b"4321");
}
