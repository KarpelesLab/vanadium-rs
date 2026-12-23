// Copyright the vanadium-rs contributors.
// Rust port of ph-vanadium by ZKNox (see NOTICE).
// SPDX-License-Identifier: Apache-2.0

//! Tests of the dispatch and of the calls, on a machine that records what
//! it is asked.

use std::vec;
use std::vec::Vec;

use super::*;
use crate::cpu::reg::{A0, A1, A2, T0};
use crate::testutil::panic_on_glitch;

/// Where the memory of the test machine is.
const BASE: u32 = 0x2000_0000;

/// What the test machine was asked, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Asked {
    Read(u32, usize),
    Write(u32, usize),
    Send(u32, u32),
    Recv(u32, u32),
    Exit(u32),
    Trap(Trap, u32),
    Debug(Vec<u8>),
}

/// A machine with one writeable piece of memory, and a record of what it
/// was asked.
struct Recorder {
    memory: Vec<u8>,
    asked: Vec<Asked>,
    /// Bytes that the host has for the guest.
    input: Vec<u8>,
    /// Bytes that the guest sent.
    sent: Vec<u8>,
    /// How many times the call of the embedder ran.
    pings: u32,
}

impl Recorder {
    fn new(size: usize) -> Self {
        panic_on_glitch();
        Self {
            // Not zeroes: a byte that was not read is not a byte that is
            // right by chance.
            memory: (0..size).map(|i| (i * 7 + 3) as u8).collect(),
            asked: Vec::new(),
            input: Vec::new(),
            sent: Vec::new(),
            pings: 0,
        }
    }

    /// The bytes of an access, if all of them are in the memory.
    fn range(&self, addr: u32, len: usize) -> Option<core::ops::Range<usize>> {
        let start = usize::try_from(addr.checked_sub(BASE)?).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.memory.len()).then_some(start..end)
    }

    /// The system calls that were refused, as the machine was told.
    fn traps(&self) -> Vec<(Trap, u32)> {
        self.asked
            .iter()
            .filter_map(|asked| match asked {
                Asked::Trap(trap, code) => Some((*trap, *code)),
                _ => None,
            })
            .collect()
    }
}

impl Machine for Recorder {
    fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        self.asked.push(Asked::Read(addr, buf.len()));
        let range = self.range(addr, buf.len()).ok_or(Trap::Buffer)?;
        buf.copy_from_slice(&self.memory[range]);
        Ok(())
    }

    fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
        self.asked.push(Asked::Write(addr, bytes.len()));
        let range = self.range(addr, bytes.len()).ok_or(Trap::Buffer)?;
        self.memory[range].copy_from_slice(bytes);
        Ok(())
    }

    fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap> {
        self.asked.push(Asked::Send(addr, size));
        let range = self.range(addr, size as usize).ok_or(Trap::Buffer)?;
        self.sent.extend_from_slice(&self.memory[range]);
        Ok(())
    }

    fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap> {
        self.asked.push(Asked::Recv(addr, size));
        // A machine that has to stop the guest: one that lost its host.
        if size == u32::MAX {
            return Err(Trap::Syscall);
        }
        let count = self.input.len().min(size as usize);
        let Some(range) = self.range(addr, count) else {
            return Ok(0);
        };
        self.memory[range].copy_from_slice(&self.input[..count]);
        self.input.drain(..count);
        Ok(count as u32)
    }

    fn exit(&mut self, code: u32) {
        self.asked.push(Asked::Exit(code));
    }

    fn trap(&mut self, trap: Trap, code: u32) {
        self.asked.push(Asked::Trap(trap, code));
    }

    fn debug(&mut self, text: &[u8]) {
        self.asked.push(Asked::Debug(text.to_vec()));
    }
}

/// A call that an embedder adds, and that needs more of its machine than
/// [`Machine`] has: `a0` is the number of times it was called.
fn ping(machine: &mut Recorder, cpu: &mut Cpu) -> Result<(), Trap> {
    machine.pings += 1;
    cpu.regs[A0] = machine.pings;
    Ok(())
}

/// The number of [`ping`].
const PING: u32 = 0x100;

/// Upstream's calls and the embedder's.
fn table() -> Vec<Syscall<Recorder>> {
    let mut table = Syscall::UPSTREAM.to_vec();
    table.push(Syscall::new(PING, ping));
    table
}

/// A processor that asks for the call `number` with these arguments.
fn asking(number: u32, a0: u32, a1: u32) -> Cpu {
    let mut cpu = Cpu::new();
    cpu.regs[T0] = number;
    cpu.regs[A0] = a0;
    cpu.regs[A1] = a1;
    cpu.regs[A2] = 0x0a2a_2a2a;
    cpu
}

/// Dispatches one call on a new machine.
fn ask(number: u32, a0: u32, a1: u32) -> (Result<(), Trap>, Recorder, Cpu) {
    let mut machine = Recorder::new(256);
    let mut cpu = asking(number, a0, a1);
    let result = dispatch(&table(), &mut machine, &mut cpu);
    (result, machine, cpu)
}

#[test]
fn the_table_of_upstream_has_upstream_numbers() {
    let numbers: Vec<u32> = Syscall::<Recorder>::UPSTREAM
        .iter()
        .map(Syscall::number)
        .collect();
    assert_eq!(numbers, [1, 2, 10, 11, 12, 20, 21, 30, 31]);
    assert_eq!(
        [
            number::DEBUG,
            number::EXIT,
            number::KECCAK256_INIT,
            number::KECCAK256_UPDATE,
            number::KECCAK256_FINAL,
            number::SEND,
            number::RECV,
            number::HOST_ADD,
            number::REVERSE
        ],
        [1, 2, 10, 11, 12, 20, 21, 30, 31]
    );
    assert_eq!(MAX_IO_SIZE, 4096);
    assert_eq!(DEBUG_MAX_SIZE, 1023);
    assert_eq!((KECCAK256_CONTEXT_SIZE, KECCAK256_DIGEST_SIZE), (400, 32));
    let call = Syscall::<Recorder>::new(7, ping);
    assert_eq!(std::format!("{call:?}"), "Syscall { number: 7, .. }");
    assert_eq!(call.clone().number(), 7);
}

#[test]
fn exit_ends_the_guest_with_its_code() {
    for code in [0, 142, u32::MAX] {
        let (result, machine, cpu) = ask(number::EXIT, code, 5);
        assert_eq!(result, Err(Trap::Exit));
        assert_eq!(machine.asked, [Asked::Exit(code)]);
        // The registers are those of the call.
        assert_eq!(cpu, asking(number::EXIT, code, 5));
    }
}

#[test]
fn host_add_adds_100() {
    for (value, sum) in [(0, 100), (42, 142), (u32::MAX, 99), (u32::MAX - 99, 0)] {
        let (result, machine, cpu) = ask(number::HOST_ADD, value, 5);
        assert_eq!(result, Ok(()));
        assert_eq!(machine.asked, []);
        let mut expected = asking(number::HOST_ADD, sum, 5);
        expected.regs[A0] = sum;
        assert_eq!(cpu, expected);
    }
}

#[test]
fn send_answers_in_the_whole_of_a0() {
    let (result, machine, cpu) = ask(number::SEND, BASE + 16, 4);
    assert_eq!(result, Ok(()));
    assert_eq!(machine.asked, [Asked::Send(BASE + 16, 4)]);
    assert_eq!(machine.sent, machine.memory[16..20]);
    // Nothing of the address is left in the result, and no other
    // register changed.
    let mut expected = asking(number::SEND, 1, 4);
    expected.regs[A0] = 1;
    assert_eq!(cpu, expected);

    // A failure is a zero, and stops the guest.
    let (result, machine, cpu) = ask(number::SEND, BASE + 250, 16);
    assert_eq!(result, Err(Trap::Buffer));
    assert_eq!(machine.sent, []);
    assert_eq!(cpu, asking(number::SEND, 0, 16));
}

#[test]
fn recv_returns_the_count() {
    let mut machine = Recorder::new(256);
    machine.input = vec![1, 2, 3, 4, 5, 6];
    let table = table();

    let mut cpu = asking(number::RECV, BASE + 8, 4);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    // The count is the whole of `a0`, and no other register changed.
    assert_eq!(cpu, asking(number::RECV, 4, 4));
    assert_eq!(machine.memory[8..12], [1, 2, 3, 4]);

    // Fewer bytes than asked for.
    let mut cpu = asking(number::RECV, BASE + 8, 4);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    assert_eq!(cpu.regs[A0], 2);
    assert_eq!(machine.memory[8..12], [5, 6, 3, 4]);

    // Nothing left: zero, and the guest goes on.
    let mut cpu = asking(number::RECV, BASE + 8, 4);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    assert_eq!(cpu.regs[A0], 0);

    // A machine that stops the guest: the register is left as it was.
    let mut cpu = asking(number::RECV, BASE + 8, u32::MAX);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Err(Trap::Syscall));
    assert_eq!(cpu.regs[A0], BASE + 8);
}

#[test]
fn an_embedder_adds_a_call_of_its_own() {
    let mut machine = Recorder::new(16);
    let table = table();
    for count in 1..=3 {
        let mut cpu = asking(PING, 0, 0);
        assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
        assert_eq!(cpu.regs[A0], count);
    }
    assert_eq!(machine.pings, 3);
    assert_eq!(machine.asked, []);
}

/// Every number, served or not: 16 bits of them, and around each number
/// of the table the numbers one bit away.
#[test]
fn only_the_numbers_of_the_table_are_served() {
    let table = table();
    let served: Vec<u32> = table.iter().map(Syscall::number).collect();
    let mut numbers: Vec<u32> = (0..=0xffff).collect();
    for &number in &served {
        numbers.extend((0..32).map(|bit| number ^ (1 << bit)));
    }
    numbers.extend([0x8000_0000, u32::MAX, u32::MAX - 1]);

    let mut machine = Recorder::new(16);
    for number in numbers {
        machine.asked.clear();
        let pings = machine.pings;
        // Arguments that are harmless whatever the call.
        let mut cpu = asking(number, BASE, 0);
        let result = dispatch(&table, &mut machine, &mut cpu);
        if served.contains(&number) {
            assert_eq!(machine.traps(), [], "{number}");
        } else {
            // Refused: nothing ran, the registers are untouched, and the
            // machine was told, with the number.
            assert_eq!(result, Err(Trap::Syscall), "{number}");
            assert_eq!(machine.asked, [Asked::Trap(Trap::Syscall, number)]);
            assert_eq!(machine.pings, pings);
            assert_eq!(cpu, asking(number, BASE, 0));
        }
    }
}

#[test]
fn an_empty_table_serves_nothing() {
    let table: [Syscall<Recorder>; 0] = [];
    for number in [0, number::EXIT, number::SEND, PING, u32::MAX] {
        let mut machine = Recorder::new(16);
        let mut cpu = asking(number, 0, 0);
        assert_eq!(dispatch(&table, &mut machine, &mut cpu), Err(Trap::Syscall));
        assert_eq!(machine.asked, [Asked::Trap(Trap::Syscall, number)]);
    }
}

#[test]
fn the_first_entry_of_a_number_serves_it() {
    let table = [
        Syscall::<Recorder>::new(5, host_add),
        Syscall::new(5, exit),
        Syscall::new(6, exit),
    ];
    let mut machine = Recorder::new(16);
    let mut cpu = asking(5, 1, 0);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    assert_eq!(cpu.regs[A0], 101);
    assert_eq!(scan(&table, 5), 0);
    assert_eq!(scan(&table, 6), 2);
    assert_eq!(scan(&table, 7), 3);
}

/// What a fault in the plain scan gives: a candidate that is not the
/// entry of the number. The authorization refuses every one of them.
#[test]
fn a_wrong_candidate_is_refused() {
    let table = table();
    let len = table.len();
    let numbers: Vec<u32> = table
        .iter()
        .map(Syscall::number)
        .chain([0, 1, 55, u32::MAX])
        .collect();
    let candidates = (0..len + 3).chain([usize::MAX, usize::MAX - 1, len ^ 0x8000]);

    for candidate in candidates {
        for &number in &numbers {
            let honest = scan(&table, number);
            let listed = honest < len;
            let expected = GsBool::from_bool(listed && candidate == honest);
            assert_eq!(authorize(&table, candidate, number), expected);
            if candidate == honest && listed {
                continue;
            }

            let mut machine = Recorder::new(16);
            let mut cpu = asking(number, BASE, 0);
            let result = serve(&table, candidate, number, &mut machine, &mut cpu);
            assert_eq!(result, Err(Trap::Syscall), "{candidate} for {number}");
            assert_eq!(machine.asked, [Asked::Trap(Trap::Syscall, number)]);
            assert_eq!(machine.pings, 0);
            assert_eq!(cpu, asking(number, BASE, 0));
        }
    }
}

/// The call site reached without the authorization: the signature has
/// not recorded it.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_handler_is_not_called_without_the_authorization() {
    let mut machine = Recorder::new(16);
    let mut cpu = asking(number::EXIT, 0, 0);
    let _ = call(&table(), 0, &FlowSig::new(), &mut machine, &mut cpu);
}

/// The call site reached after a refusal.
#[test]
#[should_panic(expected = "glitch: FlowSig")]
fn a_handler_is_not_called_after_a_refusal() {
    let mut machine = Recorder::new(16);
    let mut cpu = asking(55, 0, 0);
    let mut flow = FlowSig::new();
    flow.grant(STEP_AUTHORIZED, GsBool::FALSE);
    let _ = call(&table(), 0, &flow, &mut machine, &mut cpu);
}

/// With the authorization in the signature, the call site calls the
/// candidate.
#[test]
fn an_authorized_candidate_is_called() {
    let mut machine = Recorder::new(16);
    let mut cpu = asking(number::HOST_ADD, 1, 0);
    let mut flow = FlowSig::new();
    flow.grant(STEP_AUTHORIZED, GsBool::TRUE);
    let table = table();
    let candidate = scan(&table, number::HOST_ADD);
    assert_eq!(
        call(&table, candidate, &flow, &mut machine, &mut cpu),
        Ok(())
    );
    assert_eq!(cpu.regs[A0], 101);
}

/// Runs the reverse call on `size` bytes at `offset` of a machine of 8 KiB
/// and checks every byte of the memory.
fn reverse_at(offset: usize, size: usize) {
    let mut machine = Recorder::new(8192);
    let before = machine.memory.clone();
    let mut cpu = asking(number::REVERSE, BASE + offset as u32, size as u32);
    assert_eq!(
        reverse(&mut machine, &mut cpu),
        Ok(()),
        "{size} at {offset}"
    );

    let mut expected = before;
    expected[offset..offset + size].reverse();
    assert_eq!(machine.memory, expected, "{size} at {offset}");
    // The registers are left as they were.
    assert_eq!(
        cpu,
        asking(number::REVERSE, BASE + offset as u32, size as u32)
    );

    // What the host holds of the guest is bounded, and every byte of the
    // buffer was both read and written.
    let mut read = vec![false; size];
    let mut written = vec![false; size];
    for asked in &machine.asked {
        let (Asked::Read(addr, len) | Asked::Write(addr, len)) = *asked else {
            panic!("{asked:?}");
        };
        assert!((1..=64).contains(&len), "{len} bytes at once");
        let start = (addr - BASE) as usize - offset;
        let marks = match asked {
            Asked::Read(..) => &mut read,
            _ => &mut written,
        };
        marks[start..start + len].fill(true);
    }
    assert!(read.iter().all(|&byte| byte), "{size} at {offset}");
    assert!(written.iter().all(|&byte| byte), "{size} at {offset}");
}

#[test]
fn reverse_reverses_every_size() {
    for size in 1..=MAX_IO_SIZE as usize {
        reverse_at(5, size);
    }
    // At the two ends of the memory.
    for size in [1, 2, 63, 64, 65, 127, 128, 129, 4096] {
        reverse_at(0, size);
        reverse_at(8192 - size, size);
    }
}

#[test]
fn reverse_through_the_dispatch() {
    let (result, machine, _) = ask(number::REVERSE, BASE + 10, 4);
    assert_eq!(result, Ok(()));
    let fresh = Recorder::new(256).memory;
    assert_eq!(
        machine.memory[10..14],
        [fresh[13], fresh[12], fresh[11], fresh[10]]
    );
    assert_eq!(machine.memory[..10], fresh[..10]);
    assert_eq!(machine.memory[14..], fresh[14..]);
}

#[test]
fn reverse_refuses_a_size_that_is_not_one() {
    for size in [0, MAX_IO_SIZE + 1, 0x8000_0000, u32::MAX] {
        let (result, machine, _) = ask(number::REVERSE, BASE, size);
        assert_eq!(result, Err(Trap::Syscall), "{size}");
        // Refused before anything was asked of the machine.
        assert_eq!(machine.asked, []);
    }
}

#[test]
fn reverse_stops_on_a_buffer_outside_of_guest_memory() {
    let fresh = Recorder::new(256).memory;

    // Before the memory, after it, and across each of its ends.
    for (addr, size) in [
        (BASE - 1, 1),
        (BASE - 1, 2),
        (BASE - 4, 8),
        (BASE + 256, 1),
        (BASE + 255, 2),
        (BASE + 250, 12),
        (BASE + 200, 200),
        (0, 4),
    ] {
        let (result, machine, _) = ask(number::REVERSE, addr, size);
        assert_eq!(result, Err(Trap::Buffer), "{size} at {addr:#x}");
        // The first round met the refusal: nothing was written.
        assert_eq!(machine.memory, fresh, "{size} at {addr:#x}");
    }

    // A buffer whose last byte has no address: refused before any access.
    for (addr, size) in [(u32::MAX, 2), (u32::MAX - 2, 4), (0xffff_f001, 4096)] {
        let (result, machine, _) = ask(number::REVERSE, addr, size);
        assert_eq!(result, Err(Trap::Buffer), "{size} at {addr:#x}");
        assert_eq!(machine.asked, []);
    }
    // One that ends on the last address is asked of the machine.
    let (result, machine, _) = ask(number::REVERSE, u32::MAX, 1);
    assert_eq!(result, Err(Trap::Buffer));
    assert_eq!(machine.asked, [Asked::Read(u32::MAX, 1)]);
}

/// A buffer whose two ends are guest memory and whose middle is not: the
/// machine refuses the round that reaches the hole.
#[test]
fn reverse_stops_at_the_round_that_is_refused() {
    /// Two pieces of memory with a hole between them.
    struct Holed(Recorder);

    impl Holed {
        fn check(addr: u32, len: usize) -> Result<(), Trap> {
            let end = addr + len as u32;
            if addr < BASE + 300 && end > BASE + 200 {
                Err(Trap::Buffer)
            } else {
                Ok(())
            }
        }
    }

    impl Machine for Holed {
        fn read_guest(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
            Self::check(addr, buf.len())?;
            self.0.read_guest(addr, buf)
        }
        fn write_guest(&mut self, addr: u32, bytes: &[u8]) -> Result<(), Trap> {
            Self::check(addr, bytes.len())?;
            self.0.write_guest(addr, bytes)
        }
        fn send(&mut self, addr: u32, size: u32) -> Result<(), Trap> {
            self.0.send(addr, size)
        }
        fn recv(&mut self, addr: u32, size: u32) -> Result<u32, Trap> {
            self.0.recv(addr, size)
        }
        fn exit(&mut self, code: u32) {
            self.0.exit(code);
        }
        fn trap(&mut self, trap: Trap, code: u32) {
            self.0.trap(trap, code);
        }
    }

    let mut machine = Holed(Recorder::new(512));
    let mut cpu = asking(number::REVERSE, BASE, 512);
    assert_eq!(reverse(&mut machine, &mut cpu), Err(Trap::Buffer));
}

/// A machine that has only what the trait requires: as one written before
/// the trait had [`Machine::debug`].
struct Mute {
    read: usize,
}

impl Machine for Mute {
    fn read_guest(&mut self, _addr: u32, buf: &mut [u8]) -> Result<(), Trap> {
        self.read += buf.len();
        Ok(())
    }

    fn write_guest(&mut self, _addr: u32, _bytes: &[u8]) -> Result<(), Trap> {
        Ok(())
    }

    fn send(&mut self, _addr: u32, _size: u32) -> Result<(), Trap> {
        Ok(())
    }

    fn recv(&mut self, _addr: u32, _size: u32) -> Result<u32, Trap> {
        Ok(0)
    }

    fn exit(&mut self, _code: u32) {}

    fn trap(&mut self, _trap: Trap, _code: u32) {}
}

/// The text of a debug call is dropped by a machine that does not say
/// what to do with it. The call is served all the same.
#[test]
fn a_machine_without_a_debug_method_drops_the_text() {
    let table = Syscall::<Mute>::UPSTREAM;
    let mut machine = Mute { read: 0 };
    let mut cpu = asking(number::DEBUG, BASE, 100);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    assert_eq!(cpu, asking(number::DEBUG, BASE, 100));
    // The text is read from the guest in a build that hands it over.
    let read = if cfg!(feature = "debug") { 100 } else { 0 };
    assert_eq!(machine.read, read);
}

/// What the debug call asks of the machine: with the feature, the bytes
/// of the guest, and then to take them; without it, nothing.
#[test]
fn debug_hands_the_text_to_the_machine() {
    for size in [0, 1, 200, DEBUG_MAX_SIZE] {
        let mut machine = Recorder::new(2048);
        let addr = BASE + 16;
        let mut cpu = asking(number::DEBUG, addr, size);
        assert_eq!(dispatch(&table(), &mut machine, &mut cpu), Ok(()));
        // No register is a result.
        assert_eq!(cpu, asking(number::DEBUG, addr, size));

        let size = size as usize;
        let text = machine.memory[16..16 + size].to_vec();
        if cfg!(feature = "debug") {
            assert_eq!(machine.asked, [Asked::Read(addr, size), Asked::Debug(text)]);
        } else {
            assert_eq!(machine.asked, []);
        }
    }
}

/// A text that is too long is refused before any byte of it is read: the
/// machine is told to stop the guest, and nothing else. Without the
/// feature there is nothing to refuse.
#[test]
fn debug_refuses_a_size_above_its_limit() {
    for size in [DEBUG_MAX_SIZE + 1, 2048, 0x8000_0000, u32::MAX] {
        let mut machine = Recorder::new(2048);
        let mut cpu = asking(number::DEBUG, BASE, size);
        let result = dispatch(&table(), &mut machine, &mut cpu);
        assert_eq!(cpu, asking(number::DEBUG, BASE, size));
        if cfg!(feature = "debug") {
            assert_eq!(result, Err(Trap::Syscall));
            assert_eq!(machine.asked, [Asked::Trap(Trap::Syscall, number::DEBUG)]);
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(machine.asked, []);
        }
    }

    // A text that the machine does not have: the machine refuses it, and
    // is not handed anything.
    let mut machine = Recorder::new(64);
    let mut cpu = asking(number::DEBUG, BASE, 100);
    let result = dispatch(&table(), &mut machine, &mut cpu);
    if cfg!(feature = "debug") {
        assert_eq!(result, Err(Trap::Buffer));
        assert_eq!(machine.asked, [Asked::Read(BASE, 100)]);
    } else {
        assert_eq!(result, Ok(()));
    }
}

/// A processor that asks for a call with three arguments.
fn asking3(number: u32, a0: u32, a1: u32, a2: u32) -> Cpu {
    let mut cpu = asking(number, a0, a1);
    cpu.regs[A2] = a2;
    cpu
}

/// What the three Keccak-256 calls ask of the machine, in order: the
/// context is read first, the message in pieces that complete a block,
/// and one write ends the call.
#[test]
fn keccak256_asks_the_machine_for_the_context_first() {
    use purecrypto::hash::keccak256;
    const CONTEXT: usize = KECCAK256_CONTEXT_SIZE;

    let mut machine = Recorder::new(4096);
    let table = table();
    let (context, message, digest) = (BASE + 8, BASE + 1024, BASE + 600);
    let text = machine.memory[1024..1524].to_vec();
    let ask = |machine: &mut Recorder, number: u32, a1: u32, a2: u32| {
        machine.asked.clear();
        let mut cpu = asking3(number, context, a1, a2);
        assert_eq!(dispatch(&table, machine, &mut cpu), Ok(()));
        // The answer is the whole of `a0`, and nothing else changed.
        assert_eq!(cpu, asking3(number, 1, a1, a2));
        machine.asked.clone()
    };

    let asked = ask(&mut machine, number::KECCAK256_INIT, 5, 6);
    assert_eq!(
        asked,
        [
            Asked::Read(context, CONTEXT),
            Asked::Write(context, CONTEXT)
        ]
    );

    // 300 bytes on an empty block: two blocks, and 28 bytes that wait.
    let asked = ask(&mut machine, number::KECCAK256_UPDATE, message, 300);
    assert_eq!(
        asked,
        [
            Asked::Read(context, CONTEXT),
            Asked::Read(message, 136),
            Asked::Read(message + 136, 136),
            Asked::Read(message + 272, 28),
            Asked::Write(context, CONTEXT),
        ]
    );

    // 200 bytes more: what completes the block comes first.
    let asked = ask(&mut machine, number::KECCAK256_UPDATE, message + 300, 200);
    assert_eq!(
        asked,
        [
            Asked::Read(context, CONTEXT),
            Asked::Read(message + 300, 108),
            Asked::Read(message + 408, 92),
            Asked::Write(context, CONTEXT),
        ]
    );

    // No byte: the address of the message is not asked for.
    let asked = ask(&mut machine, number::KECCAK256_UPDATE, 0x1234, 0);
    assert_eq!(
        asked,
        [
            Asked::Read(context, CONTEXT),
            Asked::Write(context, CONTEXT)
        ]
    );

    // The digest is the one write of a final: the context is not written.
    let asked = ask(&mut machine, number::KECCAK256_FINAL, digest, 6);
    assert_eq!(
        asked,
        [
            Asked::Read(context, CONTEXT),
            Asked::Write(digest, KECCAK256_DIGEST_SIZE)
        ]
    );
    assert_eq!(machine.memory[600..632], keccak256(&text));
}

/// A context that the calls did not write is refused in the branch that
/// tells the machine to stop the guest: after the context was read, and
/// before anything else is.
#[test]
fn keccak256_refuses_a_context_in_the_branch_that_stops_the_guest() {
    for number in [number::KECCAK256_UPDATE, number::KECCAK256_FINAL] {
        // The memory of the machine is no context.
        let mut machine = Recorder::new(4096);
        let before = machine.memory.clone();
        let mut cpu = asking3(number, BASE, BASE + 1024, 64);
        let result = dispatch(&table(), &mut machine, &mut cpu);
        assert_eq!(result, Err(Trap::Syscall));
        assert_eq!(
            machine.asked,
            [
                Asked::Read(BASE, KECCAK256_CONTEXT_SIZE),
                Asked::Trap(Trap::Syscall, number)
            ]
        );
        assert_eq!(machine.memory, before);
        // The answer is no, and the other registers are untouched.
        assert_eq!(cpu, asking3(number, 0, BASE + 1024, 64));
    }
}

/// A buffer that the machine refuses ends the call where it is, with the
/// trap of the machine: nothing is asked after it.
#[test]
fn keccak256_stops_at_the_buffer_that_the_machine_refuses() {
    use Asked::{Read, Write};
    const CONTEXT: usize = KECCAK256_CONTEXT_SIZE;
    let outside = BASE + 4000;

    // The context, for each of the calls.
    for number in [
        number::KECCAK256_INIT,
        number::KECCAK256_UPDATE,
        number::KECCAK256_FINAL,
    ] {
        let mut machine = Recorder::new(4096);
        let mut cpu = asking3(number, outside, BASE, 8);
        let result = dispatch(&table(), &mut machine, &mut cpu);
        assert_eq!(result, Err(Trap::Buffer));
        assert_eq!(machine.asked, [Read(outside, CONTEXT)]);
        assert_eq!(cpu, asking3(number, 0, BASE, 8));
    }

    // A piece of the message: the pieces before it were read, and the
    // context is not written.
    let mut machine = Recorder::new(4096);
    let table = table();
    let mut cpu = asking3(number::KECCAK256_INIT, BASE, 0, 0);
    assert_eq!(dispatch(&table, &mut machine, &mut cpu), Ok(()));
    let before = machine.memory.clone();
    machine.asked.clear();

    let message = BASE + 4096 - 300;
    let mut cpu = asking3(number::KECCAK256_UPDATE, BASE, message, 301);
    let result = dispatch(&table, &mut machine, &mut cpu);
    assert_eq!(result, Err(Trap::Buffer));
    assert_eq!(
        machine.asked,
        [
            Read(BASE, CONTEXT),
            Read(message, 136),
            Read(message + 136, 136),
            Read(message + 272, 29),
        ]
    );
    assert_eq!(machine.memory, before);
    assert_eq!(cpu.regs[A0], 0);

    // A message whose last byte has no address: no piece is asked for.
    machine.asked.clear();
    let mut cpu = asking3(number::KECCAK256_UPDATE, BASE, u32::MAX - 9, 11);
    let result = dispatch(&table, &mut machine, &mut cpu);
    assert_eq!(result, Err(Trap::Buffer));
    assert_eq!(machine.asked, [Read(BASE, CONTEXT)]);

    // The digest.
    machine.asked.clear();
    let mut cpu = asking3(number::KECCAK256_FINAL, BASE, BASE + 4090, 0);
    let result = dispatch(&table, &mut machine, &mut cpu);
    assert_eq!(result, Err(Trap::Buffer));
    assert_eq!(machine.asked, [Read(BASE, CONTEXT), Write(BASE + 4090, 32)]);
    assert_eq!(machine.memory, before);
}
